"""Tests for the v4 features: store/audit, auth, redaction, behavioural analysis,
history, network intel, org recon, EXIF, exports, monitoring, AI wrapper and evidence."""
from __future__ import annotations

import asyncio
import io
import json
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from backend import auth, monitor
from backend.osint import ai, analysis, evidence, exif, exports, history, netintel, org, redact
from backend.osint.models import Profile
from backend.store import Store
from tests.conftest import ADMIN, CSRF


# ───────────── store & audit chain ─────────────
def test_audit_chain_detects_tampering():
    s = Store(None)
    for i in range(5):
        s.audit("alice", "investigation.start", f"inv{i}", {"n": i})
    assert s.verify_audit() == {**s.verify_audit(), "valid": True, "entries": 5}
    s._x("UPDATE audit SET detail=? WHERE id=3", (json.dumps({"n": 99}),))
    chk = s.verify_audit()
    assert not chk["valid"] and chk["broken_at"] == 3


def test_store_cases_investigations_and_retention():
    s = Store(None)
    c = s.create_case("Op Test", "course exercise", "alice", "ENG-1")
    old = {"id": "old1", "query": "jane", "status": "completed", "started_at": "2020-01-01T00:00:00+00:00", "profiles": []}
    new = {"id": "new1", "query": "jane", "status": "completed", "started_at": datetime.now(timezone.utc).isoformat(), "profiles": []}
    s.save_investigation(old, c["id"], "alice", "course exercise", None)
    s.save_investigation(new, c["id"], "alice", "course exercise", None)
    s.add_note(c["id"], "alice", "first note", "old1")
    assert {r["id"] for r in s.investigations(c["id"])} == {"old1", "new1"}
    assert s.investigation("new1")["case_id"] == c["id"]
    assert s.purge_older_than(30) == ["old1"]
    assert s.investigation("old1") is None and s.investigation("new1")


# ───────────── auth ─────────────
def test_password_hashing_roles_and_throttle():
    h = auth.hash_password("a-long-passphrase", iterations=1000)
    assert auth.verify_password("a-long-passphrase", h) and not auth.verify_password("wrong", h)
    assert auth.password_problem("short") and auth.password_problem("alice-password-1", "alice")
    assert auth.password_problem("aaaaaaaaaaaa") and auth.password_problem("good-passphrase-9") is None
    assert auth.has_role({"role": "admin"}, "viewer") and not auth.has_role({"role": "viewer"}, "analyst")
    t = auth.LoginThrottle(max_failures=3, lockout_seconds=60)
    for _ in range(3):
        t.fail("bob", "1.2.3.4")
    assert t.locked("bob", "1.2.3.4") > 0 and t.locked("bob", "5.6.7.8") == 0
    t.reset("bob", "1.2.3.4")
    assert t.locked("bob", "1.2.3.4") == 0


def test_api_auth_csrf_and_viewer_redaction(client, isolated):
    store, _, _ = isolated
    from fastapi.testclient import TestClient
    import backend.main as main

    with TestClient(main.app) as anon:
        assert anon.get("/api/cases").status_code == 401
        assert anon.get("/api/health").status_code == 200
    # Non-GET without the CSRF header is rejected even with a valid session.
    assert client.post("/api/cases", json={"name": "x", "justification": "testing"}, headers={"X-Requested-With": ""}).status_code == 403
    assert client.post("/api/users", json={"username": "val", "password": "viewer-pass-123", "role": "viewer"}).status_code == 201
    store.save_investigation({"id": "i1", "query": "jane", "status": "completed", "started_at": datetime.now(timezone.utc).isoformat(),
                              "profiles": [{"platform": "GitHub", "username": "jane", "emails": ["jane.doe@example.com"]}]}, None, "admin", "x", None)
    assert "jane.doe@example.com" in client.get("/api/investigations/i1").text
    with TestClient(main.app, headers=CSRF) as v:
        assert v.post("/api/auth/login", json={"username": "val", "password": "viewer-pass-123"}).status_code == 200
        body = v.get("/api/investigations/i1").json()
        assert body["redacted"] and "jane.doe@example.com" not in json.dumps(body)
        assert v.post("/api/investigations", json={"query": "x", "authorized": True, "justification": "viewer try"}).status_code == 403
        assert v.get("/api/audit").status_code == 403
    for _ in range(5):
        client.post("/api/auth/login", json={"username": "val", "password": "nope-nope-nope"})
    assert client.post("/api/auth/login", json={"username": "val", "password": "viewer-pass-123"}).status_code == 429
    assert any(e["action"] == "auth.login_failed" for e in store.audit_log())


# ───────────── redaction ─────────────
def test_redaction_masks_contacts_but_not_ids():
    data = {"bio": "mail jane.doe@gmail.com or call +92 300 1234567", "sha256": "abc@def.com-not-really", "started_at": "2026-01-01"}
    out = redact.redact_payload(dict(data))
    assert "jane.doe@gmail.com" not in out["bio"] and "1234567" not in out["bio"] and "+92" in out["bio"]
    assert out["sha256"] == data["sha256"] and out["redacted"] is True
    assert redact.redact_text("released 2024-05-01") == "released 2024-05-01"


# ───────────── behavioural analysis ─────────────
def _events(offset_hours: float, n: int = 120, wake: int = 8, awake_hours: int = 18) -> list[dict]:
    """Synthetic activity in the given UTC offset. Default: awake 08:00–02:00 local, i.e. the quiet window
    is centred on 05:00, the activity minimum the analyser assumes for developer communities."""
    base = datetime(2026, 3, 2, tzinfo=timezone.utc)
    out = []
    for i in range(n):
        local_hour = wake + (i * 7) % awake_hours
        ts = base + timedelta(days=i % 40, hours=local_hour - offset_hours, minutes=i % 50)
        out.append({"ts": ts.isoformat(), "account": "GitHub:jane", "platform": "GitHub", "kind": "push"})
    return out


@pytest.mark.parametrize("offset", [5, -8, 1, 9])
def test_pattern_of_life_recovers_timezone(offset):
    pol = analysis.pattern_of_life(_events(offset))
    assert pol["enough"] and pol["inferred_offset"] == offset and pol["precision"].startswith("±2")


def test_pattern_of_life_early_sleeper_within_stated_precision():
    # Asleep 23:00–08:00: the quiet window is centred near 03:30, earlier than the assumed 05:00.
    pol = analysis.pattern_of_life(_events(5, wake=8, awake_hours=15))
    assert abs(pol["inferred_offset"] - 5) <= 2


def test_pattern_of_life_flags_inconsistent_claim():
    pol = analysis.pattern_of_life(_events(-8), {"zone": "Asia/Karachi", "source": "stated location"})
    assert pol["consistency"] == "inconsistent"
    assert analysis.pattern_of_life(_events(5), {"zone": "Asia/Karachi", "source": "phone"})["consistency"] == "consistent"
    assert not analysis.pattern_of_life(_events(5, n=5))["enough"]
    assert analysis.zone_for_location("Lahore, Pakistan") == "Asia/Karachi"


def test_stylometry_and_topics():
    a = ["honestly i think the borrow checker is great, but tbh lifetimes still confuse me a lot lol"] * 8
    b = ["honestly i think the type system is great, but tbh generics still confuse me a lot lol"] * 8
    c = ["The quarterly report indicates a material increase in operating revenue. Further analysis is required."] * 8
    res = analysis.stylometry({"Reddit:x": a, "HN:x": b, "Medium:y": c})
    top = res["pairs"][0]
    assert {top["a"], top["b"]} == {"Reddit:x", "HN:x"} and top["score"] > res["pairs"][-1]["score"]
    assert "Reddit:z" in analysis.stylometry({"Reddit:z": ["too short"]})["skipped"][0] or analysis.stylometry({"Reddit:z": ["too short"]})["skipped"]
    tp = analysis.topics(["building a react frontend with css and typescript", "kubernetes docker deploy on aws"], ["python"], ["Python"])
    names = [i["interest"] for i in tp["interests"]]
    assert "Web development" in names


def test_self_audit_reports_fixes():
    payload = {"phone": {"e164": "+923001234567"}, "images": [{"url": "u", "gps": {"lat": 1, "lon": 2, "map": "m"}}],
               "profiles": [{"platform": "GitHub", "username": "jane", "emails": ["jane@x.com"]}], "history": [], "profile": {}}
    au = analysis.self_audit(payload)
    assert au["items"] and all(i["fix"] for i in au["items"])
    assert any("GPS" in i["title"] or "location" in i["title"].lower() for i in au["items"])


# ───────────── Wayback history ─────────────
@pytest.mark.asyncio
async def test_profile_history_finds_old_bio():
    p = Profile("GitHub", "jane", url="https://github.com/jane", display_name="Jane Doe", bio="Security engineer", source="api", confidence=90)

    def handler(req: httpx.Request) -> httpx.Response:
        if "cdx" in req.url.path:
            return httpx.Response(200, json=[["timestamp", "original"], ["20190101000000", "https://github.com/jane"], ["20230101000000", "https://github.com/jane"]])
        return httpx.Response(200, text='<html><head><title>jane (Jane Doe) · GitHub</title><meta name="description" content="Student at FAST, email jane.old@gmail.com"></head>'
                                       '<body>Contact: jane.old@gmail.com</body></html>', headers={"content-type": "text/html; charset=utf-8"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        res = await history.profile_history(c, [p])
    changes = res[0]["changes"]
    assert res[0]["captures"] == 2
    assert any(ch["field"] == "bio / description" for ch in changes) and any(ch["old"] == "jane.old@gmail.com" for ch in changes)


# ───────────── network intelligence ─────────────
@pytest.mark.asyncio
async def test_tracking_ids_internetdb_and_cdn_skip():
    html = "<script>gtag('config','G-ABC123XYZ');</script><script src='https://www.googletagmanager.com/gtm.js?id=GTM-5XK9P2'></script> ca-pub-1234567890123456"
    ids = {t["id"] for t in netintel.tracking_ids(html)}
    assert {"G-ABC123XYZ", "GTM-5XK9P2", "ca-pub-1234567890123456"} <= ids
    cor = netintel.correlate_tracking({"a.com": netintel.tracking_ids(html), "b.org": netintel.tracking_ids("UA-1234567-1 <script>gtag('config', 'G-ABC123XYZ')</script>")})
    assert [s["id"] for s in cor["shared"]] == ["G-ABC123XYZ"]

    def handler(req: httpx.Request) -> httpx.Response:
        if "internetdb" in req.url.host:
            return httpx.Response(200, json={"ip": "1.2.3.4", "ports": [22, 443], "vulns": ["CVE-2023-1234"], "cpes": [], "hostnames": [], "tags": []})
        return httpx.Response(200, text="a.example\nb.example")

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
        exp = await netintel.internetdb(c, "1.2.3.4")
        assert exp["ports"] == [22, 443] and exp["vulns"] == ["CVE-2023-1234"]
        assert (await netintel.reverse_ip(c, "1.2.3.4", "Cloudflare, Inc."))["skipped"]
        assert (await netintel.reverse_ip(c, "1.2.3.4", "Hetzner Online"))["domains"] == ["a.example", "b.example"]


# ───────────── organisation recon ─────────────
def test_email_format_inference_and_candidates():
    emails = ["ali.khan@acme.pk", "sara.ahmed@acme.pk", "info@acme.pk"]
    fmt = org.infer_format(emails, "acme.pk", ["Ali Khan", "Sara Ahmed"])
    assert fmt["format"] == "first.last" and fmt["confidence"] in ("high", "medium") and fmt["evidence"] == 2
    cands = org.candidates(fmt["format"], "acme.pk", ["Bilal Raza"])
    assert cands[0]["email"] == "bilal.raza@acme.pk" and "unverified" in cands[0]["status"]


# ───────────── EXIF / GPS ─────────────
def test_exif_gps_extraction():
    from PIL import Image

    img = Image.new("RGB", (8, 8))
    ex = Image.Exif()
    ex[0x010F], ex[0x0110] = "Canon", "EOS 80D"
    ex[0x8825] = {1: "N", 2: (31.0, 31.0, 12.0), 3: "E", 4: (74.0, 21.0, 0.0)}
    buf = io.BytesIO()
    img.save(buf, "JPEG", exif=ex)
    out = exif.extract_exif(buf.getvalue())
    assert out["make"] == "Canon" and out["model"] == "EOS 80D"
    assert out["gps"]["lat"] == pytest.approx(31.52, abs=0.01) and out["gps"]["lon"] == pytest.approx(74.35, abs=0.01)
    assert exif.extract_exif(b"not an image") is None
    assert {l["name"] for l in exif.reverse_image_links("https://x/a.jpg")} >= {"Google Lens", "TinEye"}


# ───────────── exports ─────────────
SAMPLE = {"id": "abc", "query": "jane", "started_at": "2026-01-01T00:00:00+00:00", "finished_at": "2026-01-01T00:05:00+00:00",
          "profiles": [{"platform": "GitHub", "username": "jane", "url": "https://github.com/jane", "display_name": "Jane", "emails": ["jane@x.com"], "websites": ["https://jane.dev"]}],
          "domain": {"domain": "jane.dev", "dns": {"A": ["1.2.3.4"]}}, "profile": {"summary": "s", "identity": {}}}


def test_graphml_and_stix_are_well_formed():
    root = ET.fromstring(exports.graphml(SAMPLE))
    ns = {"g": "http://graphml.graphdrawing.org/xmlns"}
    assert root.findall(".//g:node", ns) and root.findall(".//g:edge", ns)
    bundle = exports.stix_bundle(SAMPLE)
    types = {o["type"] for o in bundle["objects"]}
    assert bundle["type"] == "bundle" and {"identity", "user-account", "email-addr", "relationship", "report"} <= types
    assert all(v is not None for o in bundle["objects"] for v in o.values())
    assert exports.stix_bundle(SAMPLE)["objects"][1]["id"] == bundle["objects"][1]["id"]  # deterministic ids


# ───────────── monitoring ─────────────
def test_monitor_diff():
    old = {"status": "completed", "results": [{"site": "GitHub", "username": "jane", "status": "FOUND"}],
           "profiles": [{"platform": "GitHub", "username": "jane", "bio": "student"}], "profile": {"exposure": {"score": 40}, "identity": {}}}
    new = {"status": "completed", "results": [{"site": "GitHub", "username": "jane", "status": "FOUND"}, {"site": "Reddit", "username": "jane", "status": "FOUND"}],
           "profiles": [{"platform": "GitHub", "username": "jane", "bio": "engineer"}],
           "email": {"breaches": [{"name": "Canva"}]}, "profile": {"exposure": {"score": 55}, "identity": {"emails": [{"value": "jane@x.com"}]}}}
    kinds = {k for k, _ in monitor.diff(old, new)}
    assert {"new-account", "profile-change", "new-email", "new-breach", "exposure"} <= kinds
    assert monitor.diff(new, new) == []


# ───────────── AI analyst (SDK mocked) ─────────────
@pytest.mark.asyncio
async def test_ai_analyse_redacts_and_parses(monkeypatch):
    import anthropic

    sent = {}
    result = {"narrative": "n", "key_findings": [], "entities": {}, "inconsistencies": [], "gaps": [], "next_steps": []}

    class FakeMessages:
        async def create(self, **kw):
            sent.update(kw)
            return SimpleNamespace(stop_reason="end_turn", stop_details=None, model=kw["model"],
                                   content=[SimpleNamespace(type="text", text=json.dumps(result))],
                                   usage=SimpleNamespace(input_tokens=10, output_tokens=5))

    class FakeClient:
        beta = SimpleNamespace(messages=FakeMessages())

        async def close(self):
            pass

    monkeypatch.setattr(anthropic, "AsyncAnthropic", lambda *a, **k: FakeClient())
    out = await ai.analyse(SAMPLE, redact=True)
    prompt = sent["messages"][0]["content"]
    assert out["result"] == result and out["redacted_input"]
    assert "jane@x.com" not in prompt and "<evidence>" in prompt
    assert sent["fallbacks"] == "default" and sent["output_config"]["format"]["type"] == "json_schema"

    async def refuse(**kw):
        return SimpleNamespace(stop_reason="refusal", stop_details=SimpleNamespace(category="cyber"), content=[], usage=None, model="m")
    FakeClient.beta = SimpleNamespace(messages=SimpleNamespace(create=refuse))
    with pytest.raises(ai.AIError, match="declined"):
        await ai.analyse(SAMPLE)


# ───────────── evidence ─────────────
@pytest.mark.asyncio
async def test_evidence_capture_and_tamper_detection(tmp_path, monkeypatch):
    monkeypatch.setattr(evidence, "find_browser", lambda: None)  # HTTP bodies only, no headless browser in CI
    transport = httpx.MockTransport(lambda r: httpx.Response(200, text="<html>profile</html>"))
    async with httpx.AsyncClient(transport=transport) as c:
        man = await evidence.capture(c, "inv1", [{"url": "https://github.com/jane", "label": "GitHub"}], tmp_path, "alice")
    assert man["items"][0]["artefacts"][0]["sha256"] and man["manifest_sha256"]
    assert evidence.verify("inv1", tmp_path, man["manifest_sha256"])["valid"]
    body = tmp_path / "inv1" / man["items"][0]["artefacts"][0]["file"]
    body.write_text("<html>edited</html>")
    v = evidence.verify("inv1", tmp_path, man["manifest_sha256"])
    assert not v["valid"] and "modified" in v["problems"][0]
