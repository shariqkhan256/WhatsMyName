from __future__ import annotations

import asyncio

import httpx
import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.config import Settings
from backend.osint import enrichers as E
from backend.osint.correlate import build_profile
from backend.osint.extract import extract_emails, extract_handles, extract_urls, parse_html_meta
from backend.osint.infra import dns_profile
from backend.osint.investigation import Investigation, InvestigationManager, Investigator, Options
from backend.osint.models import Profile
from backend.osint.report import render_report
from backend.osint.targets import TargetType, classify


# ── target classification ──

@pytest.mark.parametrize("raw,kind", [
    ("octocat", TargetType.USERNAME), ("@octocat", TargetType.USERNAME), ("john.doe", TargetType.USERNAME),
    ("jane@example.org", TargetType.EMAIL), ("example.com", TargetType.DOMAIN), ("Jane Doe", TargetType.FULL_NAME),
    ("https://github.com/octocat", TargetType.URL),
])
def test_classify(raw, kind):
    assert classify(raw).type is kind


def test_email_and_name_pivots():
    t = classify("Jane.Doe+news@gmail.com")
    assert t.email == "jane.doe+news@gmail.com" and t.domain is None  # freemail → no domain recon
    assert "jane.doe" in t.usernames and "janedoe" in t.usernames
    assert classify("jane@acme.io").domain == "acme.io"
    n = classify("Jane Doe")
    assert n.full_name == "Jane Doe" and {"janedoe", "jane.doe", "jdoe"} <= set(n.usernames)
    assert classify("octocat", "domain").type is TargetType.DOMAIN  # analyst override
    assert classify("https://github.com/octocat").usernames == ["octocat"]


# ── extraction ──

def test_indicator_extraction_filters_noise():
    text = "mail me: Jane@Acme.io or 123+x@users.noreply.github.com, site https://jane.dev/about. ping @jane_doe"
    assert extract_emails(text) == ["jane@acme.io"]
    assert extract_urls(text) == ["https://jane.dev/about"]
    assert extract_handles(text) == ["jane_doe"]


def test_html_meta():
    html = '<html><head><title>T</title><meta property="og:title" content="Jane &amp; Co"><meta name="description" content="Bio here"><link rel="me" href="https://mastodon.social/@jane"></head></html>'
    meta = parse_html_meta(html)
    assert meta["title"] == "Jane & Co" and meta["description"] == "Bio here" and meta["rel_me"] == ["https://mastodon.social/@jane"]


# ── enrichers (mocked transport, no network) ──

@pytest.mark.asyncio
async def test_github_enricher_extracts_commit_emails():
    def handler(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/users/jane":
            return httpx.Response(200, json={"login": "jane", "type": "User", "name": "Jane Doe", "location": "Berlin", "html_url": "https://github.com/jane",
                                             "blog": "https://jane.dev", "twitter_username": "janed", "created_at": "2015-01-01T00:00:00Z", "followers": 5, "following": 1})
        if path.endswith("/repos"):
            return httpx.Response(200, json=[{"name": "r", "html_url": "u", "language": "Python", "fork": False, "stargazers_count": 3, "pushed_at": "2024-05-01T00:00:00Z"}])
        if path.endswith("/events/public"):
            return httpx.Response(200, json=[{"payload": {"commits": [{"author": {"email": "jane@acme.io", "name": "Jane D"}}, {"author": {"email": "1+jane@users.noreply.github.com", "name": "Jane D"}}]}}])
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        p = await E.github(client, "jane")
        assert p and p.display_name == "Jane Doe" and p.emails == ["jane@acme.io"]
        assert p.stats["top_languages"] == ["Python"] and p.linked_accounts[0]["handle"] == "janed"
        assert await E.github(client, "nobody") is None


@pytest.mark.asyncio
async def test_dns_findings():
    def handler(request: httpx.Request) -> httpx.Response:
        name, rtype = request.url.params["name"], request.url.params["type"]
        answers = {("acme.io", "MX"): ["10 aspmx.l.google.com."], ("acme.io", "TXT"): ["v=spf1 include:_spf.google.com +all", "google-site-verification=abc"]}
        return httpx.Response(200, json={"Answer": [{"data": d} for d in answers.get((name, rtype), [])]})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        d = await dns_profile(client, "acme.io")
    assert d["mail_providers"] == ["Google Workspace"] and d["site_verifications"] == ["google"]
    assert any("+all" in f for f in d["findings"]) and any("DMARC" in f for f in d["findings"])


# ── correlation ──

def test_handle_collision_is_not_merged():
    profiles = [Profile("GitHub", "x", display_name="Alice Smith", location="Paris"), Profile("Keybase", "x", display_name="Bob Jones", location="Oslo")]
    out = build_profile(classify("x"), profiles, [], None, [])
    assert out["identity"]["ambiguous"] and out["identity"]["primary_name"] is None
    assert "different people" in out["summary"]


def test_linked_profiles_form_primary_cluster_and_pivots():
    gh = Profile("GitHub", "jane", url="https://github.com/jane", display_name="Jane Doe", location="Berlin, DE", website="https://jane.dev",
                 emails=["jane@acme.io"], created_at="2015-01-01T00:00:00Z")
    kb = Profile("Keybase", "jane", display_name="Jane Doe", location="Berlin",
                 linked_accounts=[{"service": "github", "handle": "jane", "url": "https://github.com/jane"}, {"service": "twitter", "handle": "jd_sec", "url": "https://twitter.com/jd_sec"}])
    other = Profile("Chess.com", "jane", display_name="Peter Pan", location="Neverland")
    out = build_profile(classify("jane"), [gh, kb, other], [{"site": "GitHub", "category": "coding"}], None, [])
    ident = out["identity"]
    assert ident["primary_name"] == "Jane Doe" and not ident["ambiguous"]
    assert set(ident["primary_cluster"]) == {"GitHub", "Keybase"}
    assert gh.confidence > other.confidence and "likely a different person" in " ".join(other.stats["confidence_reasons"])
    pivots = {(p["type"], p["value"]) for p in out["pivots"]}
    assert ("username", "jd_sec") in pivots and ("domain", "jane.dev") in pivots and ("domain", "acme.io") in pivots
    assert out["timeline"][0]["event"] == "GitHub account created"
    assert out["exposure"]["items"]["Real name"] and out["exposure"]["items"]["Email address"]


# ── orchestration + API ──

@pytest.mark.asyncio
async def test_investigator_runs_all_phases(monkeypatch):
    async def fake_enricher(client, username):
        return Profile("GitHub", username, display_name="Jane Doe")

    monkeypatch.setattr(E, "ENRICHERS", {"GitHub": fake_enricher})
    inv = Investigation("t1", "jane", Options(sweep=False, domain_recon=False, web_search=False, crawl=False, recursive=False, avatar_match=False))
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as client:
        await Investigator(Settings(), [], client).run(inv)
    data = inv.payload()
    assert data["status"] == "completed" and data["profiles"][0]["display_name"] == "Jane Doe"
    assert [p["status"] for p in data["phases"]] == ["done", "skipped", "done", "skipped", "skipped", "done", "done", "done", "skipped"]
    html = render_report(data)
    assert "Jane Doe" in html and "<script" not in html


def test_report_escapes_hostile_content():
    data = {"id": "x", "query": "<script>alert(1)</script>", "target": {"type": "username"}, "sweep": {}, "results": [], "domains": [], "email": None,
            "profiles": [{"platform": "Evil", "username": "u", "url": "javascript:alert(1)", "display_name": "<img src=x onerror=alert(1)>", "bio": None,
                          "source": "api", "confidence": 50, "stats": {}, "location": None, "company": None, "created_at": None, "followers": None}], "profile": None}
    html = render_report(data)
    assert "<script>alert" not in html and "<img src=x" not in html and 'href="javascript:' not in html


def test_api_requires_authorisation_and_runs(monkeypatch, client, isolated):
    store, mgr, _ = isolated

    async def fake_run(self, inv):
        inv.status = "completed"
        inv.profile = {"summary": "ok", "identity": {}, "timeline": [], "pivots": [], "exposure": {"score": 1}}
        inv.finished_at = inv.started_at

    monkeypatch.setattr(Investigator, "run", fake_run)
    assert client.post("/api/investigations", json={"query": "jane", "justification": "course exercise"}).status_code == 403
    assert client.post("/api/investigations", json={"query": "jane", "authorized": True}).status_code == 422  # no purpose stated
    created = client.post("/api/investigations", json={"query": "jane", "authorized": True, "justification": "course exercise"})
    assert created.status_code == 202
    inv_id = created.json()["id"]
    for _ in range(50):
        data = client.get(f"/api/investigations/{inv_id}").json()
        if data["status"] != "running" and inv_id not in mgr.live:
            break
        asyncio.run(asyncio.sleep(0.01))
    assert data["status"] == "completed" and data["case_id"] == created.json()["case_id"]
    assert client.get("/api/investigations").json()[0]["id"] == inv_id
    assert "ok" in client.get(f"/api/investigations/{inv_id}/report.html").text
    assert client.get(f"/api/investigations/{inv_id}/export.csv").status_code == 200
    assert store.investigation(inv_id)["status"] == "completed"
    assert client.delete(f"/api/investigations/{inv_id}").json()["deleted"]
    assert client.get(f"/api/investigations/{inv_id}").status_code == 404
    actions = [e["action"] for e in store.audit_log()]
    assert {"auth.setup", "case.create", "investigation.start", "export.report", "investigation.delete"} <= set(actions)
    assert store.verify_audit()["valid"]


def test_scraped_page_titles_are_not_name_evidence():
    pages = [Profile(site, "x", display_name="Habbo", source="html") for site in ("Habbo.com", "Habbo.fr", "Habbo.nl")]
    gh = Profile("GitHub", "x", display_name="Jane Doe")
    out = build_profile(classify("x"), [*pages, gh], [], None, [])
    assert out["identity"]["primary_name"] == "Jane Doe"
    assert all(n["value"] != "Habbo" for n in out["identity"]["names"])
    assert len(out["identity"]["clusters"]) == 1
