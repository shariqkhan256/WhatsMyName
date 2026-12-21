from __future__ import annotations

import asyncio
import csv
import io
import json
import os
import shutil
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend import auth
from backend.api.manager import ScanManager, results_csv
from backend.config import Settings
from backend.monitor import MonitorService
from backend.osint import ai as aimod
from backend.osint import evidence as evidencemod
from backend.osint import exif as exifmod
from backend.osint import imagematch
from backend.osint import phone as phonemod
from backend.osint.enrichers import ENRICHERS
from backend.osint.exports import graphml, stix_bundle
from backend.osint.investigation import InvestigationManager, evidence_items
from backend.osint.redact import redact_payload
from backend.osint.report import render_report
from backend.store import Store

VERSION = "4.0.0"
settings = Settings.from_env()
store = Store(settings.db_path)
manager = ScanManager(settings)
investigations = InvestigationManager(settings, manager.sites, store, settings.store_dir)
monitors = MonitorService(store, investigations)
throttle = auth.LoginThrottle()


def purge_expired() -> int:
    if not settings.retention_days:
        return 0
    ids = store.purge_older_than(settings.retention_days)
    for inv_id in ids:
        shutil.rmtree(settings.evidence_dir / inv_id, ignore_errors=True)
    if ids:
        store.audit("system", "retention.purge", None, {"investigations": len(ids), "older_than_days": settings.retention_days})
    return len(ids)


async def retention_loop() -> None:
    while True:
        try:
            purge_expired()
        except Exception:
            pass
        await asyncio.sleep(3600)


@asynccontextmanager
async def lifespan(_: FastAPI):
    monitors.start()
    task = asyncio.create_task(retention_loop())
    try:
        yield
    finally:
        task.cancel()
        await monitors.stop()


app = FastAPI(title="WhatsMyName OSINT Console", version=VERSION, lifespan=lifespan)
app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parent.parent / "frontend"), name="static")


@app.middleware("http")
async def security(request: Request, call_next):
    if request.url.path.startswith("/api/") and request.method not in ("GET", "HEAD", "OPTIONS"):
        if request.headers.get(auth.CSRF_HEADER) != auth.CSRF_VALUE:
            return JSONResponse({"detail": "Missing CSRF header."}, status_code=403)
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if not request.url.path.endswith("report.html"):
        response.headers.setdefault("Content-Security-Policy", "default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'")
    return response


# ───────────────────────────── auth helpers ─────────────────────────────

def ip_of(request: Request) -> str | None:
    return request.client.host if request.client else None


def current_user(request: Request) -> dict[str, Any] | None:
    token = request.cookies.get(auth.COOKIE)
    return store.session_user(auth.token_hash(token)) if token else None


def require(role: str = "viewer"):
    def dep(request: Request) -> dict[str, Any]:
        user = current_user(request)
        if not user:
            raise HTTPException(401, "Sign in required.")
        if not auth.has_role(user, role):
            raise HTTPException(403, f"This action needs the {role} role.")
        return user
    return dep


VIEWER, ANALYST, ADMIN = require("viewer"), require("analyst"), require("admin")


def public_user(u: dict[str, Any]) -> dict[str, Any]:
    return {"id": u["id"], "username": u["username"], "role": u["role"]}


def start_session(response: Response, request: Request, user: dict[str, Any]) -> None:
    token, digest = auth.new_token()
    store.create_session(digest, user["id"], settings.session_hours)
    store.update_user(user["id"], last_login=__import__("backend.store", fromlist=["now"]).now())
    response.set_cookie(auth.COOKIE, token, httponly=True, samesite="strict", secure=request.url.scheme == "https",
                        max_age=int(settings.session_hours * 3600), path="/")


class Credentials(BaseModel):
    username: str = Field(min_length=3, max_length=40, pattern=r"^[A-Za-z0-9._-]+$")
    password: str = Field(min_length=1, max_length=200)


class NewUser(Credentials):
    role: str = Field(default="analyst", pattern="^(admin|analyst|viewer)$")


class UserPatch(BaseModel):
    role: str | None = Field(default=None, pattern="^(admin|analyst|viewer)$")
    disabled: bool | None = None
    password: str | None = Field(default=None, max_length=200)


class PasswordChange(BaseModel):
    current: str
    new: str = Field(max_length=200)


@app.get("/api/auth/status")
async def auth_status(request: Request) -> dict:
    user = current_user(request)
    return {"setup_required": store.user_count() == 0, "user": public_user(user) if user else None, "csrf": {"header": "X-Requested-With", "value": auth.CSRF_VALUE}}


@app.post("/api/auth/setup")
async def auth_setup(body: Credentials, request: Request, response: Response) -> dict:
    if store.user_count():
        raise HTTPException(409, "Setup already completed.")
    if problem := auth.password_problem(body.password, body.username):
        raise HTTPException(422, problem)
    user = store.create_user(body.username, auth.hash_password(body.password), "admin")
    store.audit(user["username"], "auth.setup", user["username"], {"role": "admin"}, ip_of(request))
    start_session(response, request, user)
    return {"user": public_user(user)}


@app.post("/api/auth/login")
async def login(body: Credentials, request: Request, response: Response) -> dict:
    ip = ip_of(request)
    if wait := throttle.locked(body.username, ip):
        raise HTTPException(429, f"Too many failed attempts. Try again in {wait} s.")
    user = store.user_by_name(body.username)
    if not user or user["disabled"] or not auth.verify_password(body.password, user["pw_hash"]):
        throttle.fail(body.username, ip)
        store.audit(body.username, "auth.login_failed", body.username, {}, ip)
        raise HTTPException(401, "Invalid username or password.")
    throttle.reset(body.username, ip)
    start_session(response, request, user)
    store.audit(user["username"], "auth.login", user["username"], {}, ip)
    return {"user": public_user(user)}


@app.post("/api/auth/logout")
async def logout(request: Request, response: Response) -> dict:
    if token := request.cookies.get(auth.COOKIE):
        user = store.session_user(auth.token_hash(token))
        store.delete_session(auth.token_hash(token))
        if user:
            store.audit(user["username"], "auth.logout", user["username"], {}, ip_of(request))
    response.delete_cookie(auth.COOKIE, path="/")
    return {"ok": True}


@app.post("/api/auth/password")
async def change_password(body: PasswordChange, request: Request, user: dict = Depends(VIEWER)) -> dict:
    if not auth.verify_password(body.current, user["pw_hash"]):
        raise HTTPException(403, "Current password is wrong.")
    if problem := auth.password_problem(body.new, user["username"]):
        raise HTTPException(422, problem)
    store.update_user(user["id"], pw_hash=auth.hash_password(body.new))
    store.audit(user["username"], "auth.password_changed", user["username"], {}, ip_of(request))
    return {"ok": True, "relogin": True}


# ───────────────────────────── users & audit (admin) ─────────────────────────────

@app.get("/api/users")
async def list_users(_: dict = Depends(ADMIN)) -> list[dict]:
    return store.users()


@app.post("/api/users", status_code=201)
async def create_user(body: NewUser, request: Request, admin: dict = Depends(ADMIN)) -> dict:
    if store.user_by_name(body.username):
        raise HTTPException(409, "That username exists.")
    if problem := auth.password_problem(body.password, body.username):
        raise HTTPException(422, problem)
    user = store.create_user(body.username, auth.hash_password(body.password), body.role)
    store.audit(admin["username"], "user.create", body.username, {"role": body.role}, ip_of(request))
    return public_user(user)


@app.patch("/api/users/{user_id}")
async def patch_user(user_id: int, body: UserPatch, request: Request, admin: dict = Depends(ADMIN)) -> dict:
    target = store.user(user_id) or _404("User")
    if user_id == admin["id"] and (body.disabled or (body.role and body.role != "admin")):
        raise HTTPException(409, "You cannot disable or demote your own account.")
    fields: dict[str, Any] = {}
    if body.role:
        fields["role"] = body.role
    if body.disabled is not None:
        fields["disabled"] = int(body.disabled)
    if body.password:
        if problem := auth.password_problem(body.password, target["username"]):
            raise HTTPException(422, problem)
        fields["pw_hash"] = auth.hash_password(body.password)
    store.update_user(user_id, **fields)
    store.audit(admin["username"], "user.update", target["username"], {k: v for k, v in fields.items() if k != "pw_hash"} | ({"password": "reset"} if body.password else {}), ip_of(request))
    return public_user(store.user(user_id))


@app.delete("/api/users/{user_id}")
async def delete_user(user_id: int, request: Request, admin: dict = Depends(ADMIN)) -> dict:
    target = store.user(user_id) or _404("User")
    if user_id == admin["id"]:
        raise HTTPException(409, "You cannot delete your own account.")
    store.delete_user(user_id)
    store.audit(admin["username"], "user.delete", target["username"], {}, ip_of(request))
    return {"deleted": True}


@app.get("/api/audit")
async def audit_log(limit: int = 300, actor: str | None = None, action: str | None = None, _: dict = Depends(ADMIN)) -> dict:
    return {"entries": store.audit_log(min(limit, 2000), actor, action), "chain": store.verify_audit()}


@app.get("/api/admin/settings")
async def admin_settings(_: dict = Depends(ADMIN)) -> dict:
    return {"retention_days": settings.retention_days, "session_hours": settings.session_hours, "database": str(settings.db_path or ":memory:"),
            "evidence_dir": str(settings.evidence_dir), "version": VERSION}


@app.post("/api/admin/retention/run")
async def run_retention(request: Request, admin: dict = Depends(ADMIN)) -> dict:
    n = purge_expired()
    store.audit(admin["username"], "retention.manual", None, {"purged": n}, ip_of(request))
    return {"purged": n, "retention_days": settings.retention_days}


# ───────────────────────────── cases & notes ─────────────────────────────

class CaseRequest(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    justification: str = Field(min_length=8, max_length=1000)
    engagement_id: str | None = Field(default=None, max_length=80)


class CasePatch(BaseModel):
    name: str | None = Field(default=None, max_length=120)
    status: str | None = Field(default=None, pattern="^(open|closed)$")
    engagement_id: str | None = Field(default=None, max_length=80)


class NoteRequest(BaseModel):
    text: str = Field(min_length=1, max_length=5000)
    inv_id: str | None = None


def _404(what: str):
    raise HTTPException(404, f"{what} not found")


@app.get("/api/cases")
async def list_cases(_: dict = Depends(VIEWER)) -> list[dict]:
    return store.cases()


@app.post("/api/cases", status_code=201)
async def create_case(body: CaseRequest, request: Request, user: dict = Depends(ANALYST)) -> dict:
    case = store.create_case(body.name.strip(), body.justification.strip(), user["username"], body.engagement_id)
    store.audit(user["username"], "case.create", case["id"], {"name": case["name"], "engagement_id": case["engagement_id"], "justification": case["justification"]}, ip_of(request))
    return case


@app.patch("/api/cases/{case_id}")
async def patch_case(case_id: str, body: CasePatch, request: Request, user: dict = Depends(ANALYST)) -> dict:
    store.case(case_id) or _404("Case")
    store.update_case(case_id, **body.model_dump(exclude_none=True))
    store.audit(user["username"], "case.update", case_id, body.model_dump(exclude_none=True), ip_of(request))
    return store.case(case_id)


@app.delete("/api/cases/{case_id}")
async def delete_case(case_id: str, request: Request, user: dict = Depends(ADMIN)) -> dict:
    store.case(case_id) or _404("Case")
    ids = store.delete_case(case_id)
    for inv_id in ids:
        shutil.rmtree(settings.evidence_dir / inv_id, ignore_errors=True)
    store.audit(user["username"], "case.delete", case_id, {"investigations": len(ids)}, ip_of(request))
    return {"deleted": True, "investigations": len(ids)}


@app.get("/api/cases/{case_id}/notes")
async def case_notes(case_id: str, _: dict = Depends(VIEWER)) -> list[dict]:
    store.case(case_id) or _404("Case")
    return store.notes(case_id)


@app.post("/api/cases/{case_id}/notes", status_code=201)
async def add_note(case_id: str, body: NoteRequest, request: Request, user: dict = Depends(ANALYST)) -> dict:
    store.case(case_id) or _404("Case")
    note = store.add_note(case_id, user["username"], body.text.strip(), body.inv_id)
    store.audit(user["username"], "note.add", case_id, {"note": note["id"], "inv_id": body.inv_id}, ip_of(request))
    return note


@app.delete("/api/notes/{note_id}")
async def delete_note(note_id: int, request: Request, user: dict = Depends(ANALYST)) -> dict:
    note = store.note(note_id) or _404("Note")
    if note["author"] != user["username"] and not auth.has_role(user, "admin"):
        raise HTTPException(403, "Only the author or an admin can delete a note.")
    store.delete_note(note_id)
    store.audit(user["username"], "note.delete", note["case_id"], {"note": note_id}, ip_of(request))
    return {"deleted": True}


# ───────────────────────────── investigations ─────────────────────────────

class InvestigationRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    authorized: bool = False
    options: dict = Field(default_factory=dict)
    case_id: str | None = None
    case_name: str | None = Field(default=None, max_length=120)
    justification: str | None = Field(default=None, max_length=1000)
    engagement_id: str | None = Field(default=None, max_length=80)


def view(inv_id: str, user: dict[str, Any], redact: bool = False) -> dict:
    data = investigations.get(inv_id) or _404("Investigation")
    # Viewers only ever see masked contact data.
    return redact_payload(data) if redact or user["role"] == "viewer" else data


@app.get("/api/capabilities")
async def capabilities(_: dict = Depends(VIEWER)) -> dict:
    return {
        "version": VERSION, "sites": len(manager.sites), "enrichers": list(ENRICHERS),
        "target_types": ["auto", "username", "email", "phone", "domain", "name", "url"],
        "github_token": bool(os.getenv("GITHUB_TOKEN")), "hibp": bool(os.getenv("HIBP_API_KEY")),
        "persistence": bool(settings.db_path), "phone_library": phonemod.available(), "avatar_matching": imagematch.available(), "exif": exifmod.available(),
        "search_provider": "Google CSE" if os.getenv("GOOGLE_CSE_KEY") and os.getenv("GOOGLE_CSE_ID") else "Brave Search" if os.getenv("BRAVE_API_KEY") else "DuckDuckGo",
        "numverify": bool(os.getenv("NUMVERIFY_API_KEY")), "default_region": os.getenv("DEFAULT_REGION", "US"),
        "browser": bool(evidencemod.find_browser()), "ai": aimod.available(), "ai_configured": aimod.configured(), "ai_model": aimod.MODEL,
        "retention_days": settings.retention_days,
    }


@app.post("/api/investigations", status_code=202)
async def create_investigation(body: InvestigationRequest, request: Request, user: dict = Depends(ANALYST)) -> dict:
    if not body.authorized:
        raise HTTPException(403, "Confirm you are authorised to investigate this target before starting.")
    query = body.query.strip()
    if not query:
        raise HTTPException(422, "Query cannot be blank")
    justification = (body.justification or "").strip()
    if body.case_id:
        case = store.case(body.case_id) or _404("Case")
        if case["status"] == "closed":
            raise HTTPException(409, "That case is closed.")
        justification = justification or case["justification"]
    else:
        if len(justification) < 8:
            raise HTTPException(422, "State the purpose / authorisation for this investigation (at least 8 characters).")
        case = store.create_case((body.case_name or query).strip()[:120], justification, user["username"], body.engagement_id)
        store.audit(user["username"], "case.create", case["id"], {"name": case["name"], "justification": justification, "engagement_id": body.engagement_id}, ip_of(request))
    inv = investigations.start(query, body.options, user["username"], case["id"], justification)
    store.audit(user["username"], "investigation.start", inv.id, {"query": query, "case": case["id"], "justification": justification, "authorized": True,
                                                                   "options": inv.options.__dict__}, ip_of(request))
    return {"id": inv.id, "query": inv.query, "status": inv.status, "case_id": case["id"]}


@app.get("/api/investigations")
async def list_investigations(case_id: str | None = None, _: dict = Depends(VIEWER)) -> list[dict]:
    return investigations.history(case_id)


@app.get("/api/investigations/{inv_id}")
async def get_investigation(inv_id: str, redact: bool = False, user: dict = Depends(VIEWER)) -> dict:
    return view(inv_id, user, redact)


@app.post("/api/investigations/{inv_id}/cancel")
async def cancel_investigation(inv_id: str, request: Request, user: dict = Depends(ANALYST)) -> dict:
    investigations.get(inv_id) or _404("Investigation")
    ok = investigations.cancel(inv_id)
    store.audit(user["username"], "investigation.cancel", inv_id, {"cancelled": ok}, ip_of(request))
    return {"cancelled": ok}


@app.delete("/api/investigations/{inv_id}")
async def delete_investigation(inv_id: str, request: Request, user: dict = Depends(ANALYST)) -> dict:
    meta = store.investigation_meta(inv_id)
    if meta and meta["created_by"] != user["username"] and not auth.has_role(user, "admin"):
        raise HTTPException(403, "Only the analyst who ran it or an admin can delete this case file.")
    if not investigations.delete(inv_id):
        raise HTTPException(404, "Investigation not found")
    store.audit(user["username"], "investigation.delete", inv_id, {"query": (meta or {}).get("query")}, ip_of(request))
    return {"deleted": True}


def _exported(inv_id: str, kind: str, user: dict, request: Request, redact: bool) -> dict:
    data = view(inv_id, user, redact)
    store.audit(user["username"], f"export.{kind}", inv_id, {"redacted": bool(data.get("redacted"))}, ip_of(request))
    return data


def _attach(name: str) -> dict[str, str]:
    return {"Content-Disposition": f'attachment; filename="{name}"'}


@app.get("/api/investigations/{inv_id}/report.html")
async def investigation_report(inv_id: str, request: Request, download: bool = False, redact: bool = False, user: dict = Depends(VIEWER)) -> HTMLResponse:
    data = _exported(inv_id, "report", user, request, redact)
    return HTMLResponse(render_report(data), headers=_attach(f"osint-report-{_slug(data['query'])}.html") if download else {})


@app.get("/api/investigations/{inv_id}/report.pdf")
async def investigation_pdf(inv_id: str, request: Request, redact: bool = False, user: dict = Depends(VIEWER)) -> Response:
    data = _exported(inv_id, "pdf", user, request, redact)
    pdf = await evidencemod.html_to_pdf(render_report(data))
    if not pdf:
        raise HTTPException(501, "PDF export needs Chrome, Edge or Chromium installed (or set CHROME_PATH). Use REPORT → print to PDF instead.")
    return Response(pdf, media_type="application/pdf", headers=_attach(f"osint-report-{_slug(data['query'])}.pdf"))


@app.get("/api/investigations/{inv_id}/export.json")
async def investigation_json(inv_id: str, request: Request, redact: bool = False, user: dict = Depends(VIEWER)) -> JSONResponse:
    data = _exported(inv_id, "json", user, request, redact)
    return JSONResponse(data, headers=_attach(f"osint-{_slug(data['query'])}.json"))


@app.get("/api/investigations/{inv_id}/export.graphml")
async def investigation_graphml(inv_id: str, request: Request, redact: bool = False, user: dict = Depends(VIEWER)) -> Response:
    data = _exported(inv_id, "graphml", user, request, redact)
    return Response(graphml(data), media_type="application/graphml+xml", headers=_attach(f"osint-{_slug(data['query'])}.graphml"))


@app.get("/api/investigations/{inv_id}/export.stix.json")
async def investigation_stix(inv_id: str, request: Request, redact: bool = False, user: dict = Depends(VIEWER)) -> JSONResponse:
    data = _exported(inv_id, "stix", user, request, redact)
    return JSONResponse(stix_bundle(data), headers=_attach(f"osint-{_slug(data['query'])}.stix.json"))


@app.get("/api/investigations/{inv_id}/export.csv")
async def investigation_csv(inv_id: str, request: Request, redact: bool = False, user: dict = Depends(VIEWER)) -> PlainTextResponse:
    data = _exported(inv_id, "csv", user, request, redact)
    out = io.StringIO()
    writer = csv.writer(out)
    writer.writerow(["kind", "platform", "username", "url", "display_name", "location", "emails", "phones", "created_at", "confidence", "status", "category", "source"])
    for p in data.get("profiles") or []:
        writer.writerow(["profile", p["platform"], p["username"], p.get("url"), p.get("display_name"), p.get("location"), ";".join(p.get("emails") or []),
                         ";".join(p.get("phones") or []), p.get("created_at"), p["confidence"], "ENRICHED", p.get("category"), p.get("source")])
    for pg in (data.get("web") or {}).get("pages") or []:
        writer.writerow(["crawl", pg.get("kind"), "", pg.get("final_url") or pg["url"], (pg.get("person") or {}).get("name"), "", ";".join(pg.get("emails") or []),
                         ";".join(pg.get("phones") or []), "", "", pg.get("note") or pg.get("status"), "", pg.get("reason")])
    for r in data.get("results") or []:
        writer.writerow(["sweep", r["site"], r["username"], r.get("profile_url"), "", "", "", "", "", "", r["status"], r.get("category"), "whatsmyname"])
    return PlainTextResponse(out.getvalue(), media_type="text/csv", headers=_attach(f"osint-{_slug(data['query'])}.csv"))


class AIRequest(BaseModel):
    redact: bool = True


@app.post("/api/investigations/{inv_id}/ai")
async def ai_analysis(inv_id: str, body: AIRequest, request: Request, user: dict = Depends(ANALYST)) -> dict:
    data = investigations.get(inv_id) or _404("Investigation")
    if data["status"] == "running":
        raise HTTPException(409, "Wait for the investigation to finish.")
    if not aimod.available():
        raise HTTPException(501, "Install the Anthropic SDK: pip install anthropic")
    store.audit(user["username"], "ai.request", inv_id, {"model": aimod.MODEL, "redacted_input": body.redact}, ip_of(request))
    try:
        result = await aimod.analyse(data, redact=body.redact)
    except aimod.AIError as exc:
        raise HTTPException(502, str(exc))
    result["generated_by"] = user["username"]
    result["generated_at"] = __import__("backend.store", fromlist=["now"]).now()
    investigations.update(inv_id, ai=result)
    return result


@app.post("/api/investigations/{inv_id}/evidence")
async def capture_evidence(inv_id: str, request: Request, user: dict = Depends(ANALYST)) -> dict:
    data = investigations.get(inv_id) or _404("Investigation")
    if data["status"] == "running":
        raise HTTPException(409, "Wait for the investigation to finish.")
    items = evidence_items(data, 20)
    if not items:
        raise HTTPException(422, "No profile URLs with enough confidence to capture.")
    import httpx
    async with httpx.AsyncClient(timeout=settings.request_timeout * 2, headers={"User-Agent": settings.user_agent}) as client:
        manifest = await evidencemod.capture(client, inv_id, items, settings.evidence_dir, user["username"])
    investigations.update(inv_id, evidence=manifest)
    store.audit(user["username"], "evidence.captured", inv_id, {"manifest_sha256": manifest["manifest_sha256"], "items": len(items)}, ip_of(request))
    return manifest


@app.get("/api/investigations/{inv_id}/evidence/verify")
async def verify_evidence(inv_id: str, _: dict = Depends(VIEWER)) -> dict:
    data = investigations.get(inv_id) or _404("Investigation")
    logged = next((e["detail"].get("manifest_sha256") for e in store.audit_log(2000, action="evidence.captured") if e["target"] == inv_id), None)
    return evidencemod.verify(inv_id, settings.evidence_dir, logged or (data.get("evidence") or {}).get("manifest_sha256")) | {"audit_logged_sha256": logged}


@app.get("/api/investigations/{inv_id}/evidence/{name}")
async def evidence_file(inv_id: str, name: str, request: Request, user: dict = Depends(ANALYST)) -> FileResponse:
    folder = (settings.evidence_dir / inv_id).resolve()
    path = (folder / name).resolve()
    if path.parent != folder or not path.is_file():
        raise HTTPException(404, "Evidence file not found")
    store.audit(user["username"], "evidence.access", inv_id, {"file": name}, ip_of(request))
    media = "image/png" if name.endswith(".png") else "application/json" if name.endswith(".json") else "application/octet-stream"
    return FileResponse(path, media_type=media, headers={} if media == "image/png" else _attach(f"{inv_id}-{name}"))


def _slug(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value)[:60]


# ───────────────────────────── monitors & alerts ─────────────────────────────

class MonitorRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    case_id: str | None = None
    options: dict = Field(default_factory=dict)
    interval_hours: float = Field(default=24, ge=1, le=24 * 30)
    run_now: bool = True


class MonitorPatch(BaseModel):
    enabled: bool | None = None
    interval_hours: float | None = Field(default=None, ge=1, le=24 * 30)


@app.get("/api/monitors")
async def list_monitors(_: dict = Depends(VIEWER)) -> list[dict]:
    return store.monitors()


@app.post("/api/monitors", status_code=201)
async def create_monitor(body: MonitorRequest, request: Request, user: dict = Depends(ANALYST)) -> dict:
    if body.case_id:
        store.case(body.case_id) or _404("Case")
    from backend.store import now as now_iso
    m = store.create_monitor(body.case_id, body.query.strip(), body.options, body.interval_hours, user["username"], now_iso() if body.run_now else None)
    store.audit(user["username"], "monitor.create", m["id"], {"query": m["query"], "interval_hours": body.interval_hours, "case": body.case_id}, ip_of(request))
    return m


@app.patch("/api/monitors/{mid}")
async def patch_monitor(mid: str, body: MonitorPatch, request: Request, user: dict = Depends(ANALYST)) -> dict:
    store.monitor(mid) or _404("Monitor")
    fields = body.model_dump(exclude_none=True)
    if "enabled" in fields:
        fields["enabled"] = int(fields["enabled"])
    store.update_monitor(mid, **fields)
    store.audit(user["username"], "monitor.update", mid, fields, ip_of(request))
    return store.monitor(mid)


@app.delete("/api/monitors/{mid}")
async def delete_monitor(mid: str, request: Request, user: dict = Depends(ANALYST)) -> dict:
    store.monitor(mid) or _404("Monitor")
    store.delete_monitor(mid)
    store.audit(user["username"], "monitor.delete", mid, {}, ip_of(request))
    return {"deleted": True}


@app.post("/api/monitors/{mid}/run", status_code=202)
async def run_monitor(mid: str, request: Request, user: dict = Depends(ANALYST)) -> dict:
    m = store.monitor(mid) or _404("Monitor")
    if mid in monitors.running:
        raise HTTPException(409, "This monitor is already running.")
    asyncio.create_task(monitors.run(m))
    store.audit(user["username"], "monitor.run_manual", mid, {}, ip_of(request))
    return {"started": True}


@app.get("/api/alerts")
async def list_alerts(monitor_id: str | None = None, _: dict = Depends(VIEWER)) -> list[dict]:
    return store.alerts(monitor_id)


@app.post("/api/alerts/seen")
async def alerts_seen(monitor_id: str | None = None, _: dict = Depends(VIEWER)) -> dict:
    store.mark_alerts_seen(monitor_id)
    return {"ok": True}


# ───────────────────────────── v1 username scanner ─────────────────────────────

class ScanRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok", "version": VERSION, "sites": len(manager.sites)}


@app.get("/api/sites")
async def sites(_: dict = Depends(VIEWER)) -> dict:
    return {"total": len(manager.sites), "sites": [{"name": s.name, "category": s.category, "profile_url": bool(s.uri_pretty), "method": "POST" if s.post_body else "GET", "protection": s.protection} for s in manager.sites]}


@app.post("/api/scan", status_code=202)
async def create_scan(body: ScanRequest, request: Request, user: dict = Depends(ANALYST)) -> dict:
    username = body.username.strip()
    if not username:
        raise HTTPException(422, "Username cannot be blank")
    state = manager.start(username)
    store.audit(user["username"], "scan.start", username, {}, ip_of(request))
    return {"scan_id": state.scan_id, "username": username, "status": state.status, "total": state.total}


@app.get("/api/scan/{scan_id}")
async def scan_status(scan_id: str, _: dict = Depends(VIEWER)) -> dict:
    state = manager.get(scan_id) or _404("Scan")
    return state.payload()


@app.get("/api/history")
async def history(_: dict = Depends(VIEWER)) -> list[dict]:
    return manager.history_payload()


@app.get("/api/scan/{scan_id}/export.csv")
async def export_csv(scan_id: str, _: dict = Depends(VIEWER)) -> PlainTextResponse:
    state = manager.get(scan_id) or _404("Scan")
    return PlainTextResponse(results_csv(state), media_type="text/csv", headers=_attach(f"whatsmyname-{state.username}.csv"))


@app.get("/api/scan/{scan_id}/export.json")
async def export_json(scan_id: str, _: dict = Depends(VIEWER)) -> JSONResponse:
    state = manager.get(scan_id) or _404("Scan")
    return JSONResponse(state.payload(), headers=_attach(f"whatsmyname-{state.username}.json"))


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(Path(__file__).resolve().parent.parent / "frontend" / "index.html")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
