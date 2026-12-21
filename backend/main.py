from __future__ import annotations

import csv
import io
import os
import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.api.manager import ScanManager, results_csv
from backend.config import Settings
from backend.osint import imagematch
from backend.osint import phone as phonemod
from backend.osint.enrichers import ENRICHERS
from backend.osint.investigation import InvestigationManager
from backend.osint.report import render_report


settings = Settings.from_env()
manager = ScanManager(settings)
investigations = InvestigationManager(settings, manager.sites, settings.store_dir)
app = FastAPI(title="WhatsMyName Local OSINT", version="2.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parent.parent / "frontend"), name="static")


class ScanRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)


class InvestigationRequest(BaseModel):
    query: str = Field(min_length=1, max_length=200)
    authorized: bool = False
    options: dict = Field(default_factory=dict)


def _investigation(inv_id: str) -> dict:
    data = investigations.get(inv_id)
    if not data:
        raise HTTPException(404, "Investigation not found")
    return data


@app.get("/api/capabilities")
async def capabilities() -> dict:
    return {
        "sites": len(manager.sites), "enrichers": list(ENRICHERS),
        "target_types": ["auto", "username", "email", "phone", "domain", "name", "url"],
        "github_token": bool(os.getenv("GITHUB_TOKEN")), "hibp": bool(os.getenv("HIBP_API_KEY")),
        "persistence": bool(settings.store_dir), "phone_library": phonemod.available(), "avatar_matching": imagematch.available(),
        "search_provider": "Google CSE" if os.getenv("GOOGLE_CSE_KEY") and os.getenv("GOOGLE_CSE_ID") else "Brave Search" if os.getenv("BRAVE_API_KEY") else "DuckDuckGo",
        "numverify": bool(os.getenv("NUMVERIFY_API_KEY")), "default_region": os.getenv("DEFAULT_REGION", "US"),
    }


@app.post("/api/investigations", status_code=202)
async def create_investigation(request: InvestigationRequest) -> dict:
    if not request.authorized:
        raise HTTPException(403, "Confirm you are authorised to investigate this target before starting.")
    if not request.query.strip():
        raise HTTPException(422, "Query cannot be blank")
    inv = investigations.start(request.query, request.options)
    return {"id": inv.id, "query": inv.query, "status": inv.status}


@app.get("/api/investigations")
async def list_investigations() -> list[dict]:
    return investigations.history()


@app.get("/api/investigations/{inv_id}")
async def get_investigation(inv_id: str) -> dict:
    return _investigation(inv_id)


@app.post("/api/investigations/{inv_id}/cancel")
async def cancel_investigation(inv_id: str) -> dict:
    _investigation(inv_id)
    return {"cancelled": investigations.cancel(inv_id)}


@app.delete("/api/investigations/{inv_id}")
async def delete_investigation(inv_id: str) -> dict:
    if not investigations.delete(inv_id):
        raise HTTPException(404, "Investigation not found")
    return {"deleted": True}


@app.get("/api/investigations/{inv_id}/report.html")
async def investigation_report(inv_id: str, download: bool = False) -> HTMLResponse:
    data = _investigation(inv_id)
    headers = {"Content-Disposition": f'attachment; filename="osint-report-{_slug(data["query"])}.html"'} if download else {}
    return HTMLResponse(render_report(data), headers=headers)


@app.get("/api/investigations/{inv_id}/export.json")
async def investigation_json(inv_id: str) -> JSONResponse:
    data = _investigation(inv_id)
    return JSONResponse(data, headers={"Content-Disposition": f'attachment; filename="osint-{_slug(data["query"])}.json"'})


@app.get("/api/investigations/{inv_id}/export.csv")
async def investigation_csv(inv_id: str) -> PlainTextResponse:
    data = _investigation(inv_id)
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
    return PlainTextResponse(out.getvalue(), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="osint-{_slug(data["query"])}.csv"'})


def _slug(value: str) -> str:
    return "".join(c if c.isalnum() or c in "-_." else "_" for c in value)[:60]


@app.get("/api/health")
async def health() -> dict:
    return {"status": "ok", "sites": len(manager.sites), "configuration": {"timeout": settings.request_timeout, "max_concurrency": settings.max_concurrency}}


@app.get("/api/sites")
async def sites() -> dict:
    return {"total": len(manager.sites), "sites": [{"name": s.name, "category": s.category, "profile_url": bool(s.uri_pretty), "method": "POST" if s.post_body else "GET", "protection": s.protection} for s in manager.sites]}


@app.post("/api/scan", status_code=202)
async def create_scan(request: ScanRequest) -> dict:
    username = request.username.strip()
    if not username:
        raise HTTPException(422, "Username cannot be blank")
    state = manager.start(username)
    return {"scan_id": state.scan_id, "username": username, "status": state.status, "total": state.total}


@app.get("/api/scan/{scan_id}")
async def scan_status(scan_id: str) -> dict:
    state = manager.get(scan_id)
    if not state:
        raise HTTPException(404, "Scan not found")
    return state.payload()


@app.get("/api/history")
async def history() -> list[dict]:
    return manager.history_payload()


@app.get("/api/scan/{scan_id}/export.csv")
async def export_csv(scan_id: str) -> PlainTextResponse:
    state = manager.get(scan_id)
    if not state:
        raise HTTPException(404, "Scan not found")
    return PlainTextResponse(results_csv(state), media_type="text/csv", headers={"Content-Disposition": f'attachment; filename="whatsmyname-{state.username}.csv"'})


@app.get("/api/scan/{scan_id}/export.json")
async def export_json(scan_id: str) -> JSONResponse:
    state = manager.get(scan_id)
    if not state:
        raise HTTPException(404, "Scan not found")
    return JSONResponse(state.payload(), headers={"Content-Disposition": f'attachment; filename="whatsmyname-{state.username}.json"'})


@app.get("/", include_in_schema=False)
async def index() -> FileResponse:
    return FileResponse(Path(__file__).resolve().parent.parent / "frontend" / "index.html")


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="127.0.0.1", port=8000, reload=False)
