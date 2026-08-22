from __future__ import annotations

import sys
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, PlainTextResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from backend.api.manager import ScanManager, results_csv
from backend.config import Settings


settings = Settings.from_env()
manager = ScanManager(settings)
app = FastAPI(title="WhatsMyName Local", version="1.0.0")
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])
app.mount("/static", StaticFiles(directory=Path(__file__).resolve().parent.parent / "frontend"), name="static")


class ScanRequest(BaseModel):
    username: str = Field(min_length=1, max_length=120)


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
