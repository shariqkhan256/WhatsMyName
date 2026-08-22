from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi.testclient import TestClient

from backend.api.manager import ScanManager
from backend.config import Settings
from backend.scanner.models import ResultStatus, SiteResult
import backend.main as main


def test_api_scan_lifecycle_and_exports(monkeypatch):
    replacement = ScanManager(Settings())
    replacement.sites = replacement.sites[:1]

    class FakeScanner:
        def __init__(self, settings, sites): pass
        async def scan(self, username, on_result):
            await on_result(SiteResult("Mock", username, "https://example.test/alice", "https://example.test/alice", ResultStatus.FOUND, http_status=200))

    monkeypatch.setattr("backend.api.manager.Scanner", FakeScanner)
    monkeypatch.setattr(main, "manager", replacement)
    with TestClient(main.app) as client:
        assert client.get("/api/health").status_code == 200
        created = client.post("/api/scan", json={"username": "alice"})
        assert created.status_code == 202
        scan_id = created.json()["scan_id"]
        for _ in range(20):
            result = client.get(f"/api/scan/{scan_id}").json()
            if result["status"] != "running":
                break
            asyncio.run(asyncio.sleep(0.01))
        assert result["status"] == "completed" and result["found"] == 1
        assert "Mock" in client.get(f"/api/scan/{scan_id}/export.csv").text
        assert client.get(f"/api/scan/{scan_id}/export.json").json()["found"] == 1
        assert client.get(f"/api/scan/{scan_id}").status_code == 200
