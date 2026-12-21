"""Shared fixtures: an isolated in-memory store and a signed-in API client per test."""
from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import backend.main as main
from backend.config import Settings
from backend.monitor import MonitorService
from backend.osint.investigation import InvestigationManager
from backend.store import Store

CSRF = {"X-Requested-With": "osint-console"}
ADMIN = {"username": "admin", "password": "correct-horse-battery-1"}  # test-only credential


@pytest.fixture
def isolated(monkeypatch, tmp_path):
    store = Store(None)
    settings = Settings(db_path=None, store_dir=None, evidence_dir=tmp_path / "evidence")
    mgr = InvestigationManager(settings, [], store)
    monkeypatch.setattr(main, "store", store)
    monkeypatch.setattr(main, "settings", settings)
    monkeypatch.setattr(main, "investigations", mgr)
    monkeypatch.setattr(main, "monitors", MonitorService(store, mgr))
    return store, mgr, settings


@pytest.fixture
def client(isolated):
    with TestClient(main.app, headers=CSRF) as c:
        assert c.post("/api/auth/setup", json=ADMIN).status_code == 200
        yield c
