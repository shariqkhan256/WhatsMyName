from __future__ import annotations

import asyncio
import csv
import io
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from backend.config import Settings
from backend.scanner.engine import Scanner
from backend.scanner.models import ResultStatus, SiteResult
from backend.scanner.parser import load_sites


@dataclass
class ScanState:
    scan_id: str
    username: str
    total: int
    status: str = "running"
    started_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    finished_at: str | None = None
    results: list[dict[str, Any]] = field(default_factory=list)
    task: asyncio.Task | None = field(default=None, repr=False)

    def payload(self) -> dict[str, Any]:
        counts = {"FOUND": 0, "NOT FOUND": 0, "ERROR": 0, "RATE LIMITED": 0, "SKIPPED": 0}
        for result in self.results:
            counts[result["status"]] = counts.get(result["status"], 0) + 1
        return {
            "scan_id": self.scan_id, "username": self.username, "status": self.status,
            "total": self.total, "completed": len(self.results),
            "found": counts["FOUND"], "not_found": counts["NOT FOUND"],
            "errors": counts["ERROR"], "rate_limited": counts["RATE LIMITED"],
            "skipped": counts["SKIPPED"], "progress": round((len(self.results) / self.total) * 100) if self.total else 100,
            "started_at": self.started_at, "finished_at": self.finished_at,
            "duration_ms": _duration_ms(self.started_at, self.finished_at), "results": self.results,
        }


def _duration_ms(start: str, end: str | None) -> int | None:
    if not end:
        return None
    return int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() * 1000)


class ScanManager:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.sites = load_sites(settings.data_file)
        self.scans: dict[str, ScanState] = {}
        self.history: list[str] = []

    def start(self, username: str) -> ScanState:
        scan_id = uuid.uuid4().hex
        state = ScanState(scan_id, username, len(self.sites))
        self.scans[scan_id] = state
        self.history.insert(0, scan_id)
        state.task = asyncio.create_task(self._run(state))
        return state

    async def _run(self, state: ScanState) -> None:
        async def record(result: SiteResult) -> None:
            state.results.append(result.as_dict())

        try:
            await Scanner(self.settings, self.sites).scan(state.username, record)
            state.status = "completed"
        except asyncio.CancelledError:
            state.status = "cancelled"
            raise
        except Exception as exc:
            state.status = "failed"
            state.results.append(SiteResult("Scanner", state.username, None, None, ResultStatus.ERROR, error=str(exc)).as_dict())
        finally:
            state.finished_at = datetime.now(timezone.utc).isoformat()

    def get(self, scan_id: str) -> ScanState | None:
        return self.scans.get(scan_id)

    def history_payload(self) -> list[dict[str, Any]]:
        return [self.scans[item].payload() for item in self.history if item in self.scans]


def results_csv(state: ScanState) -> str:
    output = io.StringIO()
    fields = ["site", "username", "profile_url", "status", "category", "http_status", "response_time_ms", "error", "method"]
    writer = csv.DictWriter(output, fieldnames=fields)
    writer.writeheader()
    writer.writerows({key: result.get(key) for key in fields} for result in state.results)
    return output.getvalue()
