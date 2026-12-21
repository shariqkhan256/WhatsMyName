"""Continuous monitoring: re-run an investigation on a schedule and alert on changes.

Each run is diffed against the previous one: new or vanished accounts, changed names, bios and
locations, new emails / phone numbers, new breaches, new archived changes and exposure-score moves.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from typing import Any

from backend.store import Store

TICK_SECONDS = 60


def _accounts(data: dict[str, Any]) -> set[str]:
    return {f"{r['site']}|{r['username']}".lower() for r in data.get("results") or [] if r.get("status") == "FOUND"} | \
           {f"{p['platform']}|{p['username']}".lower() for p in data.get("profiles") or []}


def _profiles(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f"{p['platform']}|{p['username']}".lower(): p for p in data.get("profiles") or []}


def _values(data: dict[str, Any], key: str) -> set[str]:
    ident = ((data.get("profile") or {}).get("identity") or {})
    return {str(i["value"]).lower() for i in ident.get(key) or []}


def diff(old: dict[str, Any], new: dict[str, Any]) -> list[tuple[str, str]]:
    alerts: list[tuple[str, str]] = []
    if new.get("status") != "completed":
        return [("run", f"Monitoring run ended with status {new.get('status')}.")]
    added, removed = _accounts(new) - _accounts(old), _accounts(old) - _accounts(new)
    for a in sorted(added)[:25]:
        alerts.append(("new-account", f"New account: {a.replace('|', ' @')}"))
    for a in sorted(removed)[:25]:
        alerts.append(("account-gone", f"Account no longer found: {a.replace('|', ' @')}"))
    po, pn = _profiles(old), _profiles(new)
    for key in sorted(set(po) & set(pn)):
        for field in ("display_name", "bio", "location", "company", "website"):
            a, b = (po[key].get(field) or "").strip(), (pn[key].get(field) or "").strip()
            if a != b and (a or b):
                alerts.append(("profile-change", f"{pn[key]['platform']} @{pn[key]['username']}: {field.replace('_', ' ')} changed from “{a[:80] or '—'}” to “{b[:80] or '—'}”"))
    for key, label in (("emails", "email"), ("phones", "phone number"), ("locations", "location"), ("names", "name")):
        for v in sorted(_values(new, key) - _values(old, key))[:10]:
            alerts.append((f"new-{label.split()[0]}", f"New {label} observed: {v}"))
    ob = {b["name"] for b in (old.get("email") or {}).get("breaches") or []}
    for b in (new.get("email") or {}).get("breaches") or []:
        if b["name"] not in ob:
            alerts.append(("new-breach", f"Email appears in a new breach: {b['name']}"))
    so = ((old.get("profile") or {}).get("exposure") or {}).get("score")
    sn = ((new.get("profile") or {}).get("exposure") or {}).get("score")
    if so is not None and sn is not None and abs(sn - so) >= 5:
        alerts.append(("exposure", f"Exposure score moved {so} → {sn}"))
    return alerts


class MonitorService:
    def __init__(self, store: Store, manager):
        self.store, self.manager = store, manager
        self.task: asyncio.Task | None = None
        self.running: set[str] = set()

    def start(self) -> None:
        if not self.task:
            self.task = asyncio.create_task(self.loop())

    async def stop(self) -> None:
        if self.task:
            self.task.cancel()
            try:
                await self.task
            except (asyncio.CancelledError, Exception):
                pass
            self.task = None

    async def loop(self) -> None:
        while True:
            try:
                for m in self.store.due_monitors():
                    if m["id"] not in self.running:
                        asyncio.create_task(self.run(m))
            except Exception:
                pass
            await asyncio.sleep(TICK_SECONDS)

    async def run(self, m: dict[str, Any]) -> str | None:
        self.running.add(m["id"])
        try:
            now = datetime.now(timezone.utc)
            self.store.update_monitor(m["id"], last_run=now.isoformat(), next_run=(now + timedelta(hours=m["interval_hours"])).isoformat())
            case = self.store.case(m["case_id"]) if m.get("case_id") else None
            inv = self.manager.start(m["query"], {**m["options"], "evidence": False}, user=m["created_by"], case_id=m.get("case_id"),
                                     justification=f"scheduled monitor {m['id']}" + (f" · {case['justification']}" if case else ""), monitor_id=m["id"])
            self.store.audit(m["created_by"], "monitor.run", inv.id, {"monitor": m["id"], "query": m["query"]})
            await inv.task
            new = self.manager.get(inv.id) or {}
            if m.get("last_inv_id") and (old := self.manager.get(m["last_inv_id"])):
                changes = diff(old, new)
                for kind, msg in changes:
                    self.store.add_alert(m["id"], inv.id, kind, msg)
                if not changes:
                    self.store.add_alert(m["id"], inv.id, "no-change", "No changes since the previous run.")
            else:
                self.store.add_alert(m["id"], inv.id, "baseline", f"Baseline captured: {len(new.get('profiles') or [])} profiles, {(new.get('sweep') or {}).get('found', 0)} accounts.")
            self.store.update_monitor(m["id"], last_inv_id=inv.id)
            return inv.id
        finally:
            self.running.discard(m["id"])
