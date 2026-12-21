"""SQLite persistence: users, sessions, cases, investigations, analyst notes, monitors, alerts
and a tamper-evident (hash-chained) audit log.

One connection guarded by a lock: the console is a single-process app and SQLite serialises
writes anyway. Payloads are stored as JSON blobs; the columns next to them exist for listing.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL COLLATE NOCASE, pw_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')), created_at TEXT NOT NULL, disabled INTEGER NOT NULL DEFAULT 0, last_login TEXT);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS cases (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, engagement_id TEXT, justification TEXT NOT NULL, created_by TEXT NOT NULL,
  created_at TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open');
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY, case_id TEXT REFERENCES cases(id) ON DELETE SET NULL, query TEXT NOT NULL, type TEXT, status TEXT NOT NULL,
  created_by TEXT, justification TEXT, started_at TEXT NOT NULL, finished_at TEXT, exposure INTEGER, found INTEGER, profiles INTEGER,
  monitor_id TEXT, payload TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS inv_case ON investigations(case_id);
CREATE INDEX IF NOT EXISTS inv_started ON investigations(started_at);
CREATE TABLE IF NOT EXISTS notes (
  id INTEGER PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id) ON DELETE CASCADE, inv_id TEXT, author TEXT NOT NULL, text TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS monitors (
  id TEXT PRIMARY KEY, case_id TEXT REFERENCES cases(id) ON DELETE CASCADE, query TEXT NOT NULL, options TEXT NOT NULL, interval_hours REAL NOT NULL,
  created_by TEXT NOT NULL, created_at TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, last_run TEXT, next_run TEXT NOT NULL, last_inv_id TEXT);
CREATE TABLE IF NOT EXISTS alerts (
  id INTEGER PRIMARY KEY, monitor_id TEXT NOT NULL REFERENCES monitors(id) ON DELETE CASCADE, inv_id TEXT, ts TEXT NOT NULL,
  kind TEXT NOT NULL, message TEXT NOT NULL, seen INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY, ts TEXT NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, detail TEXT NOT NULL,
  ip TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""

GENESIS = "0" * 64


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _audit_hash(prev: str, ts: str, actor: str, action: str, target: str | None, detail: str, ip: str | None) -> str:
    canonical = json.dumps([prev, ts, actor, action, target, detail, ip], separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode()).hexdigest()


class Store:
    def __init__(self, path: Path | None = None):
        if path:
            path.parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(str(path) if path else ":memory:", check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.RLock()
        with self.lock:
            self.db.executescript(SCHEMA)

    # ── helpers ──
    def _q(self, sql: str, args: tuple = ()) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(r) for r in self.db.execute(sql, args).fetchall()]

    def _one(self, sql: str, args: tuple = ()) -> dict[str, Any] | None:
        rows = self._q(sql, args)
        return rows[0] if rows else None

    def _x(self, sql: str, args: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            cur = self.db.execute(sql, args)
            self.db.commit()
            return cur

    # ── users & sessions ──
    def user_count(self) -> int:
        return self._one("SELECT COUNT(*) AS n FROM users")["n"]

    def create_user(self, username: str, pw_hash: str, role: str) -> dict[str, Any]:
        cur = self._x("INSERT INTO users (username, pw_hash, role, created_at) VALUES (?,?,?,?)", (username, pw_hash, role, now()))
        return self.user(cur.lastrowid)

    def user(self, user_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM users WHERE id=?", (user_id,))

    def user_by_name(self, username: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM users WHERE username=?", (username,))

    def users(self) -> list[dict[str, Any]]:
        return self._q("SELECT id, username, role, created_at, disabled, last_login FROM users ORDER BY id")

    def update_user(self, user_id: int, **fields: Any) -> None:
        allowed = {k: v for k, v in fields.items() if k in ("role", "disabled", "pw_hash", "last_login")}
        if allowed:
            self._x(f"UPDATE users SET {', '.join(f'{k}=?' for k in allowed)} WHERE id=?", (*allowed.values(), user_id))
        if allowed.get("disabled") or "pw_hash" in allowed:
            self._x("DELETE FROM sessions WHERE user_id=?", (user_id,))

    def delete_user(self, user_id: int) -> None:
        self._x("DELETE FROM users WHERE id=?", (user_id,))

    def create_session(self, token_hash: str, user_id: int, hours: float) -> None:
        self._x("DELETE FROM sessions WHERE expires_at < ?", (now(),))
        self._x("INSERT INTO sessions VALUES (?,?,?,?)", (token_hash, user_id, now(), (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()))

    def session_user(self, token_hash: str) -> dict[str, Any] | None:
        return self._one("SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at > ? AND u.disabled=0", (token_hash, now()))

    def delete_session(self, token_hash: str) -> None:
        self._x("DELETE FROM sessions WHERE token_hash=?", (token_hash,))

    # ── cases ──
    def create_case(self, name: str, justification: str, created_by: str, engagement_id: str | None = None) -> dict[str, Any]:
        case_id = uuid.uuid4().hex[:10]
        self._x("INSERT INTO cases (id, name, engagement_id, justification, created_by, created_at) VALUES (?,?,?,?,?,?)",
                (case_id, name, engagement_id or None, justification, created_by, now()))
        return self.case(case_id)

    def case(self, case_id: str) -> dict[str, Any] | None:
        return self._one("SELECT * FROM cases WHERE id=?", (case_id,))

    def cases(self) -> list[dict[str, Any]]:
        return self._q("""SELECT c.*, (SELECT COUNT(*) FROM investigations i WHERE i.case_id=c.id) AS investigations,
                          (SELECT COUNT(*) FROM notes n WHERE n.case_id=c.id) AS notes,
                          (SELECT MAX(started_at) FROM investigations i WHERE i.case_id=c.id) AS last_activity
                          FROM cases c ORDER BY COALESCE(last_activity, c.created_at) DESC""")

    def update_case(self, case_id: str, **fields: Any) -> None:
        allowed = {k: v for k, v in fields.items() if k in ("name", "status", "engagement_id")}
        if allowed:
            self._x(f"UPDATE cases SET {', '.join(f'{k}=?' for k in allowed)} WHERE id=?", (*allowed.values(), case_id))

    def delete_case(self, case_id: str) -> list[str]:
        ids = [r["id"] for r in self._q("SELECT id FROM investigations WHERE case_id=?", (case_id,))]
        self._x("DELETE FROM investigations WHERE case_id=?", (case_id,))
        self._x("DELETE FROM cases WHERE id=?", (case_id,))
        return ids

    # ── investigations ──
    def save_investigation(self, data: dict[str, Any], case_id: str | None, created_by: str | None, justification: str | None, monitor_id: str | None = None) -> None:
        prof = data.get("profile") or {}
        row = (data["id"], case_id, data["query"], (data.get("target") or {}).get("type"), data["status"], created_by, justification,
               data["started_at"], data.get("finished_at"), (prof.get("exposure") or {}).get("score"), (data.get("sweep") or {}).get("found"),
               len(data.get("profiles") or []), monitor_id, json.dumps(data, default=str))
        self._x("""INSERT INTO investigations (id, case_id, query, type, status, created_by, justification, started_at, finished_at, exposure, found, profiles, monitor_id, payload)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET status=excluded.status, finished_at=excluded.finished_at, exposure=excluded.exposure,
                   found=excluded.found, profiles=excluded.profiles, payload=excluded.payload""", row)

    def investigation(self, inv_id: str) -> dict[str, Any] | None:
        row = self._one("SELECT payload, case_id, created_by, justification, monitor_id FROM investigations WHERE id=?", (inv_id,))
        if not row:
            return None
        data = json.loads(row["payload"])
        data.update({"case_id": row["case_id"], "created_by": row["created_by"], "justification": row["justification"], "monitor_id": row["monitor_id"]})
        return data

    def investigation_meta(self, inv_id: str) -> dict[str, Any] | None:
        return self._one("SELECT id, case_id, query, type, status, created_by, justification, started_at, finished_at, exposure, found, profiles, monitor_id FROM investigations WHERE id=?", (inv_id,))

    def investigations(self, case_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        sql = "SELECT id, case_id, query, type, status, created_by, started_at, finished_at, exposure, found, profiles, monitor_id FROM investigations"
        args: tuple = ()
        if case_id:
            sql, args = sql + " WHERE case_id=?", (case_id,)
        return self._q(sql + " ORDER BY started_at DESC LIMIT ?", (*args, limit))

    def delete_investigation(self, inv_id: str) -> bool:
        return self._x("DELETE FROM investigations WHERE id=?", (inv_id,)).rowcount > 0

    # ── notes ──
    def add_note(self, case_id: str, author: str, text: str, inv_id: str | None = None) -> dict[str, Any]:
        cur = self._x("INSERT INTO notes (case_id, inv_id, author, text, created_at) VALUES (?,?,?,?,?)", (case_id, inv_id, author, text, now()))
        return self._one("SELECT * FROM notes WHERE id=?", (cur.lastrowid,))

    def notes(self, case_id: str) -> list[dict[str, Any]]:
        return self._q("SELECT * FROM notes WHERE case_id=? ORDER BY created_at", (case_id,))

    def note(self, note_id: int) -> dict[str, Any] | None:
        return self._one("SELECT * FROM notes WHERE id=?", (note_id,))

    def delete_note(self, note_id: int) -> None:
        self._x("DELETE FROM notes WHERE id=?", (note_id,))

    # ── monitors & alerts ──
    def create_monitor(self, case_id: str | None, query: str, options: dict[str, Any], interval_hours: float, created_by: str, first_run: str | None = None) -> dict[str, Any]:
        mid = uuid.uuid4().hex[:10]
        nxt = first_run or (datetime.now(timezone.utc) + timedelta(hours=interval_hours)).isoformat()
        self._x("INSERT INTO monitors (id, case_id, query, options, interval_hours, created_by, created_at, next_run) VALUES (?,?,?,?,?,?,?,?)",
                (mid, case_id, query, json.dumps(options), interval_hours, created_by, now(), nxt))
        return self.monitor(mid)

    def monitor(self, mid: str) -> dict[str, Any] | None:
        m = self._one("SELECT * FROM monitors WHERE id=?", (mid,))
        if m:
            m["options"] = json.loads(m["options"])
        return m

    def monitors(self) -> list[dict[str, Any]]:
        rows = self._q("""SELECT m.*, (SELECT COUNT(*) FROM alerts a WHERE a.monitor_id=m.id AND a.seen=0) AS unseen FROM monitors m ORDER BY created_at DESC""")
        for r in rows:
            r["options"] = json.loads(r["options"])
        return rows

    def due_monitors(self) -> list[dict[str, Any]]:
        return [m for m in self.monitors() if m["enabled"] and m["next_run"] <= now()]

    def update_monitor(self, mid: str, **fields: Any) -> None:
        allowed = {k: v for k, v in fields.items() if k in ("enabled", "last_run", "next_run", "last_inv_id", "interval_hours")}
        if allowed:
            self._x(f"UPDATE monitors SET {', '.join(f'{k}=?' for k in allowed)} WHERE id=?", (*allowed.values(), mid))

    def delete_monitor(self, mid: str) -> None:
        self._x("DELETE FROM monitors WHERE id=?", (mid,))

    def add_alert(self, monitor_id: str, inv_id: str | None, kind: str, message: str) -> None:
        self._x("INSERT INTO alerts (monitor_id, inv_id, ts, kind, message) VALUES (?,?,?,?,?)", (monitor_id, inv_id, now(), kind, message))

    def alerts(self, monitor_id: str | None = None, limit: int = 200) -> list[dict[str, Any]]:
        if monitor_id:
            return self._q("SELECT * FROM alerts WHERE monitor_id=? ORDER BY id DESC LIMIT ?", (monitor_id, limit))
        return self._q("SELECT a.*, m.query FROM alerts a JOIN monitors m ON m.id=a.monitor_id ORDER BY a.id DESC LIMIT ?", (limit,))

    def mark_alerts_seen(self, monitor_id: str | None = None) -> None:
        if monitor_id:
            self._x("UPDATE alerts SET seen=1 WHERE monitor_id=?", (monitor_id,))
        else:
            self._x("UPDATE alerts SET seen=1")

    # ── audit log (append-only, hash-chained) ──
    def audit(self, actor: str, action: str, target: str | None = None, detail: dict[str, Any] | None = None, ip: str | None = None) -> dict[str, Any]:
        with self.lock:
            last = self.db.execute("SELECT hash FROM audit ORDER BY id DESC LIMIT 1").fetchone()
            prev = last["hash"] if last else GENESIS
            ts = now()
            body = json.dumps(detail or {}, sort_keys=True, default=str, ensure_ascii=False)
            digest = _audit_hash(prev, ts, actor, action, target, body, ip)
            self.db.execute("INSERT INTO audit (ts, actor, action, target, detail, ip, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?)",
                            (ts, actor, action, target, body, ip, prev, digest))
            self.db.commit()
            return {"ts": ts, "hash": digest}

    def audit_log(self, limit: int = 500, actor: str | None = None, action: str | None = None) -> list[dict[str, Any]]:
        sql, args = "SELECT * FROM audit WHERE 1=1", []
        if actor:
            sql += " AND actor=?"; args.append(actor)
        if action:
            sql += " AND action LIKE ?"; args.append(f"{action}%")
        rows = self._q(sql + " ORDER BY id DESC LIMIT ?", (*args, limit))
        for r in rows:
            r["detail"] = json.loads(r["detail"])
        return rows

    def verify_audit(self) -> dict[str, Any]:
        """Recompute the chain. Any edited, inserted or deleted row breaks it from that point on."""
        prev = GENESIS
        rows = self._q("SELECT * FROM audit ORDER BY id")
        for r in rows:
            expected = _audit_hash(prev, r["ts"], r["actor"], r["action"], r["target"], r["detail"], r["ip"])
            if r["prev_hash"] != prev or r["hash"] != expected:
                return {"valid": False, "entries": len(rows), "broken_at": r["id"], "head": prev}
            prev = r["hash"]
        return {"valid": True, "entries": len(rows), "broken_at": None, "head": prev}

    # ── retention ──
    def purge_older_than(self, days: int) -> list[str]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat()
        ids = [r["id"] for r in self._q("SELECT id FROM investigations WHERE started_at < ? AND status != 'running'", (cutoff,))]
        if ids:
            self._x(f"DELETE FROM investigations WHERE id IN ({','.join('?' * len(ids))})", tuple(ids))
        self._x("DELETE FROM notes WHERE created_at < ?", (cutoff,))
        self._x("DELETE FROM alerts WHERE ts < ?", (cutoff,))
        # cases left with nothing in them disappear too
        self._x("DELETE FROM cases WHERE created_at < ? AND id NOT IN (SELECT DISTINCT case_id FROM investigations WHERE case_id IS NOT NULL) AND id NOT IN (SELECT DISTINCT case_id FROM monitors WHERE case_id IS NOT NULL)", (cutoff,))
        return ids
