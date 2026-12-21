"""Profile history from the Internet Archive (Wayback Machine CDX + raw snapshots).

For each discovered profile URL: list distinct captures, fetch a few spread over time, extract
the name / bio / contacts each one showed, and diff them against today's profile. Recovers
deleted bios, old display names, removed emails and phone numbers.
"""
from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote

import httpx

from . import phone as phonemod
from .extract import clean_text, extract_emails, parse_html_meta
from .models import Profile

CDX = "https://web.archive.org/cdx/search/cdx?url={url}&output=json&fl=timestamp,original,statuscode,digest&filter=statuscode:200&collapse=digest&limit=300"


def _date(ts: str) -> str:
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}"


def pick_snapshots(rows: list[list[str]], n: int) -> list[list[str]]:
    """Oldest, newest and evenly spaced ones in between."""
    if len(rows) <= n:
        return rows
    idx = sorted({round(i * (len(rows) - 1) / (n - 1)) for i in range(n)})
    return [rows[i] for i in idx]


def _norm(value: str | None) -> str:
    return re.sub(r"\W+", " ", (value or "").lower()).strip()


def _title_name(title: str, platform: str) -> str:
    # "Jane Doe (janedoe) · GitHub" / "Jane Doe - Medium" → "Jane Doe"
    return re.split(r"\s+[·|\-–—]\s+|\s+\(", title or "")[0].strip()


async def snapshot(client: httpx.AsyncClient, ts: str, original: str, region: str) -> dict[str, Any]:
    url = f"https://web.archive.org/web/{ts}id_/{original}"
    r = await client.get(url, follow_redirects=True, timeout=25)
    snap: dict[str, Any] = {"timestamp": ts, "date": _date(ts), "archive_url": f"https://web.archive.org/web/{ts}/{original}", "status": r.status_code}
    if r.status_code >= 400 or "html" not in r.headers.get("content-type", "html"):
        return snap
    html = r.text[:1_000_000]
    meta = parse_html_meta(html)
    visible = clean_text(re.sub(r"<[^>]+>", " ", re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I)), 200_000)
    snap.update({"title": str(meta["title"])[:200], "description": str(meta["description"])[:400],
                 "emails": extract_emails(visible)[:10], "phones": phonemod.find_numbers(visible, region, limit=5) if phonemod.available() else []})
    return snap


def diff(profile: Profile, snaps: list[dict[str, Any]]) -> list[dict[str, str]]:
    changes: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    current_bio, current_name = _norm(profile.bio), _norm(profile.display_name)
    current_contacts = {e.lower() for e in profile.emails} | set(profile.phones)
    for s in snaps:
        if not s.get("title") and not s.get("description"):
            continue
        name = _title_name(s.get("title", ""), profile.platform)
        if name and current_name and _norm(name) not in (current_name, _norm(profile.username)) and current_name not in _norm(name) and ("name", _norm(name)) not in seen:
            seen.add(("name", _norm(name)))
            changes.append({"field": "display name", "old": name, "date": s["date"], "archive_url": s["archive_url"]})
        desc = s.get("description", "")
        if desc and current_bio and _norm(desc)[:60] not in current_bio and current_bio[:60] not in _norm(desc) and ("bio", _norm(desc)[:80]) not in seen:
            seen.add(("bio", _norm(desc)[:80]))
            changes.append({"field": "bio / description", "old": desc[:300], "date": s["date"], "archive_url": s["archive_url"]})
        for c in s.get("emails", []) + s.get("phones", []):
            if c.lower() not in current_contacts and ("contact", c.lower()) not in seen:
                seen.add(("contact", c.lower()))
                changes.append({"field": "phone" if c.startswith("+") else "email", "old": c, "date": s["date"], "archive_url": s["archive_url"]})
    return changes


async def profile_history(client: httpx.AsyncClient, profiles: list[Profile], max_profiles: int = 6, per_profile: int = 4,
                          region: str = "US", log=lambda *_: None) -> list[dict[str, Any]]:
    targets = [p for p in sorted(profiles, key=lambda p: -p.confidence) if p.url and p.source in ("api", "html", "web")]
    seen_urls: set[str] = set()
    picked = []
    for p in targets:
        key = p.url.rstrip("/").lower()
        if key not in seen_urls:
            seen_urls.add(key)
            picked.append(p)
    sem = asyncio.Semaphore(3)

    async def one(p: Profile) -> dict[str, Any] | None:
        async with sem:
            try:
                r = await client.get(CDX.format(url=quote(p.url, safe=":/")), timeout=25)
                rows = r.json()[1:] if r.status_code == 200 and r.text.strip().startswith("[") else []
            except (httpx.HTTPError, ValueError):
                return None
            if not rows:
                return {"platform": p.platform, "username": p.username, "url": p.url, "captures": 0, "snapshots": [], "changes": []}
            chosen = pick_snapshots(rows, per_profile)
            snaps = []
            for ts, original, *_ in chosen:
                try:
                    snaps.append(await asyncio.wait_for(snapshot(client, ts, original, region), timeout=30))
                except (httpx.HTTPError, asyncio.TimeoutError):
                    continue
        changes = diff(p, snaps)
        if changes:
            log(f"HISTORY  {p.platform}: {len(changes)} archived change(s) since {_date(rows[0][0])}", "found")
        return {"platform": p.platform, "username": p.username, "url": p.url, "captures": len(rows), "first": _date(rows[0][0]), "last": _date(rows[-1][0]),
                "snapshots": snaps, "changes": changes}

    results = await asyncio.gather(*(one(p) for p in picked[:max_profiles]))
    return [r for r in results if r]
