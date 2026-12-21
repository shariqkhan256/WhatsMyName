"""Public activity collection: timestamps (pattern-of-life) and authored text (stylometry, topics).

Only public, unauthenticated endpoints, the same ones a browser shows. Each event:
    {ts, account: "Platform:handle", platform, kind, text, meta}
"""
from __future__ import annotations

import asyncio
import os
import re
from datetime import datetime, timezone
from html import unescape
from typing import Any
from urllib.parse import quote

import httpx

from .enrichers import BROWSER_UA
from .models import Profile, iso_from_unix

PER_SOURCE = 100


def _clean(html: str | None, limit: int = 4000) -> str:
    text = unescape(re.sub(r"<[^>]+>", " ", html or ""))
    text = re.sub(r"https?://\S+", " ", text)
    return re.sub(r"\s+", " ", text).strip()[:limit]


async def _get(client: httpx.AsyncClient, url: str, headers: dict[str, str] | None = None) -> Any | None:
    r = await client.get(url, headers=headers or {}, follow_redirects=True, timeout=15)
    if r.status_code >= 400:
        return None
    return r.json()


async def github(client, p: Profile) -> list[dict[str, Any]]:
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    out = []
    for page in (1, 2, 3):
        data = await _get(client, f"https://api.github.com/users/{quote(p.username)}/events/public?per_page=100&page={page}", headers) or []
        for e in data:
            pl = e.get("payload") or {}
            text = " ".join(c.get("message", "") for c in pl.get("commits") or [])
            text += " " + ((pl.get("comment") or {}).get("body") or "") + " " + ((pl.get("issue") or {}).get("title") or "") + " " + ((pl.get("pull_request") or {}).get("title") or "")
            out.append({"ts": e.get("created_at"), "kind": e.get("type", "event"), "text": _clean(text), "meta": {"repo": (e.get("repo") or {}).get("name")}})
        if len(data) < 100:
            break
    return out


async def hackernews(client, p: Profile) -> list[dict[str, Any]]:
    data = await _get(client, f"https://hn.algolia.com/api/v1/search_by_date?tags=author_{quote(p.username)}&hitsPerPage={PER_SOURCE}") or {}
    return [{"ts": iso_from_unix(h.get("created_at_i")), "kind": "comment" if h.get("comment_text") else "story",
             "text": _clean(h.get("comment_text") or h.get("title") or h.get("story_text")), "meta": {"story": h.get("story_title")}} for h in data.get("hits") or []]


async def reddit(client, p: Profile) -> list[dict[str, Any]]:
    out = []
    for kind in ("comments", "submitted"):
        data = await _get(client, f"https://www.reddit.com/user/{quote(p.username)}/{kind}.json?limit={PER_SOURCE}&raw_json=1", {"User-Agent": BROWSER_UA}) or {}
        for c in (data.get("data") or {}).get("children") or []:
            d = c.get("data") or {}
            out.append({"ts": iso_from_unix(d.get("created_utc")), "kind": "comment" if kind == "comments" else "post",
                        "text": _clean(d.get("body") or f"{d.get('title', '')} {d.get('selftext', '')}"), "meta": {"subreddit": d.get("subreddit")}})
    return out


async def bluesky(client, p: Profile) -> list[dict[str, Any]]:
    data = await _get(client, f"https://public.api.bsky.app/xrpc/app.bsky.feed.getAuthorFeed?actor={quote(p.username)}&limit={PER_SOURCE}&filter=posts_no_replies") or {}
    out = []
    for item in data.get("feed") or []:
        post = item.get("post") or {}
        if (post.get("author") or {}).get("handle") != p.username or item.get("reason"):  # skip reposts
            continue
        rec = post.get("record") or {}
        out.append({"ts": rec.get("createdAt"), "kind": "post", "text": _clean(rec.get("text")), "meta": {"langs": rec.get("langs")}})
    return out


async def mastodon(client, p: Profile) -> list[dict[str, Any]]:
    host = re.sub(r"^https?://([^/]+)/.*$", r"\1", p.url or "https://mastodon.social/") or "mastodon.social"
    acct = await _get(client, f"https://{host}/api/v1/accounts/lookup?acct={quote(p.username.split('@')[0])}")
    if not acct or not acct.get("id"):
        return []
    data = await _get(client, f"https://{host}/api/v1/accounts/{acct['id']}/statuses?limit=40&exclude_reblogs=true") or []
    return [{"ts": s.get("created_at"), "kind": "post", "text": _clean(s.get("content")), "meta": {"language": s.get("language")}} for s in data]


async def codeforces(client, p: Profile) -> list[dict[str, Any]]:
    data = await _get(client, f"https://codeforces.com/api/user.status?handle={quote(p.username)}&from=1&count={PER_SOURCE}") or {}
    return [{"ts": iso_from_unix(s.get("creationTimeSeconds")), "kind": "submission", "text": "", "meta": {"lang": s.get("programmingLanguage")}} for s in data.get("result") or []]


async def devto(client, p: Profile) -> list[dict[str, Any]]:
    data = await _get(client, f"https://dev.to/api/articles?username={quote(p.username)}&per_page=30") or []
    return [{"ts": a.get("published_at"), "kind": "article", "text": _clean(f"{a.get('title', '')}. {a.get('description', '')}"), "meta": {"tags": a.get("tag_list")}} for a in data]


async def stackoverflow(client, p: Profile) -> list[dict[str, Any]]:
    uid = (p.stats or {}).get("user_id")
    if not uid:
        return []
    out = []
    for kind in ("answers", "questions"):
        data = await _get(client, f"https://api.stackexchange.com/2.3/users/{uid}/{kind}?site=stackoverflow&pagesize={PER_SOURCE}&order=desc&sort=creation") or {}
        out += [{"ts": iso_from_unix(x.get("creation_date")), "kind": kind[:-1], "text": _clean(x.get("title")), "meta": {"tags": x.get("tags")}} for x in data.get("items") or []]
    return out


async def medium(client, p: Profile) -> list[dict[str, Any]]:
    return [{"ts": x.get("date"), "kind": "article", "text": x.get("title") or "", "meta": {"tags": x.get("tags")}} for x in (p.stats or {}).get("recent_posts") or []]


COLLECTORS = {"GitHub": github, "Hacker News": hackernews, "Reddit": reddit, "Bluesky": bluesky, "Mastodon": mastodon,
              "Codeforces": codeforces, "dev.to": devto, "Stack Overflow": stackoverflow, "Medium": medium}


async def collect(client: httpx.AsyncClient, profiles: list[Profile], log=lambda *_: None) -> dict[str, Any]:
    events: list[dict[str, Any]] = []
    sources: dict[str, int] = {}

    async def one(p: Profile) -> None:
        try:
            got = await asyncio.wait_for(COLLECTORS[p.platform](client, p), timeout=40)
        except Exception as exc:
            log(f"Activity from {p.platform} failed: {type(exc).__name__}", "warn")
            return
        account = f"{p.platform}:{p.username}"
        got = [dict(e, account=account, platform=p.platform) for e in got if e.get("ts")]
        sources[account] = len(got)
        events.extend(got)

    targets = [p for p in profiles if p.platform in COLLECTORS and p.source == "api"]
    await asyncio.gather(*(one(p) for p in targets[:12]))
    events.sort(key=lambda e: e["ts"])
    return {"events": events, "sources": sources, "collected_at": datetime.now(timezone.utc).isoformat()}
