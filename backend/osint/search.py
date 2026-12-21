"""Search-engine reconnaissance (theHarvester / CrossLinked methodology).

Runs targeted dork queries and mines the results for social profiles, emails and phones.
LinkedIn is not crawled (it requires login); instead the *public search-result title* of
a LinkedIn profile — "Name - Headline - Company | LinkedIn" — is parsed, which is exactly
how CrossLinked and theHarvester collect employee names.

Providers, in order of preference:
  * Google Programmable Search JSON API   (GOOGLE_CSE_KEY + GOOGLE_CSE_ID)
  * Brave Search API                      (BRAVE_API_KEY)
  * DuckDuckGo HTML endpoint              (no key; may throttle — reported, never bypassed)
"""
from __future__ import annotations

import asyncio
import base64
import os
import re
from dataclasses import asdict, dataclass, field
from html import unescape
from typing import Any
from urllib.parse import parse_qs, quote_plus, unquote, urlparse

import httpx

from .enrichers import BROWSER_UA
from .extract import clean_text, domain_of, extract_emails

# (platform, hosts, path regex capturing the handle). Hosts are matched exactly, so
# docs.github.com or help.instagram.com are never mistaken for a person's profile.
SOCIAL_PATTERNS: list[tuple[str, set[str], re.Pattern[str]]] = [
    ("LinkedIn", {"linkedin.com"}, re.compile(r"^/in/([\w\-%.]+)", re.I)),
    ("Instagram", {"instagram.com"}, re.compile(r"^/(?!p/|reel/|reels/|explore/|stories/|accounts/|about/|developer/|legal/)([\w.]{2,30})/?$", re.I)),
    ("Twitter/X", {"twitter.com", "x.com"}, re.compile(r"^/(?!i/|search|hashtag|intent|share|home|explore|settings|tos|privacy)(\w{2,15})/?$", re.I)),
    ("Facebook", {"facebook.com", "fb.com"}, re.compile(r"^/(?!pages/|groups/|events/|sharer|watch|photo|help|policies|privacy|login|marketplace)([\w.]{3,50})/?$", re.I)),
    ("TikTok", {"tiktok.com"}, re.compile(r"^/@([\w.]{2,24})/?$", re.I)),
    ("YouTube", {"youtube.com"}, re.compile(r"^/(?:@|c/|user/)([\w.\-]{2,40})", re.I)),
    ("GitHub", {"github.com"}, re.compile(r"^/(?!orgs/|topics/|search|features|about|pricing|enterprise|marketplace|login|sponsors/|settings|site/|security|apps/|collections)([\w\-]{1,39})/?$", re.I)),
    ("Telegram", {"t.me", "telegram.me"}, re.compile(r"^/(?!s/|joinchat|\+|addstickers)(\w{4,32})/?$", re.I)),
    ("Medium", {"medium.com"}, re.compile(r"^/@([\w.]{2,40})", re.I)),
    ("Reddit", {"reddit.com"}, re.compile(r"^/(?:u|user)/([\w\-]{2,20})", re.I)),
    ("Threads", {"threads.net"}, re.compile(r"^/@([\w.]{2,30})", re.I)),
    ("Keybase", {"keybase.io"}, re.compile(r"^/(\w{2,16})/?$", re.I)),
    ("Mastodon", {"mastodon.social", "infosec.exchange", "hachyderm.io", "fosstodon.org", "mstdn.social"}, re.compile(r"^/@(\w{1,30})/?$", re.I)),
    ("Bluesky", {"bsky.app"}, re.compile(r"^/profile/([\w.\-]{3,60})", re.I)),
]
_MOBILE_PREFIX = re.compile(r"^(?:www|m|mobile|web|[a-z]{2})\.")


@dataclass
class SearchHit:
    title: str
    url: str
    snippet: str
    query: str
    purpose: str
    engine: str
    platform: str | None = None
    handle: str | None = None
    parsed: dict[str, Any] = field(default_factory=dict)
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def classify_social(url: str) -> tuple[str, str] | None:
    try:
        parts = urlparse(url if "://" in url else f"https://{url}")
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    bare = _MOBILE_PREFIX.sub("", host) if host.count(".") >= 2 else host
    for platform, hosts, pattern in SOCIAL_PATTERNS:
        if host in hosts or bare in hosts:
            m = pattern.match(parts.path or "/")
            if m:
                return platform, unquote(m.group(1)).rstrip("/.")
    return None


def parse_linkedin(title: str, snippet: str) -> dict[str, Any]:
    """'Jane Doe - Security Engineer - Acme Corp | LinkedIn' → name / headline / company (+ location from snippet)."""
    t = re.sub(r"\s*[|·]\s*LinkedIn.*$", "", title, flags=re.I).strip()
    parts = [p.strip() for p in re.split(r"\s+[-–—]\s+", t) if p.strip()]
    out: dict[str, Any] = {}
    if parts:
        out["name"] = parts[0]
    if len(parts) >= 2:
        out["headline"] = parts[1]
    if len(parts) >= 3:
        out["company"] = parts[2]
    loc = re.search(r"(?:Location|Lieu|Ubicación|Standort)\s*:\s*([^·|\n]{2,60})", snippet)
    if loc:
        out["location"] = loc.group(1).strip()
    conn = re.search(r"(\d[\d,+]*)\s+(?:connections|followers)", snippet, re.I)
    if conn:
        out["connections"] = conn.group(1)
    edu = re.search(r"Education\s*:\s*([^·|\n]{2,80})", snippet)
    if edu:
        out["education"] = edu.group(1).strip()
    exp = re.search(r"Experience\s*:\s*([^·|\n]{2,80})", snippet)
    if exp:
        out["experience"] = exp.group(1).strip()
    return out


def parse_instagram_snippet(title: str, snippet: str) -> dict[str, Any]:
    """'Jane Doe (@jane) • Instagram photos and videos' + '1,234 Followers, 56 Following, 78 Posts'."""
    out: dict[str, Any] = {}
    m = re.match(r"^(.*?)\s*\(@([\w.]+)\)", title)
    if m and m.group(1).strip():
        out["name"] = m.group(1).strip()
    for key, label in (("followers", "Followers"), ("following", "Following"), ("posts", "Posts")):
        n = re.search(rf"([\d.,]+[KkMm]?)\s+{label}", snippet)
        if n:
            out[key] = n.group(1)
    return out


def _bing_target(url: str) -> str:
    """Unwrap bing.com/ck/a?…&u=a1<base64url> click-tracking links."""
    if "bing.com/ck/a" not in url:
        return url
    u = parse_qs(urlparse(url).query).get("u", [""])[0]
    if u.startswith("a1"):
        try:
            raw = u[2:]
            return base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8", "replace")
        except ValueError:
            pass
    return url


def manual_links(query: str) -> dict[str, str]:
    q = quote_plus(query)
    return {"Google": f"https://www.google.com/search?q={q}", "Bing": f"https://www.bing.com/search?q={q}", "DuckDuckGo": f"https://duckduckgo.com/?q={q}"}


def dorks_for(target, primary_name: str | None = None) -> list[tuple[str, str]]:
    """Dork sets per target type. `target` is a targets.Target."""
    from .targets import TargetType

    q: list[tuple[str, str]] = []
    if target.type is TargetType.PHONE:
        return q  # phone dorks come from phone.dorks()
    if target.email:
        e = target.email
        q += [("email · exact mentions", f'"{e}"'),
              ("email · documents & pastes", f'"{e}" (filetype:pdf OR filetype:doc OR filetype:txt OR site:pastebin.com OR site:github.com)'),
              ("email · social profiles", f'"{e}" (site:linkedin.com OR site:facebook.com OR site:twitter.com OR site:instagram.com)')]
    if target.domain and target.type is TargetType.DOMAIN:
        d = target.domain
        q += [("domain · people (LinkedIn)", f'site:linkedin.com/in "{d.split(".")[0]}"'),
              ("domain · emails", f'"@{d}" -site:{d}'),
              ("domain · exposed documents", f"site:{d} (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:txt)"),
              ("domain · login & admin surfaces", f"site:{d} (inurl:login OR inurl:admin OR intitle:index.of)")]
    for u in target.usernames[:2]:
        q += [(f"username · {u} · LinkedIn", f'site:linkedin.com/in "{u}"'),
              (f"username · {u} · Instagram / TikTok / X", f'"{u}" (site:instagram.com OR site:tiktok.com OR site:x.com OR site:twitter.com)'),
              (f"username · {u} · Facebook / YouTube / Telegram", f'"{u}" (site:facebook.com OR site:youtube.com OR site:t.me)'),
              (f"username · {u} · forums & pastes", f'"{u}" (site:pastebin.com OR site:reddit.com OR site:stackoverflow.com OR inurl:forum)')]
        if target.type is not TargetType.FULL_NAME:
            break
    name = target.full_name or primary_name
    if name:
        q += [("name · LinkedIn", f'site:linkedin.com/in "{name}"'),
              ("name · social media", f'"{name}" (site:instagram.com OR site:facebook.com OR site:x.com OR site:tiktok.com)'),
              ("name · CV / resume", f'"{name}" (resume OR cv OR "curriculum vitae") (filetype:pdf OR filetype:docx)'),
              ("name · news & mentions", f'"{name}" -site:linkedin.com -site:facebook.com')]
    return list(dict.fromkeys(q))


class SearchEngine:
    def __init__(self, client: httpx.AsyncClient, log=lambda *_: None, delay: float = 1.6):
        self.client = client
        self.log = log
        self.delay = delay
        self.blocked_engines: set[str] = set()
        self.google = (os.getenv("GOOGLE_CSE_KEY"), os.getenv("GOOGLE_CSE_ID"))
        self.brave = os.getenv("BRAVE_API_KEY")

    @property
    def provider(self) -> str:
        if all(self.google):
            return "Google CSE"
        if self.brave:
            return "Brave Search"
        free = [e for e in ("DuckDuckGo", "Bing", "Mojeek") if e not in self.blocked_engines]
        return free[0] if free else "none"

    @property
    def blocked(self) -> bool:
        return self.provider == "none"

    async def search(self, query: str, limit: int = 10) -> list[tuple[str, str, str]]:
        """[(title, url, snippet)]"""
        if all(self.google):
            r = await self.client.get("https://www.googleapis.com/customsearch/v1", params={"key": self.google[0], "cx": self.google[1], "q": query, "num": min(limit, 10)})
            r.raise_for_status()
            return [(i.get("title", ""), i.get("link", ""), i.get("snippet", "")) for i in r.json().get("items") or []]
        if self.brave:
            r = await self.client.get("https://api.search.brave.com/res/v1/web/search", params={"q": query, "count": min(limit, 20)},
                                      headers={"X-Subscription-Token": self.brave, "Accept": "application/json"})
            r.raise_for_status()
            return [(i.get("title", ""), i.get("url", ""), clean_text(re.sub("<[^>]+>", "", i.get("description", "")))) for i in (r.json().get("web") or {}).get("results") or []]
        # Keyless engines: use one until it throttles us, then fall back to the next. Never retried or bypassed.
        while self.provider != "none":
            engine = self.provider
            rows = await {"DuckDuckGo": self._duckduckgo, "Bing": self._bing, "Mojeek": self._mojeek}[engine](query, limit)
            if engine in self.blocked_engines:
                continue
            # Engines that detect automation sometimes answer with unrelated "popular" results instead of an error.
            terms = [t.lower() for t in re.findall(r'"([^"]{3,})"', query)]
            if rows and terms and not any(any(t in f"{a} {b} {c}".lower() for t in terms) for a, b, c in rows):
                self._throttled(engine, "returned results unrelated to the query")
                continue
            return rows
        return []

    def _throttled(self, engine: str, why: str = "is throttling automated queries") -> list:
        self.blocked_engines.add(engine)
        nxt = self.provider
        self.log(f"{engine} {why}" + (f" — falling back to {nxt}." if nxt != "none" else
                 " — no keyless engine left; remaining dorks are listed for manual use (set BRAVE_API_KEY or GOOGLE_CSE_KEY for reliable search)."), "warn")
        return []

    async def _bing(self, query: str, limit: int) -> list[tuple[str, str, str]]:
        r = await self.client.get("https://www.bing.com/search", params={"q": query, "count": limit, "setlang": "en"},
                                  headers={"User-Agent": BROWSER_UA, "Accept-Language": "en-US,en;q=0.9"}, follow_redirects=True)
        if r.status_code in (403, 429) or "captcha" in r.text.lower()[:20000] and "b_algo" not in r.text:
            return self._throttled("Bing")
        out = []
        for block in r.text.split('<li class="b_algo"')[1: limit + 1]:
            link = re.search(r'<h2[^>]*>\s*<a[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', block, re.S)
            if not link:
                continue
            snip = re.search(r'<p[^>]*>(.*?)</p>', block, re.S)
            out.append((clean_text(re.sub("<[^>]+>", "", link.group(2))), _bing_target(unescape(link.group(1))), clean_text(re.sub("<[^>]+>", "", snip.group(1) if snip else ""))))
        return out

    async def _mojeek(self, query: str, limit: int) -> list[tuple[str, str, str]]:
        r = await self.client.get("https://www.mojeek.com/search", params={"q": query}, headers={"User-Agent": BROWSER_UA}, follow_redirects=True)
        if r.status_code in (403, 429) or "/captcha" in str(r.url):
            return self._throttled("Mojeek")
        out = []
        for block in re.split(r'<li class="r\d*"', r.text)[1: limit + 1]:
            link = re.search(r'<a[^>]+class="title"[^>]+href="(https?://[^"]+)"[^>]*>(.*?)</a>', block, re.S) or re.search(r'<a[^>]+href="(https?://[^"]+)"[^>]+class="title"[^>]*>(.*?)</a>', block, re.S)
            if not link:
                continue
            snip = re.search(r'<p class="s"[^>]*>(.*?)</p>', block, re.S)
            out.append((clean_text(re.sub("<[^>]+>", "", link.group(2))), unescape(link.group(1)), clean_text(re.sub("<[^>]+>", "", snip.group(1) if snip else ""))))
        return out

    async def _duckduckgo(self, query: str, limit: int) -> list[tuple[str, str, str]]:
        r = await self.client.post("https://html.duckduckgo.com/html/", data={"q": query, "kl": "wt-wt"},
                                   headers={"User-Agent": BROWSER_UA, "Referer": "https://html.duckduckgo.com/"}, follow_redirects=True)
        text = r.text
        if r.status_code in (202, 403, 429) or "anomaly-modal" in text or "Unfortunately, bots" in text:
            return self._throttled("DuckDuckGo")
        results = []
        # Each organic result has exactly one `result__a` anchor; its snippet follows before the next one.
        for block in text.split('class="result__a"')[1: limit * 2 + 1]:
            link = re.match(r'[^>]*?href="([^"]+)"[^>]*>(.*?)</a>', block, re.S)
            if not link:
                continue
            href = unescape(link.group(1))
            if "uddg=" in href:
                href = unquote(parse_qs(urlparse(href if href.startswith("http") else "https:" + href).query).get("uddg", [""])[0])
            if not href.startswith("http") or "duckduckgo.com/y.js" in href:
                continue  # ads
            snippet = re.search(r'class="result__snippet"[^>]*>(.*?)</a>', block, re.S)
            results.append((clean_text(re.sub("<[^>]+>", "", link.group(2))), href, clean_text(re.sub("<[^>]+>", "", snippet.group(1) if snippet else ""))))
            if len(results) >= limit:
                break
        return results

    async def run(self, dorks: list[tuple[str, str]], max_queries: int, default_region: str, find_numbers) -> dict[str, Any]:
        hits: list[SearchHit] = []
        executed: list[dict[str, Any]] = []
        seen: set[str] = set()
        for i, (purpose, query) in enumerate(dorks):
            entry = {"purpose": purpose, "query": query, "links": manual_links(query), "status": "pending", "results": 0}
            executed.append(entry)
            if i >= max_queries or self.blocked:
                entry["status"] = "manual"
                continue
            try:
                rows = await self.search(query)
                entry["status"] = "blocked" if self.blocked else "done"
                entry["engine"] = self.provider
            except Exception as exc:
                entry["status"] = f"error: {type(exc).__name__}"
                self.log(f"Search '{purpose}' failed: {type(exc).__name__}", "warn")
                rows = []
            for title, url, snippet in rows:
                if url in seen:
                    continue
                seen.add(url)
                hit = SearchHit(title, url, snippet, query, purpose, entry.get("engine") or self.provider)
                social = classify_social(url)
                if social:
                    hit.platform, hit.handle = social
                    if hit.platform == "LinkedIn":
                        hit.parsed = parse_linkedin(title, snippet)
                    elif hit.platform == "Instagram":
                        hit.parsed = parse_instagram_snippet(title, snippet)
                hit.emails = extract_emails(f"{title} {snippet}")
                hit.phones = find_numbers(f"{title} {snippet}", default_region)
                hits.append(hit)
                entry["results"] += 1
            if self.provider in ("DuckDuckGo", "Bing", "Mojeek"):
                await asyncio.sleep(self.delay)
        engines = sorted({q.get("engine") for q in executed if q.get("engine") and q["engine"] != "none"})
        return {"provider": ", ".join(engines) or self.provider, "queries": executed, "hits": [h.as_dict() for h in hits],
                "blocked": self.blocked, "throttled": sorted(self.blocked_engines)}


def relevant_hit(hit: dict[str, Any], usernames: list[str], names: list[str]) -> bool:
    """Is a social search hit plausibly the target (handle or name match), rather than a namesake?"""
    handle = (hit.get("handle") or "").lower()
    if handle and any(handle == u.lower() or handle.replace("-", "").replace(".", "").replace("_", "") == re.sub(r"[._-]", "", u.lower()) for u in usernames):
        return True
    name = (hit.get("parsed") or {}).get("name", "")
    nt = set(re.findall(r"[a-z]{2,}", name.lower()))
    for n in names:
        t = set(re.findall(r"[a-z]{2,}", (n or "").lower()))
        if nt and t and len(nt & t) / len(nt | t) >= 0.6:
            return True
    return False


def host_is_search_engine(url: str) -> bool:
    host = domain_of(url)
    return any(s in host for s in ("google.", "bing.com", "duckduckgo.com", "yahoo.com", "yandex.", "baidu.com"))
