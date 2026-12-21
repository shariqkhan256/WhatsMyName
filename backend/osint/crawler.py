"""Identity crawler (SpiderFoot-style spider, scoped to one person).

Starts from URLs the investigation already trusts — websites the person declared on their
profiles, verified/linked accounts, link-in-bio pages, the target domain, and social
profiles surfaced by search — and walks outward breadth-first:

* on the person's **own pages** (personal site, link-in-bio) it follows same-site
  contact / about / CV pages first, then outbound links to their other profiles;
* on **platform pages** (Instagram, TikTok, Telegram …) it reads the public page metadata
  and follows only links the person placed in their bio.

Every page yields evidence: schema.org Person data (name, job, employer, address, sameAs),
emails (including "name [at] domain [dot] com"), mailto:/tel: links, phone numbers,
social-profile links and link-in-bio link lists.

Guard rails: GET only, robots.txt respected, no forms, no login pages, no cookies kept,
depth / page / per-host limits, and pages behind a login wall are recorded as such and skipped.
"""
from __future__ import annotations

import asyncio
import json
import re
from collections import deque
from dataclasses import asdict, dataclass, field
from html import unescape
from typing import Any
from urllib.parse import urljoin, urlparse
from urllib.robotparser import RobotFileParser

import httpx

from . import phone as phonemod
from .enrichers import BROWSER_UA
from .extract import clean_text, domain_of, extract_emails, parse_html_meta
from .models import Profile
from .netintel import tracking_ids
from .search import classify_social, host_is_search_engine

LINK_IN_BIO = {"linktr.ee", "beacons.ai", "bio.link", "carrd.co", "about.me", "lnk.bio", "solo.to", "taplink.cc", "campsite.bio",
               "msha.ke", "linkin.bio", "hoo.be", "allmylinks.com", "bio.site", "linkbio.co", "withkoji.com", "direct.me", "linkfly.to"}
PRIORITY_PATH = re.compile(r"(contact|about|cv|resume|imprint|impressum|team|me|bio|profile|kontakt|links)", re.I)
SKIP_PATH = re.compile(r"(login|signin|sign-in|signup|register|logout|auth|oauth|cart|checkout|wp-admin|\.(?:png|jpe?g|gif|svg|webp|mp4|mp3|zip|pdf|css|js|ico|woff2?)$)", re.I)
LOGIN_WALL = re.compile(r"(authwall|/accounts/login|/login\?|checkpoint/challenge|/signin)", re.I)
OBFUSCATED_EMAIL = re.compile(r"([\w.+-]{1,64})\s*[\[\(\{<]\s*(?:at|@)\s*[\]\)\}>]\s*([\w-]{1,63}(?:\s*[\[\(\{<]\s*(?:dot|\.)\s*[\]\)\}>]\s*[\w-]{1,63})+)", re.I)
UA = f"{BROWSER_UA} WhatsMyName-Local-OSINT-crawler"


@dataclass
class Page:
    url: str
    depth: int
    reason: str
    kind: str  # owner | link-in-bio | platform | domain
    status: int | None = None
    final_url: str | None = None
    title: str = ""
    description: str = ""
    image: str | None = None
    emails: list[str] = field(default_factory=list)
    phones: list[str] = field(default_factory=list)
    social: list[dict[str, str]] = field(default_factory=list)
    person: dict[str, Any] = field(default_factory=dict)
    platform: dict[str, Any] = field(default_factory=dict)
    followed: int = 0
    note: str | None = None
    tracking: list[dict[str, str]] = field(default_factory=list)
    images: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


def deobfuscate_emails(text: str) -> list[str]:
    out = []
    for user, dom in OBFUSCATED_EMAIL.findall(text or ""):
        domain = re.sub(r"\s*[\[\(\{<]\s*(?:dot|\.)\s*[\]\)\}>]\s*", ".", dom)
        out += extract_emails(f"{user}@{domain}")
    return out


def _jsonld_people(html: str) -> list[dict[str, Any]]:
    people: list[dict[str, Any]] = []

    def visit(node: Any) -> None:
        if isinstance(node, list):
            for n in node:
                visit(n)
            return
        if not isinstance(node, dict):
            return
        types = node.get("@type")
        types = types if isinstance(types, list) else [types]
        if "Person" in types:
            addr = node.get("address") or {}
            if isinstance(addr, list):
                addr = addr[0] if addr else {}
            works = node.get("worksFor") or node.get("affiliation") or {}
            if isinstance(works, list):
                works = works[0] if works else {}
            same = node.get("sameAs") or []
            people.append({
                "name": clean_text(node.get("name"), 120) or None, "job_title": clean_text(node.get("jobTitle"), 120) or None,
                "works_for": clean_text(works.get("name") if isinstance(works, dict) else works, 120) or None,
                "location": clean_text(", ".join(str(addr.get(k)) for k in ("addressLocality", "addressRegion", "addressCountry") if isinstance(addr, dict) and addr.get(k)) if isinstance(addr, dict) else addr, 120) or None,
                "email": clean_text(str(node.get("email", "")).replace("mailto:", ""), 120) or None,
                "telephone": clean_text(node.get("telephone"), 40) or None,
                "same_as": [s for s in (same if isinstance(same, list) else [same]) if isinstance(s, str)][:20],
                "image": (node.get("image") or {}).get("url") if isinstance(node.get("image"), dict) else node.get("image") if isinstance(node.get("image"), str) else None,
                "alumni_of": clean_text((node.get("alumniOf") or {}).get("name") if isinstance(node.get("alumniOf"), dict) else node.get("alumniOf"), 120) or None,
            })
        # Deliberately NOT descending into "author"/"creator": an article's author is not the page owner.
        for key in ("@graph", "mainEntity"):
            if key in node:
                visit(node[key])

    for block in re.findall(r'<script[^>]+type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', html, re.S | re.I)[:10]:
        try:
            visit(json.loads(block.strip()))
        except (ValueError, TypeError):
            continue
    return people


def _next_data_links(html: str) -> tuple[list[str], str]:
    """Link-in-bio pages (Linktree and friends) ship their link list as JSON."""
    m = re.search(r'<script id="__NEXT_DATA__"[^>]*>(.*?)</script>', html, re.S)
    if not m:
        return [], ""
    try:
        data = json.loads(m.group(1))
    except ValueError:
        return [], ""
    account = ((data.get("props") or {}).get("pageProps") or {}).get("account") or {}
    links = [l.get("url") for l in account.get("links") or [] if isinstance(l, dict) and str(l.get("url", "")).startswith("http")]
    links += [s.get("url") for s in account.get("socialLinks") or [] if isinstance(s, dict) and str(s.get("url", "")).startswith("http")]
    return links, clean_text(account.get("description"), 300)


def _platform_meta(host: str, meta: dict[str, Any], html: str) -> dict[str, Any]:
    """Public page metadata of well-known platforms → structured fields."""
    title, desc = str(meta.get("title") or ""), str(meta.get("description") or "")
    out: dict[str, Any] = {}
    if host.endswith("instagram.com"):
        m = re.search(r"from (.+?) \(@([\w.]+)\)", desc) or re.match(r"^(.*?)\s*\(@([\w.]+)\)", title)
        if m and m.group(1).strip():
            out["name"], out["handle"] = m.group(1).strip(), m.group(2)
        for key, label in (("followers", "Followers"), ("following", "Following"), ("posts", "Posts")):
            n = re.search(rf"([\d.,]+[KkMm]?)\s+{label}", desc)
            if n:
                out[key] = n.group(1)
    elif host.endswith("tiktok.com"):
        m = re.match(r"^(.*?)\s*\(@([\w.]+)\)", title)
        if m and m.group(1).strip():
            out["name"], out["handle"] = m.group(1).strip(), m.group(2)
        for key, label in (("followers", "Followers"), ("likes", "Likes")):
            n = re.search(rf"([\d.,]+[KkMm]?)\s+{label}", desc)
            if n:
                out[key] = n.group(1)
    elif host == "t.me":
        name = re.search(r'<div class="tgme_page_title"[^>]*>\s*<span[^>]*>(.*?)</span>', html, re.S)
        bio = re.search(r'<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>', html, re.S)
        extra = re.search(r'<div class="tgme_page_extra">(.*?)</div>', html, re.S)
        if name:
            out["name"] = clean_text(re.sub("<[^>]+>", "", name.group(1)), 120)
        if bio:
            out["bio"] = clean_text(re.sub("<[^>]+>", " ", bio.group(1)), 400)
        if extra:
            out["extra"] = clean_text(re.sub("<[^>]+>", "", extra.group(1)), 80)
    elif host.endswith("linkedin.com"):
        t = re.sub(r"\s*\|\s*LinkedIn.*$", "", title).strip()
        parts = [p.strip() for p in re.split(r"\s+[-–—]\s+", t) if p.strip()]
        if parts and "LinkedIn" not in parts[0] and "Sign" not in parts[0]:
            out["name"] = parts[0]
            if len(parts) > 1:
                out["headline"] = parts[1]
            if len(parts) > 2:
                out["company"] = parts[2]
    return out


class Crawler:
    def __init__(self, client: httpx.AsyncClient, *, max_pages: int = 60, max_depth: int = 2, per_host: int = 8,
                 respect_robots: bool = True, concurrency: int = 6, default_region: str = "US", platform_hosts: set[str] | None = None, log=lambda *_: None):
        self.client = client
        self.max_pages, self.max_depth, self.per_host = max_pages, max_depth, per_host
        self.respect_robots, self.default_region = respect_robots, default_region
        self.platform_hosts = platform_hosts or set()
        self.sem = asyncio.Semaphore(concurrency)
        self.log = log
        self._robots: dict[str, RobotFileParser | None] = {}
        self._robots_lock = asyncio.Lock()

    def kind_of(self, url: str) -> str:
        host = domain_of(url)
        root = ".".join(host.split(".")[-2:])
        if host in LINK_IN_BIO or root in LINK_IN_BIO:
            return "link-in-bio"
        if classify_social(url) or host in self.platform_hosts or root in self.platform_hosts:
            return "platform"
        return "owner"

    async def allowed(self, url: str) -> bool:
        if not self.respect_robots:
            return True
        parts = urlparse(url)
        base = f"{parts.scheme}://{parts.netloc}"
        async with self._robots_lock:
            if base not in self._robots:
                rp: RobotFileParser | None = RobotFileParser()
                try:
                    r = await self.client.get(f"{base}/robots.txt", headers={"User-Agent": UA}, timeout=6, follow_redirects=True)
                    if r.status_code == 200 and "text" in r.headers.get("content-type", "text"):
                        rp.parse(r.text.splitlines())
                    else:
                        rp = None  # no robots.txt → allowed
                except httpx.HTTPError:
                    rp = None
                self._robots[base] = rp
        rp = self._robots[base]
        return True if rp is None else rp.can_fetch("*", url)

    async def fetch(self, page: Page) -> tuple[str, list[str]]:
        """Fetch + extract one page. Returns (html, candidate next links)."""
        r = await self.client.get(page.url, headers={"User-Agent": UA, "Accept": "text/html,application/xhtml+xml", "Accept-Language": "en"}, follow_redirects=True, timeout=12)
        page.status, page.final_url = r.status_code, str(r.url)
        if LOGIN_WALL.search(str(r.url)) or r.status_code in (401, 999):
            page.note = "login wall — not collected (passive policy)"
            return "", []
        if r.status_code >= 400:
            page.note = f"HTTP {r.status_code}"
            return "", []
        if "html" not in r.headers.get("content-type", ""):
            page.note = "not an HTML page"
            return "", []
        html = r.text[:1_500_000]
        host = domain_of(page.final_url)
        meta = parse_html_meta(html)
        page.title, page.description = str(meta["title"]), str(meta["description"])
        image = str(meta["image"] or "")
        page.image = urljoin(page.final_url, image) if image else None

        hrefs = [unescape(h) for h in re.findall(r'<a\b[^>]*?href=["\']([^"\'#]+)', html, re.I)]
        visible = re.sub(r"<(script|style)[^>]*>.*?</\1>", " ", html, flags=re.S | re.I)
        visible = clean_text(re.sub(r"<[^>]+>", " ", visible), 300_000)

        emails = [unescape(h)[7:].split("?")[0] for h in hrefs if h.lower().startswith("mailto:")]
        emails += extract_emails(visible) + deobfuscate_emails(visible)
        tel = [h[4:] for h in hrefs if h.lower().startswith("tel:")]
        phones = [p for p in (phonemod.normalise(t, self.default_region) for t in tel) if p]
        if page.kind in ("owner", "link-in-bio", "domain"):  # never harvest numbers from platform chrome
            phones += phonemod.find_numbers(visible, self.default_region, limit=10)
        page.emails = list(dict.fromkeys(e.lower() for e in emails if "@" in e))[:20]
        page.phones = list(dict.fromkeys(phones))[:10]

        # schema.org Person counts only on profile pages or the shallow pages of an owner site
        # (home / about / contact) — never on articles, where it describes the author.
        path = urlparse(page.final_url).path.strip("/")
        profile_like = '"ProfilePage"' in html or path.count("/") == 0 or bool(PRIORITY_PATH.search(path))
        people = _jsonld_people(html) if (page.kind != "platform" and profile_like) or '"ProfilePage"' in html else []
        if people:
            page.person = max(people, key=lambda p: sum(1 for v in p.values() if v))
            if page.person.get("email"):
                page.emails = list(dict.fromkeys(page.emails + extract_emails(page.person["email"])))
            if page.person.get("telephone") and (num := phonemod.normalise(page.person["telephone"], self.default_region)):
                page.phones = list(dict.fromkeys(page.phones + [num]))
        page.platform = _platform_meta(host, meta, html)
        page.tracking = tracking_ids(html)
        if page.kind in ("owner", "domain", "link-in-bio"):  # photos the person published themselves → EXIF candidates
            srcs = re.findall(r'<img\b[^>]*?\ssrc=["\']([^"\']+\.(?:jpe?g|tiff?)(?:\?[^"\']*)?)["\']', html, re.I)
            page.images = list(dict.fromkeys(urljoin(page.final_url, unescape(u)) for u in srcs + ([image] if re.search(r"\.jpe?g", image, re.I) else [])))[:12]

        bio_links, bio_text = _next_data_links(html) if page.kind == "link-in-bio" else ([], "")
        if bio_text and not page.description:
            page.description = bio_text
        absolute = [urljoin(page.final_url, h) for h in hrefs if not h.lower().startswith(("mailto:", "tel:", "javascript:"))]
        candidates = list(dict.fromkeys([*bio_links, *meta["rel_me"], *page.person.get("same_as", []), *absolute]))
        # Social links: on platform pages, only ones inside the bio/description count (the rest is site chrome).
        pool = candidates if page.kind != "platform" else [*meta["rel_me"], *re.findall(r"https?://\S+", page.description), *bio_links]
        for link in pool:
            social = classify_social(link)
            if social and domain_of(link) != host:
                entry = {"platform": social[0], "handle": social[1], "url": link}
                if entry not in page.social:
                    page.social.append(entry)
        page.social = page.social[:30]
        return html, candidates

    async def crawl(self, seeds: list[tuple[str, str]]) -> list[Page]:
        queue: deque[Page] = deque()
        seen: set[str] = set()
        per_host: dict[str, int] = {}
        pages: list[Page] = []

        def enqueue(url: str, depth: int, reason: str, kind: str | None = None) -> None:
            url = url.split("#")[0].rstrip("/")
            if not url.startswith(("http://", "https://")) or url in seen or SKIP_PATH.search(urlparse(url).path) or host_is_search_engine(url):
                return
            seen.add(url)
            queue.append(Page(url, depth, reason, kind or self.kind_of(url)))

        for url, reason in seeds:
            enqueue(url, 0, reason, "domain" if reason.startswith("target domain") else None)

        while queue and len(pages) < self.max_pages:
            batch = []
            while queue and len(batch) < 8 and len(pages) + len(batch) < self.max_pages:
                page = queue.popleft()
                host = domain_of(page.url)
                if per_host.get(host, 0) >= self.per_host:
                    continue
                per_host[host] = per_host.get(host, 0) + 1
                batch.append(page)

            async def one(page: Page) -> tuple[Page, list[str]]:
                async with self.sem:
                    if not await self.allowed(page.url):
                        page.note = "disallowed by robots.txt — skipped"
                        return page, []
                    try:
                        _, links = await self.fetch(page)
                        return page, links
                    except httpx.HTTPError as exc:
                        page.note = f"{type(exc).__name__}"
                        return page, []

            for page, links in await asyncio.gather(*(one(p) for p in batch)):
                pages.append(page)
                if page.depth >= self.max_depth or not links:
                    continue
                host = domain_of(page.final_url or page.url)
                if page.kind in ("owner", "domain") and page.depth == 0:
                    # Only the site's contact/about/CV pages — not its blog posts or docs.
                    same = [l for l in links if domain_of(l) == host and PRIORITY_PATH.search(urlparse(l).path.rsplit("/", 1)[-1] or urlparse(l).path)]
                    for l in same[:5]:
                        enqueue(l, page.depth + 1, f"contact/about page of {host}", page.kind)
                # Outbound: only the person's social profiles (from bios, rel=me, sameAs); a link-in-bio page's
                # whole link list is the person's own, so it is followed in full.
                outbound = [s["url"] for s in page.social] + [l for l in links if domain_of(l) != host and (page.kind == "link-in-bio" or self.kind_of(l) == "link-in-bio")]
                for l in outbound[:15]:
                    enqueue(l, page.depth + 1, f"linked from {host}")
                page.followed = len(outbound[:15])
        if queue:
            self.log(f"Crawler stopped at the {self.max_pages}-page budget with {len(queue)} URLs still queued.", "info")
        return pages


def page_to_profile(page: Page) -> Profile | None:
    """Turn a crawled page with identity evidence into a Profile so correlation can use it."""
    if page.note or not page.status:
        return None
    host = domain_of(page.final_url or page.url)
    person, plat = page.person, page.platform
    social = classify_social(page.final_url or page.url)
    platform_name = social[0] if social else host
    handle = (plat.get("handle") or (social[1] if social else host))
    name = person.get("name") or plat.get("name")
    contacts = page.emails or page.phones or page.social
    # Platform pages only count when they show who the account is; owner pages also count for contacts alone.
    if not (name or person or (page.kind in ("owner", "link-in-bio", "domain") and contacts)):
        return None
    links = [s["url"] for s in page.social]
    p = Profile(platform_name, handle, page.final_url or page.url, name, clean_text(plat.get("bio") or page.description, 400) or None,
                person.get("location"), person.get("works_for") or plat.get("company"), page.final_url if page.kind == "owner" else None,
                page.emails, phones=page.phones, avatar=person.get("image") or page.image, links=links,
                linked_accounts=[{"service": s["platform"], "handle": s["handle"], "url": s["url"]} for s in page.social],
                category="web", source="web",
                stats={k: v for k, v in {"page_kind": page.kind, "crawl_depth": page.depth, "found_via": page.reason,
                                         "job_title": person.get("job_title") or plat.get("headline"), "education": person.get("alumni_of"),
                                         "followers_text": plat.get("followers"), "page_title": page.title}.items() if v})
    return p
