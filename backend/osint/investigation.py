"""Investigation orchestration.

    1 target analysis ─► 2 username sweep ║ 3 platform APIs (concurrent)
                     ─► 3 page metadata ─► 4 email / phone / domain intel (+ org recon, Shodan, reverse IP)
                     ─► 5 web search + identity crawl + recursive pivots + avatar hashing + tracking IDs
                     ─► 6 deep collection: public activity, Wayback profile history, photo EXIF
                     ─► 7 correlation ─► 8 behavioural analysis + self-audit ─► 9 evidence capture (optional)
"""
from __future__ import annotations

import asyncio
import json
import os
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from backend.config import Settings
from backend.store import Store
from backend.scanner.engine import Scanner
from backend.scanner.models import ResultStatus, SiteDefinition, SiteResult

from . import activity as activitymod
from . import analysis as analysismod
from . import enrichers as E
from . import evidence as evidencemod
from . import exif as exifmod
from . import imagematch
from . import phone as phonemod
from .history import profile_history
from .netintel import correlate_tracking
from .org import org_recon
from .correlate import build_profile, is_platform_host
from .crawler import Crawler, page_to_profile
from .extract import domain_of
from .infra import domain_intel, email_intel
from .models import Profile
from .search import SearchEngine, classify_social, dorks_for, relevant_hit
from .targets import Target, TargetType, classify

PHASES = [
    ("target", "Target analysis"),
    ("accounts", "Username sweep"),
    ("enrich", "Profile enrichment"),
    ("infra", "Email · phone · domain"),
    ("web", "Web search & crawl"),
    ("deep", "Activity · history · images"),
    ("correlate", "Correlation"),
    ("analysis", "Behavioural analysis"),
    ("evidence", "Evidence capture"),
]


def now() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class Options:
    target_type: str = "auto"
    sweep: bool = True            # run the WhatsMyName sweep
    max_usernames: int = 1        # how many candidate usernames get the full sweep
    html_enrich: bool = True      # scrape OpenGraph data from discovered profile pages
    max_html: int = 40
    domain_recon: bool = True
    follow_domains: int = 2       # personal domains discovered on profiles to also recon
    web_search: bool = True       # dork queries through a search engine
    max_queries: int = 8
    crawl: bool = True            # identity crawler
    crawl_pages: int = 50
    crawl_depth: int = 2
    respect_robots: bool = True
    recursive: bool = True        # enrich newly discovered handles (Maigret-style)
    max_recursive: int = 6
    avatar_match: bool = True     # perceptual-hash avatar correlation
    default_region: str = "US"    # for phone numbers written without +country code
    activity: bool = True         # public activity timestamps + text → pattern-of-life, stylometry, topics
    history: bool = True          # Wayback Machine snapshots of discovered profiles
    max_history: int = 6
    exif: bool = True             # EXIF / GPS from photos on the person's own sites
    org_recon: bool = True        # organisation recon for domain targets
    evidence: bool = False        # hashed HTTP bodies + screenshots of the strongest profiles
    max_evidence: int = 15

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "Options":
        data = data or {}
        o = cls(default_region=os.getenv("DEFAULT_REGION", "US"))
        for key in cls.__dataclass_fields__:
            if key in data and data[key] is not None and data[key] != "":
                setattr(o, key, type(getattr(o, key))(data[key]))
        o.max_usernames = max(1, min(o.max_usernames, 5))
        o.max_html = max(0, min(o.max_html, 150))
        o.follow_domains = max(0, min(o.follow_domains, 5))
        o.max_queries = max(0, min(o.max_queries, 25))
        o.crawl_pages = max(1, min(o.crawl_pages, 200))
        o.crawl_depth = max(0, min(o.crawl_depth, 3))
        o.max_recursive = max(0, min(o.max_recursive, 15))
        o.default_region = (o.default_region or "US").upper()[:2]
        o.max_history = max(0, min(o.max_history, 15))
        o.max_evidence = max(1, min(o.max_evidence, 40))
        return o


@dataclass
class Investigation:
    id: str
    query: str
    options: Options
    status: str = "running"
    phase: str = "target"
    started_at: str = field(default_factory=now)
    finished_at: str | None = None
    target: Target | None = None
    phases: dict[str, str] = field(default_factory=lambda: {k: "pending" for k, _ in PHASES})
    log: list[dict[str, str]] = field(default_factory=list)
    sweep_usernames: list[str] = field(default_factory=list)
    sweep_total: int = 0
    results: list[dict[str, Any]] = field(default_factory=list)
    profiles: list[Profile] = field(default_factory=list)
    email: dict[str, Any] | None = None
    phone: dict[str, Any] | None = None
    domains: list[dict[str, Any]] = field(default_factory=list)
    web: dict[str, Any] = field(default_factory=lambda: {"search": None, "pages": [], "pivoted": []})
    profile: dict[str, Any] | None = None
    activity: dict[str, Any] | None = None
    history: list[dict[str, Any]] = field(default_factory=list)
    images: list[dict[str, Any]] = field(default_factory=list)
    org: dict[str, Any] | None = None
    analysis: dict[str, Any] | None = None
    evidence: dict[str, Any] | None = None
    ai: dict[str, Any] | None = None
    case_id: str | None = None
    created_by: str | None = None
    justification: str | None = None
    monitor_id: str | None = None
    task: asyncio.Task | None = field(default=None, repr=False)
    _texts: dict[str, list[str]] = field(default_factory=dict, repr=False)  # authored text, memory-only

    def note(self, message: str, level: str = "info") -> None:
        self.log.append({"t": now(), "level": level, "msg": message})

    def payload(self) -> dict[str, Any]:
        counts = {"FOUND": 0, "NOT FOUND": 0, "ERROR": 0, "RATE LIMITED": 0}
        for r in self.results:
            counts[r["status"]] = counts.get(r["status"], 0) + 1
        done = sum(1 for v in self.phases.values() if v in ("done", "skipped", "failed"))
        sweep_progress = len(self.results) / self.sweep_total if self.sweep_total else 0
        progress = round(((done + (sweep_progress if self.phases["accounts"] == "running" else 0)) / len(PHASES)) * 100)
        return {
            "id": self.id, "query": self.query, "status": self.status, "phase": self.phase, "progress": 100 if self.status == "completed" else min(progress, 99),
            "started_at": self.started_at, "finished_at": self.finished_at, "duration_ms": _duration(self.started_at, self.finished_at),
            "target": self.target.as_dict() if self.target else None, "options": self.options.__dict__,
            "phases": [{"key": k, "label": label, "status": self.phases[k]} for k, label in PHASES],
            "sweep": {"usernames": self.sweep_usernames, "total": self.sweep_total, "completed": len(self.results),
                      "found": counts["FOUND"], "not_found": counts["NOT FOUND"], "errors": counts["ERROR"], "rate_limited": counts["RATE LIMITED"]},
            "results": self.results, "profiles": sorted((p.as_dict() for p in self.profiles), key=lambda p: -p["confidence"]),
            "email": self.email, "phone": self.phone, "domains": self.domains, "web": self.web, "profile": self.profile,
            "activity": self.activity, "history": self.history, "images": self.images, "org": self.org, "analysis": self.analysis,
            "evidence": self.evidence, "ai": self.ai, "case_id": self.case_id, "created_by": self.created_by, "justification": self.justification,
            "monitor_id": self.monitor_id, "log": self.log,
        }


def _duration(start: str, end: str | None) -> int | None:
    if not end:
        return None
    return int((datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() * 1000)


class Investigator:
    """Runs one investigation. Separated from the manager so the CLI can use it directly."""

    def __init__(self, settings: Settings, sites: list[SiteDefinition], client: httpx.AsyncClient | None = None):
        self.settings = settings
        self.engine: SearchEngine | None = None
        self.sites = sites
        self._client = client
        # Every host in the dataset is a platform, never "the person's own website".
        self.platform_hosts = {h for s in sites for u in (s.uri_check, s.uri_pretty or "") if (h := domain_of(u.replace("{account}", "x")))}
        self.platform_hosts |= {".".join(h.split(".")[-2:]) for h in list(self.platform_hosts)}

    async def run(self, inv: Investigation) -> None:
        client = self._client or httpx.AsyncClient(timeout=self.settings.request_timeout, headers={"User-Agent": self.settings.user_agent})
        try:
            await self._target(inv)
            # Platform APIs don't depend on the sweep, so run them alongside it.
            inv.phases["enrich"] = "running"
            await asyncio.gather(self._accounts(inv), self._enrich_api(inv, client))
            await self._enrich_html(inv, client)
            await self._infra(inv, client)
            await self._web(inv, client)
            await self._deep(inv, client)
            await self._correlate(inv)
            await self._analysis(inv)
            await self._evidence(inv, client)
            inv.status = "completed"
            inv.note("Investigation complete.", "success")
        except asyncio.CancelledError:
            inv.status = "cancelled"
            inv.phases[inv.phase] = "failed"
            inv.note("Investigation cancelled by analyst.", "warn")
            raise
        except Exception as exc:
            inv.status = "failed"
            inv.phases[inv.phase] = "failed"
            inv.note(f"Investigation failed during {inv.phase}: {type(exc).__name__}: {exc}", "error")
        finally:
            inv.finished_at = now()
            if self._client is None:
                await client.aclose()

    def _begin(self, inv: Investigation, phase: str) -> None:
        inv.phase = phase
        inv.phases[phase] = "running"

    # ── 1 · target ──
    async def _target(self, inv: Investigation) -> None:
        self._begin(inv, "target")
        inv.target = t = classify(inv.query, inv.options.target_type, inv.options.default_region)
        inv.note(f"Target classified as {t.type.value.upper()}: {t.value}")
        if t.usernames:
            inv.note(f"Candidate usernames: {', '.join(t.usernames[:10])}")
        inv.phases["target"] = "done"

    # ── 2 · WhatsMyName sweep ──
    async def _accounts(self, inv: Investigation) -> None:
        self._begin(inv, "accounts")
        t = inv.target
        assert t
        if not inv.options.sweep or not t.usernames:
            inv.phases["accounts"] = "skipped"
            inv.note("Username sweep skipped.")
            return
        inv.sweep_usernames = t.usernames[: inv.options.max_usernames]
        active = [s for s in self.sites if not s.validation_error]
        inv.sweep_total = len(active) * len(inv.sweep_usernames)
        for username in inv.sweep_usernames:
            inv.note(f"Sweeping {len(active)} sites for '{username}'…")
            started = time.perf_counter()

            async def record(result: SiteResult) -> None:
                inv.results.append(result.as_dict())
                if result.status is ResultStatus.FOUND:
                    inv.note(f"FOUND  {result.site} → {result.profile_url}", "found")

            await Scanner(self.settings, active).scan(username, record)
            found = sum(1 for r in inv.results if r["status"] == "FOUND" and r["username"] == username)
            inv.note(f"Sweep for '{username}' finished in {time.perf_counter() - started:.1f}s — {found} accounts.", "success")
        inv.phases["accounts"] = "done"

    # ── 3 · enrichment ──
    async def _run_enrichers(self, inv: Investigation, client: httpx.AsyncClient, jobs: list[tuple[str, Any, str]], via: str | None = None) -> list[Profile]:
        sem = asyncio.Semaphore(self.settings.max_concurrency)
        added: list[Profile] = []

        async def api(name: str, fn, username: str) -> None:
            async with sem:
                try:
                    profile = await asyncio.wait_for(fn(client, username), timeout=self.settings.request_timeout * 2)
                except E.RateLimited:
                    inv.note(f"{name}: rate limited (set GITHUB_TOKEN for GitHub)", "warn"); return
                except httpx.HTTPStatusError as exc:
                    code = exc.response.status_code
                    inv.note(f"{name}: HTTP {code}{' (blocked by the platform)' if code in (401, 403) else ''} for '{username}'", "warn"); return
                except Exception as exc:
                    inv.note(f"{name}: {type(exc).__name__ or 'error'} for '{username}'", "warn"); return
            if profile and not any(p.platform == profile.platform and p.username.lower() == profile.username.lower() for p in inv.profiles):
                profile.via = via
                inv.profiles.append(profile)
                added.append(profile)
                inv.note(f"ENRICHED  {name}: {profile.display_name or profile.username}" + (f" · {profile.location}" if profile.location else "") + (f"  ({via})" if via else ""), "found")

        await asyncio.gather(*(api(n, fn, u) for n, fn, u in jobs))
        return added

    async def _enrich_api(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        t = inv.target
        assert t
        candidates = t.usernames[: max(inv.options.max_usernames, 5 if t.type is TargetType.FULL_NAME else 1)]
        if candidates:
            inv.note(f"Querying {len(E.ENRICHERS)} platform APIs for {len(candidates)} username(s)…")
            await self._run_enrichers(inv, client, [(n, fn, u) for u in candidates for n, fn in E.ENRICHERS.items()])
            inv.note(f"Platform APIs returned {len(inv.profiles)} profiles.", "success")

    async def _enrich_html(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        self._begin(inv, "enrich")
        sem = asyncio.Semaphore(self.settings.max_concurrency)
        if inv.options.html_enrich:
            have = {(p.platform.lower(), p.username.lower()) for p in inv.profiles}
            pages = [r for r in inv.results if r["status"] == "FOUND" and r["site"] not in E.COVERED_SITES and r.get("profile_url")]
            pages = [r for r in pages if (r["site"].lower(), r["username"].lower()) not in have][: inv.options.max_html]
            if pages:
                inv.note(f"Extracting public metadata from {len(pages)} discovered profile pages…")

                async def html(r: dict[str, Any]) -> None:
                    async with sem:
                        try:
                            p = await asyncio.wait_for(E.html_profile(client, r["site"], r["profile_url"], r["username"], r.get("category", "")), timeout=self.settings.request_timeout * 1.5)
                        except Exception:
                            return
                    if p:
                        inv.profiles.append(p)

                await asyncio.gather(*(html(r) for r in pages))
        inv.note(f"Enrichment produced {len(inv.profiles)} profiles.", "success")
        inv.phases["enrich"] = "done"

    # ── 4 · email / phone / domain ──
    async def _infra(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        self._begin(inv, "infra")
        t = inv.target
        assert t
        ran = False
        if t.phone:
            ran = True
            inv.note(f"Analysing phone number {t.phone} (libphonenumber)…")
            inv.phone = phonemod.analyse(t.phone, inv.options.default_region)
            if inv.phone.get("valid"):
                inv.note(f"{inv.phone['international']}: {inv.phone['line_type']} · {inv.phone.get('carrier') or 'unknown carrier'} · {inv.phone.get('country')}", "found")
                try:
                    if nv := await phonemod.numverify(client, inv.phone["e164"]):
                        inv.phone["numverify"] = nv
                except Exception as exc:
                    inv.note(f"NumVerify failed: {type(exc).__name__}", "warn")
            else:
                inv.note(inv.phone.get("error") or "Number is not valid for its numbering plan.", "warn")
        if t.email:
            ran = True
            inv.note(f"Analysing email {t.email}…")
            inv.email = await email_intel(client, t.email, inv.note)
            if inv.email.get("gravatar"):
                inv.note("Gravatar profile is linked to this email.", "found")
            for key in inv.email.get("pgp_keys") or []:
                inv.note(f"PGP key {key['key_id']}: {', '.join(key['uids'][:3])}", "found")
            for c in inv.email.get("github_commits") or []:
                inv.note(f"Public commits authored with this email: {c['commits']} by {c.get('login') or c.get('name')}", "found")
            if inv.email.get("breaches"):
                inv.note(f"Email appears in {len(inv.email['breaches'])} known breaches.", "found")
        domains: list[str] = []
        if inv.options.domain_recon:
            if t.domain:
                domains.append(t.domain)
            if t.email and inv.email and not inv.email["freemail"] and inv.email["domain"] not in domains:
                domains.append(inv.email["domain"])
            # Follow personal websites the account owner declared (API profiles), not links scraped from pages.
            for p in inv.profiles:
                if p.source != "api":
                    continue
                for url in filter(None, [p.website, *p.links]):
                    host = domain_of(url)
                    if not is_platform_host(host, self.platform_hosts) and host not in domains and len(domains) < 1 + inv.options.follow_domains:
                        domains.append(host)
        for d in domains:
            ran = True
            inv.note(f"Passive recon on domain {d} (DNS, RDAP, CT logs, Wayback, HTTP)…")
            data = await domain_intel(client, d, inv.note)
            inv.domains.append(data)
            if data.get("subdomains"):
                inv.note(f"{d}: {len(data['subdomains'])} subdomains in certificate transparency logs.", "found")
        if inv.options.org_recon and t.domain and inv.domains:
            inv.note(f"Organisation recon on {t.domain} (GitHub org, staff from public search, email format, code-leak pointers)…")
            reg = inv.domains[0].get("registration") or {}
            company = reg.get("registrant_org") or ((inv.domains[0].get("web") or {}).get("title") or "").split("|")[0].split(" - ")[0].strip() or None
            engine = SearchEngine(client, inv.note) if inv.options.web_search else None
            try:
                inv.org = await org_recon(client, t.domain, company if company and len(company) < 60 else None, engine, inv.options.default_region,
                                          [inv.email["email"]] if inv.email else [], max_queries=3 if engine else 0, log=inv.note)
            except Exception as exc:
                inv.note(f"Org recon failed: {type(exc).__name__}", "warn")
        inv.phases["infra"] = "done" if ran else "skipped"

    # ── 5 · web search, crawler, recursive pivots, avatar hashing ──
    async def _web(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        self._begin(inv, "web")
        t = inv.target
        o = inv.options
        assert t
        names = [n for n in [t.full_name, *self._api_names(inv)] if n]
        usernames = list(dict.fromkeys(t.usernames + [p.username for p in inv.profiles if p.source == "api"]))[:6]

        # 5a · search-engine dorking
        if o.web_search:
            dorks = list(phonemod.dorks(inv.phone)) if inv.phone else []
            dorks += dorks_for(t, names[0] if names else None)
            if dorks:
                engine = SearchEngine(client, inv.note)
                inv.note(f"Running {min(len(dorks), o.max_queries)} of {len(dorks)} dorks via {engine.provider}…")
                inv.web["search"] = data = await engine.run(dorks, o.max_queries, o.default_region, phonemod.find_numbers)
                social = [h for h in data["hits"] if h.get("platform")]
                inv.note(f"Search returned {len(data['hits'])} results, {len(social)} social profiles.", "success" if data["hits"] else "info")
                for h in social:
                    if not (t.type is TargetType.PHONE or relevant_hit(h, usernames, names)):
                        continue
                    h["relevant"] = True
                    parsed = h.get("parsed") or {}
                    if parsed.get("name") or h["platform"] in ("LinkedIn", "Instagram"):
                        prof = Profile(h["platform"], h["handle"], h["url"], parsed.get("name"), parsed.get("headline") or h["snippet"][:240] or None,
                                       parsed.get("location"), parsed.get("company"), emails=h["emails"], phones=h["phones"], category="social", source="search",
                                       stats={k: v for k, v in {"education": parsed.get("education"), "experience": parsed.get("experience"),
                                                                "connections": parsed.get("connections"), "followers_text": parsed.get("followers"),
                                                                "found_via": f"search · {h['purpose']}"}.items() if v})
                        if not any(p.url == prof.url for p in inv.profiles):
                            inv.profiles.append(prof)
                            inv.note(f"SEARCH  {h['platform']}: {parsed.get('name') or h['handle']}" + (f" · {parsed['headline']}" if parsed.get("headline") else ""), "found")

        # 5b · recursive pivoting on handles the person published themselves
        if o.recursive:
            await self._recursive(inv, client)

        # 5c · identity crawler
        if o.crawl:
            seeds = self._crawl_seeds(inv)
            if seeds:
                inv.note(f"Crawling from {len(seeds)} seed URLs (depth {o.crawl_depth}, budget {o.crawl_pages} pages, robots.txt {'respected' if o.respect_robots else 'ignored'})…")
                crawler = Crawler(client, max_pages=o.crawl_pages, max_depth=o.crawl_depth, respect_robots=o.respect_robots,
                                  default_region=o.default_region, platform_hosts=self.platform_hosts, log=inv.note)
                pages = await crawler.crawl(seeds)
                inv.web["pages"] = [p.as_dict() for p in pages]
                added = 0
                for page in pages:
                    prof = page_to_profile(page)
                    if prof and not any((p.url or "").rstrip("/") == (prof.url or "").rstrip("/") for p in inv.profiles):
                        inv.profiles.append(prof)
                        added += 1
                    if page.emails or page.phones or page.person:
                        inv.note(f"CRAWL  {page.final_url or page.url}: " + ", ".join(filter(None, [page.person.get("name"), *page.emails[:3], *page.phones[:2]])), "found")
                inv.note(f"Crawled {len(pages)} pages ({sum(1 for p in pages if p.note)} skipped/blocked); {added} pages carried identity evidence.", "success")
            else:
                inv.note("No crawl seeds (no websites, link-in-bio pages or social profiles discovered).")

        # 5d · tracking-ID ownership links (target domain homepage + crawled pages)
        by_host: dict[str, list[dict[str, str]]] = {}
        for d in inv.domains:
            if (d.get("web") or {}).get("tracking"):
                by_host[d["domain"]] = d["web"]["tracking"]
        for pg in inv.web.get("pages") or []:
            if pg.get("tracking"):
                by_host.setdefault(domain_of(pg.get("final_url") or pg["url"]), []).extend(pg["tracking"])
        if by_host:
            inv.web["tracking"] = correlate_tracking(by_host)
            for sh in inv.web["tracking"]["shared"]:
                inv.note(f"TRACKING  {sh['kind']} {sh['id']} is shared by {', '.join(sh['hosts'])} — common owner likely.", "found")

        # 5e · avatar perceptual hashing
        if o.avatar_match and imagematch.available():
            n = await imagematch.hash_avatars(client, inv.profiles, log=inv.note)
            inv.note(f"Hashed {n} avatars for cross-platform image matching.")
        inv.phases["web"] = "done" if (o.web_search or o.crawl or o.recursive) else "skipped"

    def _api_names(self, inv: Investigation) -> list[str]:
        from collections import Counter
        c = Counter(p.display_name for p in inv.profiles if p.source == "api" and p.display_name and p.display_name.lower() != p.username.lower())
        return [n for n, k in c.most_common(2) if k >= 2] or ([inv.email["pgp_keys"][0]["uids"][0].split("<")[0].strip()] if inv.email and inv.email.get("pgp_keys") and inv.email["pgp_keys"][0]["uids"] else [])

    async def _recursive(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        """Enrich handles the person linked to themselves (proofs, profile links, commit identities)."""
        have = {(p.platform.lower(), p.username.lower()) for p in inv.profiles}
        jobs: list[tuple[str, Any, str]] = []
        reasons: dict[tuple[str, str], str] = {}
        candidates: list[tuple[str, str, str]] = []
        for p in list(inv.profiles):
            if p.source not in ("api", "web"):
                continue
            for a in p.linked_accounts:
                svc = (a.get("service") or "").lower()
                if svc in E.SERVICE_ENRICHER:
                    candidates.append((E.SERVICE_ENRICHER[svc], (a.get("handle") or "").lstrip("@"), f"linked from {p.platform}"))
        if inv.email:
            for c in inv.email.get("github_commits") or []:
                if c.get("login"):
                    candidates.append(("GitHub", c["login"], "author of commits made with this email"))
        for name, handle, why in candidates:
            if not handle or (name.lower(), handle.lower()) in have or (name, handle.lower()) in reasons:
                continue
            reasons[(name, handle.lower())] = why
            jobs.append((name, E.ENRICHERS[name], handle))
        jobs = jobs[: inv.options.max_recursive]
        if jobs:
            inv.note(f"Recursive pivot: enriching {len(jobs)} newly discovered handle(s)…")
            added = await self._run_enrichers(inv, client, jobs, via="recursive pivot")
            for p in added:
                p.via = f"recursive pivot — {reasons.get((p.platform, p.username.lower()), 'linked identity')}"
            inv.web["pivoted"] = [{"platform": n, "handle": h, "reason": reasons[(n, h.lower())], "found": any(p.platform == n and p.username.lower() == h.lower() for p in added)} for n, _, h in jobs]

    def _crawl_seeds(self, inv: Investigation) -> list[tuple[str, str]]:
        t = inv.target
        assert t
        seeds: list[tuple[str, str]] = []
        if t.domain and inv.options.domain_recon:
            seeds.append((f"https://{t.domain}", "target domain"))
        if t.type is TargetType.URL:
            seeds.append((t.value, "target URL"))
        for p in inv.profiles:
            if p.source != "api":
                continue
            for url in filter(None, [p.website, *p.links]):
                url = url if "://" in url else f"https://{url}"
                seeds.append((url, f"website listed on {p.platform}"))
            for a in p.linked_accounts:
                if str(a.get("url", "")).startswith("http"):
                    seeds.append((a["url"], f"{a.get('service')} linked from {p.platform}"))
        search = inv.web.get("search") or {}
        for h in search.get("hits") or []:
            if h.get("relevant") and h.get("platform") not in ("LinkedIn", "Facebook"):  # login-walled
                seeds.append((h["url"], f"search result · {h['purpose']}"))
            elif t.type is TargetType.PHONE and not h.get("platform") and h.get("phones"):
                seeds.append((h["url"], "page that mentions the number"))
        for u in t.usernames[:1]:
            seeds.append((f"https://linktr.ee/{u}", "link-in-bio guess"))
        return list(dict.fromkeys(seeds))[:40]

    # ── 6 · deep collection ──
    async def _deep(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        self._begin(inv, "deep")
        o = inv.options
        ran = False

        async def activity() -> None:
            inv.note("Collecting public activity timelines (commits, posts, comments, submissions)…")
            got = await activitymod.collect(client, inv.profiles, log=inv.note)
            for e in got["events"]:
                if e.get("text"):
                    inv._texts.setdefault(e["account"], []).append(e["text"])
            # keep timestamps and metadata in the case file; authored text stays in memory for analysis only
            inv.activity = {"sources": got["sources"], "collected_at": got["collected_at"],
                            "events": [{k: e.get(k) for k in ("ts", "account", "platform", "kind", "meta")} for e in got["events"]]}
            inv.note(f"Activity: {len(got['events'])} timestamped events from {len(got['sources'])} accounts.", "success")

        async def history() -> None:
            inv.note(f"Querying the Wayback Machine for archived versions of up to {o.max_history} profiles…")
            inv.history = await profile_history(client, inv.profiles, o.max_history, 4, o.default_region, inv.note)
            inv.note(f"Profile history: {sum(h['captures'] for h in inv.history)} captures, {sum(len(h['changes']) for h in inv.history)} archived changes.", "success")

        async def images() -> None:
            items = [(img, pg.get("final_url") or pg["url"]) for pg in inv.web.get("pages") or [] for img in pg.get("images") or []]
            items += [(p.avatar, p.url or p.platform) for p in inv.profiles if p.avatar and p.source == "web"]
            if items:
                inv.note(f"Reading EXIF metadata from {min(len(items), 24)} published photos…")
                inv.images = await exifmod.scan_images(client, items, log=inv.note)
                inv.note(f"EXIF: {len(inv.images)} photos carry metadata, {sum(1 for i in inv.images if i.get('gps'))} with GPS.", "success" if inv.images else "info")

        jobs = []
        if o.activity:
            jobs.append(activity())
        if o.history and o.max_history:
            jobs.append(history())
        if o.exif and exifmod.available():
            jobs.append(images())
        for result in await asyncio.gather(*jobs, return_exceptions=True):
            ran = True
            if isinstance(result, Exception):
                inv.note(f"Deep collection step failed: {type(result).__name__}: {result}", "warn")
        inv.phases["deep"] = "done" if ran else "skipped"

    # ── 7 · correlation ──
    async def _correlate(self, inv: Investigation) -> None:
        self._begin(inv, "correlate")
        assert inv.target
        found = [r for r in inv.results if r["status"] == "FOUND"]
        inv.profile = build_profile(inv.target, inv.profiles, found, inv.email, inv.domains, self.platform_hosts,
                                    inv.phases["accounts"] == "done", phone_data=inv.phone, web=inv.web, default_region=inv.options.default_region)
        tl = inv.profile.setdefault("timeline", [])
        for h in inv.history:
            if h.get("first"):
                tl.append({"date": h["first"], "event": f"{h['platform']} profile first archived by the Wayback Machine ({h['captures']} captures)", "source": "Wayback Machine"})
            for c in h.get("changes") or []:
                tl.append({"date": c["date"], "event": f"{h['platform']}: archived {c['field']} “{c['old'][:80]}” (no longer shown)", "source": "Wayback Machine"})
        for img in inv.images:
            if img.get("taken"):
                tl.append({"date": img["taken"][:10].replace(":", "-"), "event": f"Photo taken{' with ' + img['model'] if img.get('model') else ''}" + (" (GPS-tagged)" if img.get("gps") else ""), "source": "EXIF"})
        tl.sort(key=lambda e: str(e.get("date") or ""))
        ident = inv.profile.get("identity") or {}
        inv.profile["reverse_image"] = [{"url": a["url"], "source": a.get("source"), "links": exifmod.reverse_image_links(a["url"])} for a in (ident.get("avatars") or [])[:6] if a.get("url")]
        inv.note(f"Exposure score {inv.profile['exposure']['score']}/100 ({inv.profile['exposure']['level']}); {len(inv.profile['pivots'])} pivots.", "success")
        inv.phases["correlate"] = "done"

    # ── 8 · behavioural analysis ──
    async def _analysis(self, inv: Investigation) -> None:
        self._begin(inv, "analysis")
        ident = (inv.profile or {}).get("identity") or {}
        primary = set(ident.get("primary_cluster") or [])
        in_scope = [p for p in inv.profiles if not primary or p.platform in primary]
        accounts = {f"{p.platform}:{p.username}" for p in in_scope}
        result: dict[str, Any] = {"scope": sorted(accounts), "scope_note": "primary identity cluster" if primary else "all profiles (no cluster asserted)"}
        events = [e for e in (inv.activity or {}).get("events") or [] if e["account"] in accounts]
        claimed = None
        if inv.phone and inv.phone.get("timezones"):
            claimed = {"zone": inv.phone["timezones"][0], "source": "target phone number"}
        elif (zone := analysismod.zone_for_location(ident.get("primary_location"))):
            claimed = {"zone": zone, "source": f"stated location “{ident.get('primary_location')}”"}
        if inv.activity is not None:
            result["pattern_of_life"] = pol = analysismod.pattern_of_life(events, claimed)
            excluded = len((inv.activity or {}).get("events") or []) - len(events)
            pol["excluded_events"] = excluded
            if excluded and not pol.get("enough"):
                pol["verdict"] += (f" {excluded} further events came from same-named accounts outside the primary identity cluster"
                                   " and were excluded, because they may belong to different people.")
            inv.note(f"Pattern of life: {pol['verdict']}", "found" if pol.get("consistency") == "inconsistent" else "info")
            texts = {a: t for a, t in inv._texts.items() if a in accounts}
            result["stylometry"] = analysismod.stylometry(texts)
            for pair in result["stylometry"]["pairs"][:3]:
                if pair["level"] != "weak":
                    inv.note(f"Stylometry: {pair['a']} ↔ {pair['b']} {pair['level']} similarity ({pair['score']}).", "found")
        docs = [p.bio for p in in_scope if p.bio] + [t for a in accounts for t in inv._texts.get(a, [])]
        docs += [r.get("description") or "" for p in in_scope for r in (p.stats or {}).get("recent_repos") or []]
        tags = [t for e in events for t in ((e.get("meta") or {}).get("tags") or []) if isinstance(t, str)]
        tags += [f"r/{(e.get('meta') or {}).get('subreddit')}" for e in events if (e.get("meta") or {}).get("subreddit")]
        langs = [l for p in in_scope for l in (p.stats or {}).get("top_languages") or []]
        result["topics"] = analysismod.topics(docs, tags, langs)
        result["subreddits"] = [{"name": n, "count": c} for n, c in __import__("collections").Counter(
            (e.get("meta") or {}).get("subreddit") for e in events if (e.get("meta") or {}).get("subreddit")).most_common(15)]
        inv.analysis = result
        result["self_audit"] = analysismod.self_audit(inv.payload())
        if inv.profile is not None and (pol := result.get("pattern_of_life")) and pol.get("enough"):
            inv.profile["summary"] = inv.profile.get("summary", "") + f" {pol['verdict']}"
        if inv.profile is not None and result["topics"]["interests"]:
            inv.profile["summary"] += " Main interests: " + ", ".join(i["interest"] for i in result["topics"]["interests"][:3]) + "."
        inv.note(f"Self-audit: {len(result['self_audit']['items'])} exposure findings.", "success")
        inv.phases["analysis"] = "done"

    # ── 9 · evidence ──
    async def _evidence(self, inv: Investigation, client: httpx.AsyncClient) -> None:
        self._begin(inv, "evidence")
        if not inv.options.evidence:
            inv.phases["evidence"] = "skipped"
            return
        items = evidence_items(inv.payload(), inv.options.max_evidence)
        if not items:
            inv.phases["evidence"] = "skipped"
            return
        inv.note(f"Capturing hashed evidence for {len(items)} URLs" + ("" if evidencemod.find_browser() else " (no Chromium browser found — HTTP bodies only)") + "…")
        inv.evidence = await evidencemod.capture(client, inv.id, items, self.settings.evidence_dir, inv.created_by or "cli", inv.note)
        inv.phases["evidence"] = "done"


def evidence_items(data: dict[str, Any], limit: int) -> list[dict[str, str]]:
    primary = set(((data.get("profile") or {}).get("identity") or {}).get("primary_cluster") or [])
    profs = sorted(data.get("profiles") or [], key=lambda p: (p["platform"] not in primary, -p["confidence"]))
    items, seen = [], set()
    for p in profs:
        if p.get("url") and p["url"] not in seen and p["confidence"] >= 30:
            seen.add(p["url"])
            items.append({"url": p["url"], "label": f"{p['platform']} profile @{p['username']} (confidence {p['confidence']})"})
    for pg in (data.get("web") or {}).get("pages") or []:
        u = pg.get("final_url") or pg["url"]
        if pg.get("kind") in ("owner", "link-in-bio") and not pg.get("note") and u not in seen:
            seen.add(u)
            items.append({"url": u, "label": f"{pg['kind']} page ({pg.get('reason')})"})
    return items[:limit]


class InvestigationManager:
    """Owns running investigations (in memory) and persists every case to the SQLite store."""

    def __init__(self, settings: Settings, sites: list[SiteDefinition], store: "Store", legacy_dir: Path | None = None):
        self.settings = settings
        self.sites = sites
        self.store = store
        self.live: dict[str, Investigation] = {}
        for row in store.investigations(limit=10_000):
            if row["status"] == "running":  # the server stopped mid-run
                data = store.investigation(row["id"])
                if data:
                    data["status"] = "interrupted"
                    store.save_investigation(data, row["case_id"], row["created_by"], data.get("justification"), row["monitor_id"])
        if legacy_dir and legacy_dir.exists():
            self._import_legacy(legacy_dir)

    def _import_legacy(self, folder: Path) -> None:
        files = [f for f in folder.glob("*.json")]
        new = []
        for f in files:
            try:
                data = json.loads(f.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if data.get("id") and not self.store.investigation_meta(data["id"]):
                new.append(data)
        if not new:
            return
        case = self.store.create_case("Imported v3 case files", "Imported from the JSON case store of an earlier version.", "system")
        for data in new:
            self.store.save_investigation(data, case["id"], "imported", None)
        self.store.audit("system", "migration.import", case["id"], {"investigations": len(new)})

    def start(self, query: str, options: dict[str, Any] | None = None, user: str = "cli", case_id: str | None = None,
              justification: str | None = None, monitor_id: str | None = None) -> Investigation:
        inv = Investigation(uuid.uuid4().hex[:12], query.strip(), Options.from_dict(options))
        inv.case_id, inv.created_by, inv.justification, inv.monitor_id = case_id, user, justification, monitor_id
        self.live[inv.id] = inv
        self.store.save_investigation(inv.payload(), case_id, user, justification, monitor_id)

        async def runner() -> None:
            try:
                await Investigator(self.settings, self.sites).run(inv)
            finally:
                self._persist(inv)
                if inv.evidence:
                    self.store.audit(user, "evidence.captured", inv.id, {"manifest_sha256": inv.evidence.get("manifest_sha256"), "items": len(inv.evidence.get("items") or [])})
                self.store.audit(user, "investigation.finished", inv.id, {"status": inv.status, "profiles": len(inv.profiles),
                                                                          "exposure": ((inv.profile or {}).get("exposure") or {}).get("score")})
                self.live.pop(inv.id, None)

        inv.task = asyncio.create_task(runner())
        return inv

    def _persist(self, inv: Investigation) -> None:
        self.store.save_investigation(inv.payload(), inv.case_id, inv.created_by, inv.justification, inv.monitor_id)

    def get(self, inv_id: str) -> dict[str, Any] | None:
        if inv_id in self.live:
            return self.live[inv_id].payload()
        return self.store.investigation(inv_id)

    def update(self, inv_id: str, **fields: Any) -> dict[str, Any] | None:
        data = self.store.investigation(inv_id)
        if not data:
            return None
        data.update(fields)
        self.store.save_investigation(data, data.get("case_id"), data.get("created_by"), data.get("justification"), data.get("monitor_id"))
        return data

    def cancel(self, inv_id: str) -> bool:
        inv = self.live.get(inv_id)
        if inv and inv.task and not inv.task.done():
            inv.task.cancel()
            return True
        return False

    def delete(self, inv_id: str) -> bool:
        self.cancel(inv_id)
        self.live.pop(inv_id, None)
        existed = self.store.delete_investigation(inv_id)
        import shutil
        shutil.rmtree(self.settings.evidence_dir / inv_id, ignore_errors=True)
        return existed

    def history(self, case_id: str | None = None) -> list[dict[str, Any]]:
        rows = self.store.investigations(case_id)
        for r in rows:
            if r["id"] in self.live:
                live = self.live[r["id"]]
                r.update({"status": live.status, "found": live.payload()["sweep"]["found"], "profiles": len(live.profiles)})
            r["exposure"] = r.get("exposure")
        return rows
