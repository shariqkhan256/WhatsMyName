"""Organisation reconnaissance for domain targets (authorised engagements).

* GitHub organisation profile + public members
* Employees from public LinkedIn search snippets (CrossLinked method, via the search engine)
* Addresses @domain from PGP keyservers, crawled pages and search results
* Email-format inference (first.last, flast, …) and candidate addresses for discovered staff,
  clearly marked as unverified hypotheses — no SMTP probing
* Code-leak pointers: GitHub code search for the domain next to secret-looking keywords
  (needs GITHUB_TOKEN; returns file locations only, never file contents)
"""
from __future__ import annotations

import os
import re
import unicodedata
from collections import Counter
from typing import Any
from urllib.parse import quote

import httpx

from .extract import extract_emails

FORMATS: dict[str, Any] = {
    "first.last": lambda f, l: f"{f}.{l}", "firstlast": lambda f, l: f"{f}{l}", "flast": lambda f, l: f"{f[0]}{l}", "f.last": lambda f, l: f"{f[0]}.{l}",
    "first_last": lambda f, l: f"{f}_{l}", "first": lambda f, l: f, "last.first": lambda f, l: f"{l}.{f}", "firstl": lambda f, l: f"{f}{l[0]}",
    "lastf": lambda f, l: f"{l}{f[0]}", "first-last": lambda f, l: f"{f}-{l}",
}
LEAK_TERMS = ["password", "passwd", "api_key", "secret", "smtp", "token", "BEGIN RSA PRIVATE KEY", "jdbc:"]
ROLE_RE = re.compile(r"^(info|contact|support|admin|sales|hello|help|office|noreply|no-reply|security|abuse|privacy|jobs|careers|press|marketing|billing|team|webmaster|postmaster|hr)$")


def _ascii(name: str) -> str:
    return re.sub(r"[^a-z]", "", unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower())


def split_name(full: str) -> tuple[str, str] | None:
    parts = [p for p in re.split(r"[\s,]+", full.strip()) if p and not p.endswith(".")]
    if len(parts) < 2:
        return None
    first, last = _ascii(parts[0]), _ascii(parts[-1])
    return (first, last) if first and last else None


def infer_format(emails: list[str], domain: str, names: list[str]) -> dict[str, Any]:
    locals_ = [e.split("@")[0].lower() for e in emails if e.lower().endswith("@" + domain) and not ROLE_RE.match(e.split("@")[0].lower())]
    votes: Counter[str] = Counter()
    examples: dict[str, str] = {}
    for full in names:
        sn = split_name(full)
        if not sn:
            continue
        for fmt, fn in FORMATS.items():
            if fn(*sn) in locals_:
                votes[fmt] += 3
                examples.setdefault(fmt, f"{full} → {fn(*sn)}@{domain}")
    for lp in locals_:  # structural fallback when no name matches
        if re.fullmatch(r"[a-z]+\.[a-z]+", lp):
            votes["first.last"] += 1
        elif re.fullmatch(r"[a-z]\.[a-z]+", lp):
            votes["f.last"] += 1
        elif re.fullmatch(r"[a-z]+_[a-z]+", lp):
            votes["first_last"] += 1
        elif re.fullmatch(r"[a-z]+-[a-z]+", lp):
            votes["first-last"] += 1
    if not votes:
        return {"format": None, "confidence": "none", "evidence": len(locals_), "examples": []}
    best, score = votes.most_common(1)[0]
    total = sum(votes.values())
    conf = "high" if score >= 6 and score / total > 0.7 else "medium" if score >= 3 else "low"
    return {"format": best, "confidence": conf, "evidence": len(locals_), "votes": dict(votes), "examples": [examples[best]] if best in examples else []}


def candidates(fmt: str | None, domain: str, names: list[str], limit: int = 40) -> list[dict[str, str]]:
    if not fmt or fmt not in FORMATS:
        return []
    out = []
    for full in names:
        if sn := split_name(full):
            out.append({"name": full, "email": f"{FORMATS[fmt](*sn)}@{domain}", "status": "hypothesis — unverified"})
    return out[:limit]


async def github_org(client: httpx.AsyncClient, label: str) -> dict[str, Any] | None:
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    r = await client.get(f"https://api.github.com/orgs/{quote(label)}", headers=headers)
    if r.status_code != 200:
        return None
    o = r.json()
    m = await client.get(f"https://api.github.com/orgs/{quote(label)}/public_members?per_page=100", headers=headers)
    members = [x["login"] for x in m.json()] if m.status_code == 200 else []
    return {"login": o.get("login"), "name": o.get("name"), "url": o.get("html_url"), "blog": o.get("blog"), "location": o.get("location"),
            "email": o.get("email"), "public_repos": o.get("public_repos"), "created_at": o.get("created_at"), "public_members": members}


async def pgp_domain(client: httpx.AsyncClient, domain: str) -> list[str]:
    r = await client.get(f"https://keyserver.ubuntu.com/pks/lookup?search={quote('@' + domain)}&op=index&options=mr", timeout=20)
    if r.status_code != 200:
        return []
    from urllib.parse import unquote
    uids = [unquote(line.split(":")[1]) for line in r.text.splitlines() if line.startswith("uid:")]
    return [e for e in extract_emails(" ".join(uids)) if e.lower().endswith("@" + domain)]


async def code_leaks(client: httpx.AsyncClient, domain: str, max_terms: int = 5) -> dict[str, Any]:
    def q(term: str) -> str:
        return quote(f'"{domain}" "{term}"')

    links = [{"term": t, "url": f"https://github.com/search?q={q(t)}&type=code"} for t in LEAK_TERMS]
    token = os.getenv("GITHUB_TOKEN")
    if not token:
        return {"searched": False, "reason": "GitHub code search requires GITHUB_TOKEN — run the links manually", "links": links, "hits": []}
    headers = {"Accept": "application/vnd.github+json", "Authorization": f"Bearer {token}"}
    hits = []
    for term in LEAK_TERMS[:max_terms]:
        r = await client.get(f"https://api.github.com/search/code?q={q(term)}&per_page=10", headers=headers)
        if r.status_code in (403, 429):
            break
        if r.status_code != 200:
            continue
        for item in r.json().get("items") or []:
            hits.append({"term": term, "repo": (item.get("repository") or {}).get("full_name"), "path": item.get("path"), "url": item.get("html_url")})
    return {"searched": True, "links": links, "hits": hits,
            "note": "File locations only. Review them inside the engagement scope and report exposed secrets to the owner."}


async def org_recon(client: httpx.AsyncClient, domain: str, company: str | None, engine, region: str, emails_seen: list[str],
                    max_queries: int = 3, log=lambda *_: None) -> dict[str, Any]:
    from . import phone as phonemod
    from .search import parse_linkedin
    label = domain.split(".")[0]
    company = company or label.capitalize()
    out: dict[str, Any] = {"domain": domain, "company": company}
    try:
        out["github"] = await github_org(client, label)
    except httpx.HTTPError:
        out["github"] = None
    employees: list[dict[str, Any]] = []
    if engine is not None and max_queries:
        dorks = [("employees · LinkedIn", f'site:linkedin.com/in "{company}"'), ("employees · LinkedIn (domain)", f'site:linkedin.com/in "{domain}"'),
                 ("staff emails", f'"@{domain}" -site:{domain}')]
        res = await engine.run(dorks[:max_queries], max_queries, region, phonemod.find_numbers)
        out["search"] = {"provider": res["provider"], "queries": res["queries"], "throttled": res.get("throttled")}
        for h in res["hits"]:
            emails_seen = emails_seen + h.get("emails", [])
            if h.get("platform") == "LinkedIn":
                parsed = h.get("parsed") or parse_linkedin(h.get("title", ""), h.get("snippet", ""))
                if parsed.get("name") and company.lower() in f"{parsed.get('company', '')} {parsed.get('headline', '')} {h.get('snippet', '')}".lower():
                    employees.append({"name": parsed["name"], "headline": parsed.get("headline"), "location": parsed.get("location"), "url": h["url"]})
    try:
        emails_seen = emails_seen + await pgp_domain(client, domain)
    except httpx.HTTPError:
        pass
    addresses = sorted({e.lower() for e in emails_seen if e.lower().endswith("@" + domain)})
    names = [e["name"] for e in employees]
    fmt = infer_format(addresses, domain, names)
    out.update({"employees": employees[:60], "emails": addresses, "email_format": fmt, "candidates": candidates(fmt["format"], domain, names)})
    try:
        out["code_leaks"] = await code_leaks(client, domain)
    except httpx.HTTPError:
        out["code_leaks"] = None
    log(f"Org recon {domain}: {len(employees)} staff from search, {len(addresses)} addresses, format {fmt['format'] or 'unknown'}.", "success")
    return out
