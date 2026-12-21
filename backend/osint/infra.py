"""Email and domain intelligence from passive, public sources.

DNS (DNS-over-HTTPS), RDAP registration data, certificate-transparency logs (crt.sh),
the Wayback Machine and a single homepage request. No port scanning, no brute forcing.
"""
from __future__ import annotations

import asyncio
import os
import re
from typing import Any
from urllib.parse import quote, unquote

import httpx

from .enrichers import BROWSER_UA, gravatar, gravatar_hash
from .netintel import internetdb, reverse_ip, tracking_ids
from .extract import parse_html_meta
from .targets import FREEMAIL

DOH = "https://cloudflare-dns.com/dns-query"
DISPOSABLE = {
    "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com", "temp-mail.org", "yopmail.com", "trashmail.com",
    "sharklasers.com", "getnada.com", "dispostable.com", "maildrop.cc", "throwawaymail.com", "fakeinbox.com", "mintemail.com",
    "mohmal.com", "emailondeck.com", "tempail.com", "burnermail.io", "spamgourmet.com", "mailnesia.com",
}
MAIL_PROVIDERS = {
    "google.com": "Google Workspace", "googlemail.com": "Google Workspace", "outlook.com": "Microsoft 365",
    "protection.outlook.com": "Microsoft 365", "pphosted.com": "Proofpoint", "mimecast.com": "Mimecast",
    "protonmail.ch": "Proton Mail", "zoho.com": "Zoho Mail", "yahoodns.net": "Yahoo", "icloud.com": "iCloud Mail",
    "messagingengine.com": "Fastmail", "secureserver.net": "GoDaddy", "mailgun.org": "Mailgun", "amazonaws.com": "Amazon SES",
}
SECURITY_HEADERS = ("strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy")


async def dns(client: httpx.AsyncClient, name: str, rtype: str) -> list[str]:
    response = await client.get(DOH, params={"name": name, "type": rtype}, headers={"Accept": "application/dns-json"})
    response.raise_for_status()
    return [a["data"].strip('"').replace('" "', "") for a in response.json().get("Answer") or [] if a.get("data")]


async def dns_profile(client: httpx.AsyncClient, domain: str) -> dict[str, Any]:
    types = ("A", "AAAA", "MX", "NS", "TXT", "CAA", "SOA")
    answers = await asyncio.gather(*(dns(client, domain, t) for t in types), dns(client, f"_dmarc.{domain}", "TXT"), return_exceptions=True)
    records = {t: (a if isinstance(a, list) else []) for t, a in zip(types, answers)}
    dmarc = [r for r in (answers[-1] if isinstance(answers[-1], list) else []) if r.lower().startswith("v=dmarc1")]
    spf = [r for r in records["TXT"] if r.lower().startswith("v=spf1")]
    mx_hosts = [r.split()[-1].rstrip(".").lower() for r in records["MX"]]
    providers = sorted({label for host in mx_hosts for suffix, label in MAIL_PROVIDERS.items() if host.endswith(suffix)})
    verifications = sorted({m.group(1) for r in records["TXT"] for m in [re.match(r"^([a-z0-9-]+?)[-_](?:site-)?verification", r, re.I)] if m})
    findings: list[str] = []
    if records["MX"] and not spf:
        findings.append("No SPF record — domain may be spoofable in email.")
    if spf and any(s.rstrip().endswith(("+all", "?all")) for s in spf):
        findings.append("SPF ends in +all/?all — permissive policy.")
    if records["MX"] and not dmarc:
        findings.append("No DMARC record — spoofed mail will not be rejected.")
    elif dmarc and "p=none" in dmarc[0].replace(" ", "").lower():
        findings.append("DMARC policy is p=none (monitor only).")
    if not records["CAA"]:
        findings.append("No CAA record — any CA may issue certificates.")
    return {"records": records, "spf": spf, "dmarc": dmarc, "mail_providers": providers, "site_verifications": verifications, "findings": findings}


async def rdap(client: httpx.AsyncClient, domain: str) -> dict[str, Any] | None:
    response = await client.get(f"https://rdap.org/domain/{quote(domain)}", follow_redirects=True)
    if response.status_code != 200:
        return None
    data = response.json()
    events = {e.get("eventAction"): e.get("eventDate") for e in data.get("events") or []}
    registrar = registrant = None
    for entity in data.get("entities") or []:
        roles = entity.get("roles") or []
        for item in (entity.get("vcardArray") or [None, []])[1]:
            if "registrar" in roles and item[0] == "fn":
                registrar = item[3]
            if "registrant" in roles and item[0] in ("org", "fn") and isinstance(item[3], str) and not re.search(r"redact|privacy|withheld|proxy|protect", item[3], re.I):
                registrant = registrant or item[3]
    return {
        "registrar": registrar, "registrant_org": registrant, "created": events.get("registration"), "expires": events.get("expiration"), "updated": events.get("last changed"),
        "status": data.get("status") or [], "nameservers": [n.get("ldhName", "").lower() for n in data.get("nameservers") or []],
    }


async def ct_subdomains(client: httpx.AsyncClient, domain: str, limit: int = 250) -> dict[str, Any]:
    """Subdomains from certificate-transparency logs: crt.sh, falling back to Cert Spotter."""
    names: set[str] = set()
    source = None
    try:
        response = await client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"}, timeout=25)
        if response.status_code == 200:
            for row in response.json():
                names.update(str(row.get("name_value", "")).splitlines())
            source = "crt.sh"
    except (httpx.HTTPError, ValueError):
        pass
    if source is None:
        response = await client.get("https://api.certspotter.com/v1/issuances",
                                    params={"domain": domain, "include_subdomains": "true", "expand": "dns_names"}, timeout=20)
        response.raise_for_status()
        for row in response.json():
            names.update(row.get("dns_names") or [])
        source = "Cert Spotter"
    clean = {n.strip().lower().lstrip("*.") for n in names}
    return {"source": source, "names": sorted(n for n in clean if n.endswith("." + domain))[:limit]}


async def wayback(client: httpx.AsyncClient, target: str) -> dict[str, Any] | None:
    response = await client.get("https://web.archive.org/cdx/search/cdx", params={"url": target, "output": "json", "limit": 1, "fl": "timestamp,original"}, timeout=20)
    rows = response.json() if response.status_code == 200 and response.text.strip() else []
    if len(rows) < 2:
        return None
    ts = rows[1][0]
    return {"first_capture": f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}", "url": f"https://web.archive.org/web/{ts}/{rows[1][1]}", "history": f"https://web.archive.org/web/*/{target}*"}


async def http_fingerprint(client: httpx.AsyncClient, domain: str) -> dict[str, Any] | None:
    for scheme in ("https", "http"):
        try:
            response = await client.get(f"{scheme}://{domain}", headers={"User-Agent": BROWSER_UA}, follow_redirects=True)
        except httpx.HTTPError:
            continue
        headers = {k.lower(): v for k, v in response.headers.items()}
        meta = parse_html_meta(response.text) if "html" in headers.get("content-type", "") else {}
        generator = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', response.text[:200_000], re.I)
        tech = [v for v in (headers.get("server"), headers.get("x-powered-by"), generator.group(1) if generator else None) if v]
        if "cf-ray" in headers:
            tech.append("Cloudflare")
        if "x-vercel-id" in headers:
            tech.append("Vercel")
        if "x-github-request-id" in headers:
            tech.append("GitHub Pages")
        return {
            "url": str(response.url), "status": response.status_code, "title": meta.get("title"), "description": meta.get("description"),
            "technologies": list(dict.fromkeys(tech)), "missing_security_headers": [h for h in SECURITY_HEADERS if h not in headers],
            "https": str(response.url).startswith("https"), "tracking": tracking_ids(response.text[:2_000_000]),
        }
    return None


async def ip_info(client: httpx.AsyncClient, ip: str) -> dict[str, Any] | None:
    try:
        response = await client.get(f"https://ipinfo.io/{quote(ip)}/json", timeout=8)
        if response.status_code == 200:
            data = response.json()
            return {k: data.get(k) for k in ("ip", "hostname", "city", "region", "country", "org")}
    except httpx.HTTPError:
        pass
    response = await client.get(f"http://ip-api.com/json/{quote(ip)}", params={"fields": "status,query,reverse,city,regionName,country,isp,as"}, timeout=8)
    data = response.json()
    if data.get("status") != "success":
        return None
    return {"ip": data.get("query"), "hostname": data.get("reverse"), "city": data.get("city"), "region": data.get("regionName"),
            "country": data.get("country"), "org": f"{data.get('as', '')} {data.get('isp', '')}".strip()}


async def domain_intel(client: httpx.AsyncClient, domain: str, log=lambda *_: None) -> dict[str, Any]:
    async def safe(name: str, coro):
        try:
            return await coro
        except Exception as exc:  # each source fails independently
            log(f"{name} lookup failed for {domain}: {type(exc).__name__}", "warn")
            return None

    dns_data, reg, subs, archive, web = await asyncio.gather(
        safe("DNS", dns_profile(client, domain)), safe("RDAP", rdap(client, domain)), safe("Certificate transparency", ct_subdomains(client, domain)),
        safe("Wayback", wayback(client, domain)), safe("HTTP", http_fingerprint(client, domain)),
    )
    hosting = exposure = cohosted = None
    if dns_data and dns_data["records"]["A"]:
        ip = dns_data["records"]["A"][0]
        hosting = await safe("IP info", ip_info(client, ip))
        exposure, cohosted = await asyncio.gather(safe("Shodan InternetDB", internetdb(client, ip)),
                                                  safe("Reverse IP", reverse_ip(client, ip, (hosting or {}).get("org"))))
        if exposure and (exposure["ports"] or exposure["vulns"]):
            log(f"{domain}: Shodan InternetDB lists ports {', '.join(map(str, exposure['ports'][:10]))}" + (f" and {len(exposure['vulns'])} CVEs" if exposure["vulns"] else ""), "found")
    return {"domain": domain, "dns": dns_data, "registration": reg, "subdomains": (subs or {}).get("names", []), "subdomain_source": (subs or {}).get("source"),
            "wayback": archive, "web": web, "hosting": hosting, "exposure": exposure, "reverse_ip": cohosted}


async def email_intel(client: httpx.AsyncClient, email: str, log=lambda *_: None) -> dict[str, Any]:
    local, domain = email.lower().split("@", 1)
    result: dict[str, Any] = {
        "email": email, "local_part": local, "domain": domain, "freemail": domain in FREEMAIL, "disposable": domain in DISPOSABLE,
        "plus_alias": "+" in local, "gravatar": None, "mx": [], "deliverable_domain": None, "breaches": None,
    }
    try:
        result["mx"] = await dns(client, domain, "MX")
        result["deliverable_domain"] = bool(result["mx"])
    except Exception as exc:
        log(f"MX lookup failed for {domain}: {type(exc).__name__}", "warn")
    try:
        profile = await gravatar(client, gravatar_hash(email))
        result["gravatar"] = profile.as_dict() if profile else None
    except Exception as exc:
        log(f"Gravatar lookup failed: {type(exc).__name__}", "warn")
    if key := os.getenv("HIBP_API_KEY"):
        try:
            response = await client.get(f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}", params={"truncateResponse": "false"},
                                        headers={"hibp-api-key": key, "User-Agent": "WhatsMyName-Local-OSINT"})
            if response.status_code == 404:
                result["breaches"] = []
            elif response.status_code == 200:
                result["breaches"] = [{"name": b["Name"], "date": b.get("BreachDate"), "data": b.get("DataClasses", [])} for b in response.json()]
        except Exception as exc:
            log(f"HIBP lookup failed: {type(exc).__name__}", "warn")
    elif result["breaches"] is None:
        try:
            result["breaches"] = await xposedornot(client, email)
            result["breach_source"] = "XposedOrNot"
        except Exception as exc:
            log(f"XposedOrNot lookup failed: {type(exc).__name__}", "warn")
    else:
        result["breach_source"] = "Have I Been Pwned"
    for key, fn in (("pgp_keys", pgp_identities), ("github_commits", github_commit_identities)):
        try:
            result[key] = await fn(client, email)
        except Exception as exc:
            result[key] = []
            log(f"{key.replace('_', ' ')} lookup failed: {type(exc).__name__}", "warn")
    return result


async def xposedornot(client: httpx.AsyncClient, email: str) -> list[dict[str, Any]] | None:
    """Free breach-exposure lookup (no key). Returns [] when the address is in no known breach."""
    r = await client.get(f"https://api.xposedornot.com/v1/check-email/{quote(email)}", timeout=12)
    if r.status_code == 404:
        return []
    if r.status_code != 200:
        return None
    data = r.json()
    if data.get("Error"):
        return []
    names = [n for group in data.get("breaches") or [] for n in (group if isinstance(group, list) else [group])]
    return [{"name": n, "date": None, "data": []} for n in names if isinstance(n, str)]


async def pgp_identities(client: httpx.AsyncClient, email: str) -> list[dict[str, Any]]:
    """Public PGP keys for an address. Key UIDs often carry the full real name and other addresses."""
    r = await client.get("https://keyserver.ubuntu.com/pks/lookup", params={"search": email, "op": "index", "options": "mr"}, timeout=12)
    if r.status_code != 200:
        return []
    keys: list[dict[str, Any]] = []
    for line in r.text.splitlines():
        f = line.split(":")
        if f[0] == "pub" and len(f) > 4:
            created = f[4]
            keys.append({"key_id": f[1][-16:], "created": _unix_date(created), "uids": []})
        elif f[0] == "uid" and keys and len(f) > 1:
            keys[-1]["uids"].append(unquote(f[1]))
    return keys[:10]


async def github_commit_identities(client: httpx.AsyncClient, email: str) -> list[dict[str, Any]]:
    """Public commits authored with this email → GitHub login(s) and the author name used in git."""
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    r = await client.get("https://api.github.com/search/commits", params={"q": f"author-email:{email}", "per_page": 30, "sort": "author-date"}, headers=headers, timeout=12)
    if r.status_code != 200:
        return []
    seen: dict[str, dict[str, Any]] = {}
    for item in r.json().get("items") or []:
        author = (item.get("commit") or {}).get("author") or {}
        login = (item.get("author") or {}).get("login")
        key = login or author.get("name") or "?"
        entry = seen.setdefault(key, {"login": login, "name": author.get("name"), "commits": 0, "first": author.get("date"), "last": author.get("date"), "repos": []})
        entry["commits"] += 1
        d = author.get("date") or ""
        entry["first"] = min(entry["first"] or d, d) or None
        entry["last"] = max(entry["last"] or d, d) or None
        repo = (item.get("repository") or {}).get("full_name")
        if repo and repo not in entry["repos"] and len(entry["repos"]) < 5:
            entry["repos"].append(repo)
    return list(seen.values())


def _unix_date(value: str) -> str | None:
    from .models import iso_from_unix
    return iso_from_unix(value) if value and value.isdigit() else None
