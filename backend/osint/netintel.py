"""Network & site-ownership intelligence (passive).

* Shodan InternetDB  — free, keyless: open ports, CPEs, known CVEs, tags for an IP (data Shodan already scanned).
* Reverse IP         — other domains on the same address (HackerTarget free API), skipped on shared CDNs.
* Tracking IDs       — Google Analytics / GTM / AdSense / Meta Pixel / Hotjar / Clarity / Yandex IDs embedded in
                       pages; one ID on several sites is a classic ownership link.
"""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any
from urllib.parse import quote

import httpx

TRACKERS: list[tuple[str, re.Pattern]] = [
    ("Google Analytics (UA)", re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")),
    ("Google Analytics 4", re.compile(r"(?:gtag/js\?id=|gtag\(\s*['\"]config['\"]\s*,\s*['\"])(G-[A-Z0-9]{6,12})\b")),
    ("Google Tag Manager", re.compile(r"\b(GTM-[A-Z0-9]{4,9})\b")),
    ("Google AdSense", re.compile(r"\b(ca-pub-\d{10,20}|pub-\d{16})\b")),
    ("Meta Pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{10,20})['\"]")),
    ("Hotjar", re.compile(r"hjid\s*[:=]\s*(\d{5,10})")),
    ("Microsoft Clarity", re.compile(r"clarity\.ms/tag/([a-z0-9]{8,12})")),
    ("Yandex Metrica", re.compile(r"\bym\(\s*(\d{6,10})\s*,\s*['\"]init")),
]

SHARED_HOSTING = re.compile(r"cloudflare|fastly|akamai|amazon|aws|cloudfront|google|vercel|netlify|github|automattic|wordpress|wix|squarespace|shopify|azure|microsoft|digitalocean|heroku|incapsula|sucuri", re.I)


def tracking_ids(html: str) -> list[dict[str, str]]:
    out, seen = [], set()
    for kind, pattern in TRACKERS:
        for m in pattern.finditer(html or ""):
            value = m.group(1)
            if value.startswith("pub-"):
                value = "ca-" + value
            if value not in seen:
                seen.add(value)
                out.append({"kind": kind, "id": value})
    return out


def correlate_tracking(by_host: dict[str, list[dict[str, str]]]) -> dict[str, Any]:
    owners: dict[str, set[str]] = defaultdict(set)
    kinds: dict[str, str] = {}
    for host, ids in by_host.items():
        for t in ids:
            owners[t["id"]].add(host)
            kinds[t["id"]] = t["kind"]
    ids = [{"id": i, "kind": kinds[i], "hosts": sorted(h), "search": f"https://www.google.com/search?q=%22{quote(i)}%22"} for i, h in owners.items()]
    ids.sort(key=lambda x: (-len(x["hosts"]), x["id"]))
    return {"ids": ids, "shared": [x for x in ids if len(x["hosts"]) > 1], "hosts_scanned": sorted(by_host)}


async def internetdb(client: httpx.AsyncClient, ip: str) -> dict[str, Any] | None:
    r = await client.get(f"https://internetdb.shodan.io/{quote(ip)}", timeout=15)
    if r.status_code == 404:
        return {"ip": ip, "ports": [], "vulns": [], "cpes": [], "hostnames": [], "tags": [], "note": "not in Shodan's index"}
    r.raise_for_status()
    d = r.json()
    return {"ip": ip, "ports": d.get("ports") or [], "vulns": d.get("vulns") or [], "cpes": d.get("cpes") or [], "hostnames": d.get("hostnames") or [],
            "tags": d.get("tags") or [], "source": "Shodan InternetDB"}


async def reverse_ip(client: httpx.AsyncClient, ip: str, hosting_org: str | None = None, limit: int = 100) -> dict[str, Any]:
    if hosting_org and SHARED_HOSTING.search(hosting_org):
        return {"ip": ip, "domains": [], "skipped": f"shared infrastructure ({hosting_org}) — co-hosted domains are unrelated"}
    r = await client.get(f"https://api.hackertarget.com/reverseiplookup/?q={quote(ip)}", timeout=20)
    text = r.text.strip()
    if r.status_code >= 400 or text.lower().startswith(("error", "api count exceeded")) or "no dns a records" in text.lower():
        return {"ip": ip, "domains": [], "skipped": text[:120] or f"HTTP {r.status_code}"}
    domains = [d.strip().lower() for d in text.splitlines() if d.strip() and "." in d and " " not in d.strip()]
    return {"ip": ip, "domains": domains[:limit], "total": len(domains), "source": "HackerTarget"}
