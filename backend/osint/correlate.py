"""Correlate everything we gathered into one identity profile.

The scoring is deliberately simple and explainable — every point a profile earns has a
reason string attached — because in OSINT a confident-looking but unexplained score is
worse than none.
"""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import Any

from . import imagematch
from . import phone as phonemod
from .extract import domain_of, extract_emails, extract_urls
from .models import Profile
from .targets import FREEMAIL, Target

LINK_HOST_PLATFORMS = {
    "github.com": "GitHub", "gitlab.com": "GitLab", "twitter.com": "Twitter/X", "x.com": "Twitter/X", "linkedin.com": "LinkedIn",
    "instagram.com": "Instagram", "facebook.com": "Facebook", "youtube.com": "YouTube", "reddit.com": "Reddit", "keybase.io": "Keybase",
    "medium.com": "Medium", "dev.to": "dev.to", "bsky.app": "Bluesky", "t.me": "Telegram", "tiktok.com": "TikTok", "twitch.tv": "Twitch",
}
SOCIAL_HOSTS = set(LINK_HOST_PLATFORMS) | {"mastodon.social", "hachyderm.io", "infosec.exchange", "linktr.ee", "about.me", "blogger.com",
                                            "wordpress.com", "tumblr.com", "google.com", "apple.com", "microsoft.com", "amazon.com", "wikipedia.org"}


def is_platform_host(host: str, platform_hosts: set[str] | frozenset[str] = frozenset()) -> bool:
    """True when a host belongs to a public platform rather than to the person (their own site)."""
    if not host:
        return True
    root = ".".join(host.split(".")[-2:])
    known = SOCIAL_HOSTS | set(platform_hosts)
    return host in known or root in known


def _norm(value: str) -> str:
    return re.sub(r"[^a-z0-9 ]+", "", (value or "").lower()).strip()


def _tokens(value: str) -> set[str]:
    return {t for t in _norm(value).split() if len(t) > 1}


def _similar(a: str, b: str) -> bool:
    ta, tb = _tokens(a), _tokens(b)
    return bool(ta and tb) and len(ta & tb) / len(ta | tb) >= 0.5


def _tally(items: list[tuple[str, str]], key=_norm) -> list[dict[str, Any]]:
    """[(value, source)] → [{value, sources, count}] grouped on a normalised key, most-attested first."""
    groups: dict[str, dict[str, Any]] = {}
    for value, source in items:
        if not value or not str(value).strip():
            continue
        k = key(str(value))
        if not k:
            continue
        g = groups.setdefault(k, {"value": str(value).strip(), "sources": []})
        if source not in g["sources"]:
            g["sources"].append(source)
    out = [{**g, "count": len(g["sources"])} for g in groups.values()]
    return sorted(out, key=lambda g: -g["count"])


def _location_key(value: str) -> str:
    return _norm(value.split(",")[0])


def build_profile(target: Target, profiles: list[Profile], found_sites: list[dict[str, Any]],
                  email_data: dict[str, Any] | None, domains: list[dict[str, Any]], platform_hosts: set[str] | frozenset[str] = frozenset(),
                  sweep_ran: bool = True, phone_data: dict[str, Any] | None = None, web: dict[str, Any] | None = None,
                  default_region: str = "US") -> dict[str, Any]:
    names, locations, companies, emails, phones, avatars, websites = [], [], [], [], [], [], []
    region = default_region
    linked: dict[str, dict[str, Any]] = {}

    for p in profiles:
        src = p.platform
        if _real_name(p):
            names.append((p.display_name, src))
        for n in p.stats.get("commit_author_names") or []:
            names.append((n, f"{src} commits"))
        if p.location:
            locations.append((p.location, src))
        if p.company:
            companies.append((p.company, src))
        if p.stats.get("job_title"):
            companies.append((p.stats["job_title"], f"{src} (title)"))
        text_blob = " ".join(filter(None, [p.bio or ""]))
        for e in set(p.emails) | set(extract_emails(text_blob)):
            emails.append((e, src))
        p.phones = list(dict.fromkeys([*(phonemod.normalise(x, region) or x for x in p.phones), *phonemod.find_numbers(text_blob, region)]))
        for ph in p.phones:
            phones.append((ph, src))
        if p.avatar:
            avatars.append({"url": p.avatar, "source": src})
        for url in filter(None, [p.website, *p.links, *extract_urls(text_blob)]):
            websites.append((url if "://" in url else f"https://{url}", src))
        for acct in p.linked_accounts:
            key = f"{acct.get('service','').lower()}:{acct.get('handle','').lower()}"
            entry = linked.setdefault(key, {**acct, "sources": []})
            if src not in entry["sources"]:
                entry["sources"].append(src)

    if target.full_name:
        names.append((target.full_name, "analyst input"))
    if target.email:
        emails.append((target.email, "analyst input"))
    if target.phone:
        phones.append((target.phone, "analyst input"))
    if email_data:
        for key in email_data.get("pgp_keys") or []:
            for uid in key.get("uids") or []:
                name = uid.split("<")[0].strip().strip('"')
                if name and "@" not in name:
                    names.append((name, "PGP key"))
                emails += [(e, "PGP key") for e in extract_emails(uid)]
        for c in email_data.get("github_commits") or []:
            if c.get("name"):
                names.append((c["name"], "git commits (email)"))
    if email_data and email_data.get("gravatar"):
        g = email_data["gravatar"]
        if g.get("display_name"):
            names.append((g["display_name"], "Gravatar (email)"))
        if g.get("location"):
            locations.append((g["location"], "Gravatar (email)"))
        if g.get("avatar"):
            avatars.append({"url": g["avatar"], "source": "Gravatar (email)"})

    # Websites that point at a social platform are really linked accounts.
    other_sites = []
    for url, src in websites:
        host = domain_of(url)
        platform = next((label for h, label in LINK_HOST_PLATFORMS.items() if host == h or host.endswith("." + h)), None)
        if platform:
            handle = url.rstrip("/").rsplit("/", 1)[-1].lstrip("@")
            key = f"{platform.lower()}:{handle.lower()}"
            entry = linked.setdefault(key, {"service": platform, "handle": handle, "url": url, "sources": []})
            if src not in entry["sources"]:
                entry["sources"].append(src)
        else:
            other_sites.append((url, src))

    name_tally = _tally(names)
    loc_tally = _tally(locations, _location_key)
    email_sources = {e["value"].lower(): e["count"] for e in _tally(emails, str.lower)}

    # ── identity clustering: same handle on two sites is NOT the same person by default ──
    # Names bound to the target's own email (PGP UIDs, git author names) anchor the primary identity.
    email_names = [n for n, s in names if s in ("PGP key", "git commits (email)")]
    clusters, primary, ambiguous = cluster_identities(profiles, linked.values(), target, email_names)
    primary_names = _tally([(p.display_name, p.platform) for p in primary if _real_name(p)]
                           + [(n, f"{p.platform} commits") for p in primary for n in p.stats.get("commit_author_names") or []]
                           + ([(target.full_name, "analyst input")] if target.full_name else [])
                           + [(n, s) for n, s in names if s in ("PGP key", "git commits (email)")])
    primary_locs = _tally([(p.location, p.platform) for p in primary if p.location], _location_key)
    consensus_name = primary_names[0]["value"] if primary_names else (target.full_name or None)
    consensus_loc = primary_locs[0]["value"] if primary_locs else None
    primary_ids = {id(p) for p in primary}

    # ── per-account confidence ──
    for p in profiles:
        score, why = BASE_SCORE.get(p.source, (30, ["profile page reachable"]))
        why = list(why)
        identifying = _identifying(p)
        if id(p) in primary_ids and len(primary) > 1:
            score += 20; why.append("belongs to the primary identity cluster")
        elif identifying and primary and id(p) not in primary_ids:
            score -= 25; why.append("identity details conflict with the primary cluster — likely a different person")
        elif identifying and ambiguous:
            score -= 10; why.append("handle is shared by several unrelated people")
        elif not identifying:
            score -= 5; why.append("no identifying details — username match only")
        if consensus_loc and p.location and _location_key(p.location) == _location_key(consensus_loc) and id(p) in primary_ids and len(primary_locs) and primary_locs[0]["count"] > 1:
            score += 10; why.append("location matches other accounts")
        if any(q is not p and _links_to(q, p) for q in profiles):
            score += 20; why.append("cross-linked from another account")
        if any(email_sources.get(e.lower(), 0) > 1 for e in p.emails):
            score += 15; why.append("shares an email with another account")
        if target.phone and target.phone in p.phones:
            score += 25; why.append("lists the target phone number")
        if any(q is not p and imagematch.same_avatar(p, q) for q in profiles):
            score += 15; why.append("same profile photo as another account (perceptual hash)")
        if p.via:
            why.append(p.via)
        if p.linked_accounts:
            score += 5; why.append("publishes links to other identities")
        p.confidence = max(5, min(score, 100))
        p.stats["confidence_reasons"] = why
        p.stats["cluster"] = next((i for i, c in enumerate(clusters) if any(id(m) == id(p) for m in c)), None)

    # ── timeline ──
    timeline: list[dict[str, str]] = []
    for p in profiles:
        if p.created_at:
            timeline.append({"date": p.created_at, "event": f"{p.platform} account created", "source": p.platform})
        for key, label in (("last_activity", "Last code push"), ("last_status_at", "Last post"), ("last_online", "Last seen online"), ("last_seen", "Last seen online")):
            if p.stats.get(key):
                timeline.append({"date": str(p.stats[key]), "event": f"{label} on {p.platform}", "source": p.platform})
    for d in domains:
        reg = d.get("registration") or {}
        if reg.get("created"):
            timeline.append({"date": reg["created"], "event": f"Domain {d['domain']} registered ({reg.get('registrar') or 'unknown registrar'})", "source": "RDAP"})
        if (d.get("wayback") or {}).get("first_capture"):
            timeline.append({"date": d["wayback"]["first_capture"], "event": f"{d['domain']} first archived by the Wayback Machine", "source": "Wayback"})
    if email_data:
        for key in email_data.get("pgp_keys") or []:
            if key.get("created"):
                timeline.append({"date": key["created"], "event": f"PGP key {key['key_id']} published ({', '.join(key['uids'][:1])})", "source": "keyserver"})
        for c in email_data.get("github_commits") or []:
            if c.get("first"):
                timeline.append({"date": c["first"], "event": f"Earliest public commit with this email ({c.get('login') or c.get('name')})", "source": "GitHub"})
            if c.get("last") and c.get("last") != c.get("first"):
                timeline.append({"date": c["last"], "event": f"Latest public commit with this email ({c.get('login') or c.get('name')})", "source": "GitHub"})
        for b in email_data.get("breaches") or []:
            if b.get("date"):
                timeline.append({"date": b["date"], "event": f"Email exposed in the {b['name']} breach", "source": email_data.get("breach_source", "breach data")})
    timeline = [e for e in timeline if e.get("date")]
    timeline.sort(key=lambda e: e["date"][:19])

    # ── pivots: new seeds the analyst can investigate next ──
    seeds = {u.lower() for u in target.usernames}
    pivots: list[dict[str, str]] = []
    for acct in linked.values():
        handle = (acct.get("handle") or "").strip().lstrip("@")
        reason = f"{acct.get('service')} linked from {', '.join(acct['sources'])}"
        if acct.get("service", "").lower() in ("domain", "website", "dns"):
            host = domain_of(handle or acct.get("url", ""))
            if host:
                pivots.append({"type": "domain", "value": host, "reason": reason})
        elif handle and handle.lower() not in seeds and re.match(r"^[\w.\-]{2,40}$", handle):
            pivots.append({"type": "username", "value": handle, "reason": reason})
    for e in _tally(emails):
        if e["value"].lower() != (target.email or ""):
            pivots.append({"type": "email", "value": e["value"], "reason": f"seen on {', '.join(e['sources'])}"})
    personal_domains = []
    for site in _tally(other_sites, domain_of):
        host = domain_of(site["value"])
        if host and not is_platform_host(host, platform_hosts) and host not in personal_domains:
            personal_domains.append(host)
            if host != target.domain:
                pivots.append({"type": "domain", "value": host, "reason": f"website listed on {', '.join(site['sources'])}"})
    for e in _tally(emails):
        dom = e["value"].split("@", 1)[1]
        if dom not in FREEMAIL and dom not in personal_domains and dom != target.domain:
            personal_domains.append(dom)
            pivots.append({"type": "domain", "value": dom, "reason": f"custom email domain ({e['value']})"})
    for ph in _tally(phones):
        if ph["value"] != target.phone:
            pivots.append({"type": "phone", "value": ph["value"], "reason": f"seen on {', '.join(ph['sources'])}"})
    pivots = list({(p["type"], p["value"].lower()): p for p in pivots}.values())[:30]

    # ── exposure scoring ──
    categories = Counter(s.get("category") or "misc" for s in found_sites)
    exposure_items = {
        "Real name": bool(consensus_name), "Location": bool(consensus_loc), "Email address": bool(emails), "Phone number": bool(phones),
        "Employer / role": bool(companies), "Photo / avatar": bool(avatars), "Cross-linked identities": bool(linked),
        "Personal website / domain": bool(personal_domains), "Large footprint (15+ sites)": len(found_sites) >= 15,
    }
    weights = {"Real name": 15, "Location": 15, "Email address": 15, "Phone number": 20, "Employer / role": 10, "Photo / avatar": 5,
               "Cross-linked identities": 10, "Personal website / domain": 5, "Large footprint (15+ sites)": 5}
    exposure_score = min(100, sum(weights[k] for k, v in exposure_items.items() if v))
    level = "HIGH" if exposure_score >= 60 else "MEDIUM" if exposure_score >= 30 else "LOW"

    identity = {
        "primary_name": consensus_name, "primary_location": consensus_loc, "names": name_tally, "locations": loc_tally,
        "ambiguous": ambiguous, "primary_cluster": [p.platform for p in primary],
        "clusters": [{"platforms": [p.platform for p in c], "names": list(dict.fromkeys(n for p in c for n in _names_of(p)))[:4],
                      "locations": list(dict.fromkeys(p.location for p in c if p.location))[:3], "primary": c is primary} for c in clusters],
        "organisations": _tally(companies), "emails": _tally(emails), "phones": _tally(phones), "avatars": _dedupe_avatars(avatars),
        "websites": _tally(other_sites, lambda u: u.lower().rstrip("/")), "personal_domains": personal_domains,
        "linked_accounts": sorted(linked.values(), key=lambda a: -len(a["sources"])), "bios": [{"text": p.bio, "source": p.platform} for p in profiles if p.bio][:12],
        "interests": _interests(profiles, categories),
    }
    profile = {
        "identity": identity, "timeline": timeline, "pivots": pivots, "categories": dict(categories.most_common()),
        "exposure": {"score": exposure_score, "level": level, "items": exposure_items}, "sweep_ran": sweep_ran,
    }
    web = web or {}
    search = web.get("search") or {}
    pages = web.get("pages") or []
    profile["web_stats"] = {
        "search_provider": search.get("provider"), "queries_run": sum(1 for q in search.get("queries") or [] if q["status"] == "done"),
        "results": len(search.get("hits") or []), "relevant_social": sum(1 for h in search.get("hits") or [] if h.get("relevant")),
        "pages_crawled": len(pages), "pages_with_evidence": sum(1 for pg in pages if pg.get("emails") or pg.get("phones") or pg.get("person")),
        "pivoted": len(web.get("pivoted") or []), "avatars_hashed": sum(1 for p in profiles if p.stats.get("avatar_hash")),
    }
    profile["phone"] = phone_data
    profile["summary"] = summarise(target, profile, profiles, found_sites, email_data, domains)
    return profile


BASE_SCORE = {
    "api": (45, ["confirmed by platform API"]), "web": (35, ["structured data on a crawled page"]),
    "search": (30, ["public search-engine result"]), "html": (30, ["profile page reachable"]),
}


def _real_name(p: Profile) -> bool:
    """A display name counts as name evidence only if a platform API supplied it.

    Page titles scraped from HTML are usually "<user> - <Site>" or just the site name,
    which would otherwise cluster unrelated accounts under names like "Habbo".
    """
    return bool(p.source in ("api", "web", "search") and p.display_name and not _looks_like_handle(p.display_name, p.username))


def _identifying(p: Profile) -> bool:
    return bool(_real_name(p) or p.location or p.emails or p.phones)


def _names_of(p: Profile) -> list[str]:
    out = [p.display_name] if _real_name(p) else []
    return out + list(p.stats.get("commit_author_names") or [])


def _links_to(a: Profile, b: Profile) -> bool:
    platform = _norm(b.platform).replace(" ", "")
    for acct in a.linked_accounts:
        service = _norm(acct.get("service", "")).replace(" ", "")
        same = bool(service) and (service in platform or platform in service or (b.url and domain_of(acct.get("url", "")) == domain_of(b.url)))
        if same and (acct.get("handle") or "").lower().lstrip("@") == b.username.lower():
            return True
    return False


def cluster_identities(profiles: list[Profile], accounts, target: Target, anchor_names: list[str] | None = None) -> tuple[list[list[Profile]], list[Profile], bool]:
    """Union-find over profiles. Edges = similar real names, shared emails, explicit cross-links.

    Returns (clusters, primary_cluster, ambiguous). A cluster is "primary" if it contains an
    analyst-supplied anchor (full name / email) or is the strongest group. If the evidence
    splits into several unrelated people with nothing tying them together, we say so
    (ambiguous=True) instead of inventing a single identity.
    """
    n = len(profiles)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i: int, j: int) -> None:
        parent[find(i)] = find(j)

    for i in range(n):
        for j in range(i + 1, n):
            a, b = profiles[i], profiles[j]
            if any(_similar(x, y) for x in _names_of(a) for y in _names_of(b)):
                union(i, j)
            elif {e.lower() for e in a.emails} & {e.lower() for e in b.emails}:
                union(i, j)
            elif set(a.phones) & set(b.phones):
                union(i, j)
            elif imagematch.same_avatar(a, b):
                union(i, j)
            elif _links_to(a, b) or _links_to(b, a):
                union(i, j)

    groups: dict[int, list[Profile]] = defaultdict(list)
    for i, p in enumerate(profiles):
        groups[find(i)].append(p)
    clusters = [g for g in groups.values() if len(g) > 1 or _identifying(g[0])]
    clusters.sort(key=lambda g: (-len(g), -sum(p.source == "api" for p in g)))

    def anchored(group: list[Profile]) -> bool:
        anchors = [n for n in [target.full_name, *(anchor_names or [])] if n]
        if any(_similar(name, a) for a in anchors for p in group for name in _names_of(p)):
            return True
        if target.phone and any(target.phone in p.phones for p in group):
            return True
        return bool(target.email and any(target.email in (e.lower() for e in p.emails) for p in group))

    for group in clusters:
        if anchored(group):
            return clusters, group, False
    if not clusters:
        return clusters, [], False
    if len(clusters[0]) == 1 and len(clusters) > 1:
        return clusters, [], True  # several unrelated single identities: a handle collision
    return clusters, clusters[0], False


def _looks_like_handle(display: str, username: str) -> bool:
    """'octocat' shown as 'octocat' is no name evidence — but 'Jane Doe' on @janedoe is."""
    if len(display.split()) > 1:
        return False
    return _norm(display).replace(" ", "") == _norm(username).replace(" ", "")


def _dedupe_avatars(avatars: list[dict[str, str]]) -> list[dict[str, str]]:
    seen, out = set(), []
    for a in avatars:
        if a["url"] not in seen:
            seen.add(a["url"]); out.append(a)
    return out[:16]


def _interests(profiles: list[Profile], categories: Counter) -> list[str]:
    tags: list[str] = []
    for p in profiles:
        tags += p.stats.get("top_languages") or []
        if p.platform in ("Chess.com", "Lichess"):
            tags.append("Chess")
        if p.platform == "Codeforces":
            tags.append("Competitive programming")
        if p.platform in ("npm", "Docker Hub"):
            tags.append(f"Publishes on {p.platform}")
    for cat, n in categories.most_common(4):
        if n >= 2 and cat:
            tags.append(cat.capitalize())
    return list(dict.fromkeys(tags))[:14]


def summarise(target: Target, profile: dict[str, Any], profiles: list[Profile], found_sites: list[dict[str, Any]],
              email_data: dict[str, Any] | None, domains: list[dict[str, Any]]) -> str:
    ident = profile["identity"]
    parts = [f"Investigation of {target.type.value} \"{target.value}\"."]
    if found_sites:
        top = ", ".join(f"{k} ({v})" for k, v in list(profile["categories"].items())[:3])
        parts.append(f"The username was detected on {len(found_sites)} sites, mostly {top}.")
    elif profile.get("sweep_ran", True):
        parts.append("No accounts were detected by the username sweep.")
    if profiles:
        strong = [p.platform for p in profiles if p.confidence >= 65]
        parts.append(f"{len(profiles)} profiles were enriched" + (f", with high confidence on {', '.join(strong[:6])}." if strong else "."))
    if ident["ambiguous"]:
        parts.append(f"Warning: the handle appears to belong to {len(ident['clusters'])} different people — names and locations conflict and nothing links them, so no single identity is asserted.")
    elif ident["primary_name"]:
        size = len(ident["primary_cluster"])
        parts.append(f"The primary identity is {ident['primary_name']}, supported by {size} linked profile{'s' if size != 1 else ''}"
                     + (f" ({', '.join(ident['primary_cluster'][:5])})." if size else "."))
        if len(ident["clusters"]) > 1:
            parts.append(f"{len(ident['clusters']) - 1} other profile group{'s' if len(ident['clusters']) > 2 else ''} with the same handle look like different people.")
    if ident["primary_location"]:
        parts.append(f"Reported location: {ident['primary_location']}.")
    if ident["organisations"]:
        parts.append(f"Associated organisation or role: {ident['organisations'][0]['value']}.")
    if ident["emails"]:
        parts.append(f"{len(ident['emails'])} email address{'es' if len(ident['emails']) != 1 else ''} surfaced.")
    if ident["linked_accounts"]:
        parts.append(f"{len(ident['linked_accounts'])} cross-linked identities were found.")
    if email_data:
        parts.append(f"The email domain {'is a free webmail provider' if email_data['freemail'] else 'is custom'}" + (" and is a known disposable service." if email_data["disposable"] else "."))
        if email_data.get("breaches"):
            parts.append(f"It appears in {len(email_data['breaches'])} known breaches.")
    ph = profile.get("phone")
    if ph:
        if ph.get("valid"):
            parts.append(f"The phone number {ph['international']} is a valid {ph['line_type']} number from {ph.get('country') or ph.get('region')}"
                         + (f", originally allocated to {ph['carrier']}" if ph.get("carrier") else "") + ".")
        else:
            parts.append("The phone number is not valid for its numbering plan.")
    if email_data and email_data.get("pgp_keys"):
        parts.append(f"{len(email_data['pgp_keys'])} public PGP key{'s are' if len(email_data['pgp_keys']) != 1 else ' is'} bound to the email.")
    if email_data and email_data.get("github_commits"):
        logins = [c.get("login") or c.get("name") for c in email_data["github_commits"]]
        parts.append(f"Public git commits were authored with it by {', '.join(filter(None, logins[:3]))}.")
    ws = profile.get("web_stats") or {}
    if ws.get("queries_run") or ws.get("pages_crawled"):
        parts.append(f"Web reconnaissance ran {ws.get('queries_run', 0)} search dorks ({ws.get('relevant_social', 0)} relevant social profiles) and crawled {ws.get('pages_crawled', 0)} pages, {ws.get('pages_with_evidence', 0)} of which carried contact or identity data.")
    if ws.get("pivoted"):
        parts.append(f"{ws['pivoted']} linked handles were followed recursively.")
    for d in domains:
        reg = d.get("registration") or {}
        parts.append(f"Domain {d['domain']}" + (f" was registered on {reg['created'][:10]}" if reg.get("created") else "") + (f" and has {len(d['subdomains'])} subdomains in certificate logs." if d.get("subdomains") else "."))
    if profile["timeline"]:
        parts.append(f"Earliest recorded activity: {profile['timeline'][0]['event']} on {profile['timeline'][0]['date'][:10]}.")
    exp = profile["exposure"]
    parts.append(f"Overall exposure is {exp['level'].lower()}, scoring {exp['score']} out of 100.")
    if profile["pivots"]:
        n = len(profile["pivots"])
        parts.append(f"There {'is' if n == 1 else 'are'} {n} pivot{'' if n == 1 else 's'} available for further investigation.")
    return " ".join(parts)
