"""Behavioural analysis over collected evidence.

* pattern_of_life  — hour/weekday histograms of public activity, quiet-window timezone inference,
                     and a consistency check against the location the person claims.
* stylometry       — character n-gram + function-word profiles per account, pairwise similarity.
* topics           — keyword and interest extraction from bios, posts, repos and tags.
* self_audit       — remediation advice for the subject (defensive "what does this expose" view).

All of it is indicative evidence, never proof; every output carries its sample size.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from datetime import datetime, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

# ───────────────────────────── pattern of life ─────────────────────────────

# Assumed local sleep: the quietest hours are centred on ~05:00 local time (the activity minimum reported for developer communities).
SLEEP_CENTRE_LOCAL = 5.0
MIN_EVENTS = 15

GAZETTEER: list[tuple[str, str]] = [
    # (regex on lower-cased location text, IANA zone) — most specific first
    (r"karachi|lahore|islamabad|rawalpindi|peshawar|faisalabad|multan|quetta|pakistan|\bpk\b", "Asia/Karachi"),
    (r"delhi|mumbai|bombay|bangalore|bengaluru|hyderabad|chennai|kolkata|pune|india\b|\bin\b(?=$)", "Asia/Kolkata"),
    (r"dhaka|bangladesh", "Asia/Dhaka"), (r"kathmandu|nepal", "Asia/Kathmandu"), (r"colombo|sri lanka", "Asia/Colombo"),
    (r"dubai|abu dhabi|sharjah|\buae\b|united arab emirates", "Asia/Dubai"), (r"riyadh|jeddah|saudi", "Asia/Riyadh"), (r"doha|qatar", "Asia/Qatar"),
    (r"tehran|iran", "Asia/Tehran"), (r"istanbul|ankara|turkey|türkiye|turkiye", "Europe/Istanbul"), (r"tel aviv|jerusalem|israel", "Asia/Jerusalem"),
    (r"cairo|egypt", "Africa/Cairo"), (r"lagos|abuja|nigeria", "Africa/Lagos"), (r"nairobi|kenya", "Africa/Nairobi"),
    (r"johannesburg|cape town|south africa", "Africa/Johannesburg"),
    (r"london|manchester|edinburgh|glasgow|bristol|england|scotland|wales|united kingdom|\buk\b", "Europe/London"), (r"dublin|ireland", "Europe/Dublin"),
    (r"lisbon|porto|portugal", "Europe/Lisbon"), (r"madrid|barcelona|valencia|spain", "Europe/Madrid"), (r"paris|lyon|france", "Europe/Paris"),
    (r"berlin|munich|münchen|hamburg|frankfurt|cologne|germany|deutschland", "Europe/Berlin"), (r"amsterdam|rotterdam|netherlands|holland", "Europe/Amsterdam"),
    (r"brussels|belgium", "Europe/Brussels"), (r"zurich|zürich|geneva|switzerland", "Europe/Zurich"), (r"vienna|wien|austria", "Europe/Vienna"),
    (r"rome|milan|italy", "Europe/Rome"), (r"prague|czech", "Europe/Prague"), (r"warsaw|krakow|kraków|poland", "Europe/Warsaw"),
    (r"stockholm|sweden", "Europe/Stockholm"), (r"oslo|norway", "Europe/Oslo"), (r"copenhagen|denmark", "Europe/Copenhagen"),
    (r"helsinki|finland", "Europe/Helsinki"), (r"athens|greece", "Europe/Athens"), (r"bucharest|romania", "Europe/Bucharest"),
    (r"kyiv|kiev|ukraine", "Europe/Kyiv"), (r"moscow|saint petersburg|russia", "Europe/Moscow"),
    (r"beijing|shanghai|shenzhen|guangzhou|hangzhou|china", "Asia/Shanghai"), (r"hong kong", "Asia/Hong_Kong"), (r"taipei|taiwan", "Asia/Taipei"),
    (r"tokyo|osaka|japan", "Asia/Tokyo"), (r"seoul|korea", "Asia/Seoul"), (r"singapore", "Asia/Singapore"), (r"kuala lumpur|malaysia", "Asia/Kuala_Lumpur"),
    (r"jakarta|indonesia", "Asia/Jakarta"), (r"bangkok|thailand", "Asia/Bangkok"), (r"hanoi|ho chi minh|vietnam", "Asia/Ho_Chi_Minh"), (r"manila|philippines", "Asia/Manila"),
    (r"sydney|melbourne|brisbane|australia", "Australia/Sydney"), (r"perth", "Australia/Perth"), (r"auckland|wellington|new zealand", "Pacific/Auckland"),
    (r"san francisco|bay area|\bsf\b|silicon valley|los angeles|seattle|portland|san diego|california|washington state|oakland|san jose", "America/Los_Angeles"),
    (r"vancouver|british columbia", "America/Vancouver"), (r"denver|colorado|utah|salt lake", "America/Denver"), (r"phoenix|arizona", "America/Phoenix"),
    (r"chicago|texas|austin|dallas|houston|minneapolis|illinois", "America/Chicago"),
    (r"new york|\bnyc\b|boston|washington|\bdc\b|philadelphia|atlanta|miami|florida|toronto|montreal|ottawa|pittsburgh", "America/New_York"),
    (r"mexico", "America/Mexico_City"), (r"são paulo|sao paulo|rio de janeiro|brazil|brasil", "America/Sao_Paulo"), (r"buenos aires|argentina", "America/Argentina/Buenos_Aires"),
    (r"canada", "America/Toronto"), (r"united states|\busa\b|\bus\b", "America/New_York"),
]


def zone_for_location(text: str | None) -> str | None:
    t = (text or "").lower()
    for pattern, zone in GAZETTEER:
        if re.search(pattern, t):
            return zone
    return None


def utc_offset(zone: str, when: datetime | None = None) -> float | None:
    try:
        off = (when or datetime.now(timezone.utc)).astimezone(ZoneInfo(zone)).utcoffset()
    except (ZoneInfoNotFoundError, ValueError):
        return None
    return off.total_seconds() / 3600 if off is not None else None


def _parse(ts: str) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _fmt_offset(h: float) -> str:
    sign = "+" if h >= 0 else "-"
    h = abs(h)
    return f"UTC{sign}{int(h)}" + (f":{int(round((h % 1) * 60)):02d}" if h % 1 else "")


def pattern_of_life(events: list[dict[str, Any]], claimed: dict[str, str] | None = None) -> dict[str, Any]:
    """claimed: {"zone": IANA zone, "source": "location 'Lahore' on GitHub"}"""
    times = [t for t in (_parse(e["ts"]) for e in events) if t]
    hours, days = [0] * 24, [0] * 7
    for t in times:
        u = t.astimezone(timezone.utc)
        hours[u.hour] += 1
        days[u.weekday()] += 1
    out: dict[str, Any] = {"events": len(times), "hours_utc": hours, "weekdays_utc": days, "sources": dict(Counter(e.get("platform") for e in events)),
                           "first": min(times).isoformat() if times else None, "last": max(times).isoformat() if times else None, "enough": len(times) >= MIN_EVENTS}
    if len(times) < MIN_EVENTS:
        out["verdict"] = f"Only {len(times)} timestamped public events — at least {MIN_EVENTS} are needed to infer a timezone."
        return out

    window = 6
    sums = [sum(hours[(s + i) % 24] for i in range(window)) for s in range(24)]
    start = min(range(24), key=lambda s: sums[s])
    # Several windows can be (nearly) as quiet when the sleep gap is long: use the circular mean of their centres.
    tolerance = sums[start] + max(1, round(0.02 * len(times)))
    centres = [(s + window / 2) % 24 for s in range(24) if sums[s] <= tolerance]
    angle = math.atan2(sum(math.sin(c * math.pi / 12) for c in centres), sum(math.cos(c * math.pi / 12) for c in centres))
    centre_utc = (angle * 12 / math.pi) % 24
    offset = SLEEP_CENTRE_LOCAL - centre_utc
    while offset > 14:
        offset -= 24
    while offset < -12:
        offset += 24
    offset = math.floor(offset + 0.5)
    mean = len(times) / 24
    contrast = max(0.0, 1 - (sums[start] / window) / mean) if mean else 0
    strength = min(1.0, len(times) / 200) * contrast
    local = [hours[(h - offset) % 24] for h in range(24)]  # local[h] = events at local hour h
    peak = max(range(24), key=lambda h: sum(local[(h + i) % 24] for i in range(3)))
    weekday_share = sum(days[:5]) / len(times)
    work = sum(1 for t in times if (t.astimezone(timezone.utc).weekday() < 5) and 9 <= (t.astimezone(timezone.utc).hour + offset) % 24 < 18)

    out.update({
        "inferred_offset": offset, "inferred_label": _fmt_offset(offset), "precision": "±2 h (depends on the person's sleep schedule)",
        "quiet_window_utc": [start, (start + window) % 24],
        "contrast": round(contrast, 2), "confidence": "high" if strength >= 0.55 else "medium" if strength >= 0.3 else "low",
        "hours_local": local, "peak_local": f"{peak:02d}:00–{(peak + 3) % 24:02d}:00", "weekday_share": round(weekday_share, 2),
        "work_hours_share": round(work / len(times), 2),
    })
    habits = []
    habits.append("most active on weekdays" if weekday_share > 0.8 else "active through the weekend" if weekday_share < 0.6 else "spread across the week")
    habits.append("mostly during local working hours (likely job-related accounts)" if out["work_hours_share"] > 0.55 else "mostly outside local working hours (hobby/after-hours use)" if out["work_hours_share"] < 0.3 else "mixed working-hours and evening activity")
    out["habits"] = habits

    if claimed and (claimed_off := utc_offset(claimed["zone"])) is not None:
        diff = abs(((offset - claimed_off) + 12) % 24 - 12)
        out["claimed"] = {**claimed, "offset": claimed_off, "label": _fmt_offset(claimed_off), "difference_hours": diff}
        if diff <= 2:
            out["consistency"] = "consistent"
            out["verdict"] = f"Activity rhythm fits {_fmt_offset(offset)}, consistent with the claimed {claimed['zone']} ({_fmt_offset(claimed_off)})."
        elif out["confidence"] == "low":
            out["consistency"] = "inconclusive"
            out["verdict"] = f"Rhythm suggests {_fmt_offset(offset)} vs claimed {_fmt_offset(claimed_off)}, but the signal is weak."
        else:
            out["consistency"] = "inconsistent"
            out["verdict"] = (f"Activity rhythm fits {_fmt_offset(offset)}, {diff:g} h away from the claimed {claimed['zone']} ({_fmt_offset(claimed_off)}): "
                              "the stated location may be outdated or false, or the accounts are operated from elsewhere.")
    else:
        out["consistency"] = "no-claim"
        out["verdict"] = f"Activity rhythm fits {_fmt_offset(offset)} ±2 h ({out['confidence']} confidence); no stated location to compare."
    return out


# ───────────────────────────── stylometry ─────────────────────────────

FUNCTION_WORDS = ("the of and to a in is it that for you was on with as are this be at have but not by from or they we i an so if my "
                  "just what all about there can would will one like do me your which their more also very really because then than "
                  "when been has had were our out up some no only how its into could any these those other").split()
MIN_CHARS = 400


def _ngrams(text: str, n: int) -> Counter:
    t = re.sub(r"\s+", " ", text.lower())
    return Counter(t[i:i + n] for i in range(len(t) - n + 1))


def _cosine(a: Counter | dict, b: Counter | dict) -> float:
    common = set(a) & set(b)
    num = sum(a[k] * b[k] for k in common)
    den = math.sqrt(sum(v * v for v in a.values())) * math.sqrt(sum(v * v for v in b.values()))
    return num / den if den else 0.0


def style_profile(text: str) -> dict[str, Any]:
    words = re.findall(r"[a-zA-Z']+", text)
    lw = [w.lower() for w in words]
    sentences = [s for s in re.split(r"[.!?]+\s", text) if s.strip()]
    fw = Counter(w for w in lw if w in FUNCTION_WORDS)
    total = max(1, len(lw))
    return {
        "chars": len(text), "words": len(words), "avg_word": round(sum(map(len, words)) / max(1, len(words)), 2),
        "avg_sentence": round(len(words) / max(1, len(sentences)), 1),
        "lowercase_starts": round(sum(1 for s in sentences if s.strip()[:1].islower()) / max(1, len(sentences)), 2),
        "exclaim_rate": round(text.count("!") / max(1, len(sentences)), 2), "ellipsis": text.count("..."),
        "emoji_rate": round(len(re.findall(r"[\U0001F300-\U0001FAFF]", text)) / total * 100, 2),
        "function_words": {w: round(c / total, 4) for w, c in fw.items()},
    }


def stylometry(texts: dict[str, list[str]]) -> dict[str, Any]:
    corpora = {acc: " ".join(t for t in ts if t) for acc, ts in texts.items()}
    corpora = {a: c for a, c in corpora.items() if len(c) >= MIN_CHARS}
    accounts = sorted(corpora)
    profiles = {a: style_profile(corpora[a]) for a in accounts}
    grams = {a: _ngrams(corpora[a], 3) + _ngrams(corpora[a], 4) for a in accounts}
    pairs = []
    for i, a in enumerate(accounts):
        for b in accounts[i + 1:]:
            if a.split(":")[0] == b.split(":")[0] and a.split(":", 1)[1].lower() == b.split(":", 1)[1].lower():
                continue
            char = _cosine(grams[a], grams[b])
            func = _cosine(profiles[a]["function_words"], profiles[b]["function_words"])
            score = round((0.6 * char + 0.4 * func) * 100)
            pairs.append({"a": a, "b": b, "score": score, "char_ngram": round(char, 3), "function_words": round(func, 3),
                          "level": "strong" if score >= 80 else "moderate" if score >= 65 else "weak"})
    pairs.sort(key=lambda p: -p["score"])
    return {"accounts": {a: {k: v for k, v in p.items() if k != "function_words"} for a, p in profiles.items()}, "pairs": pairs,
            "skipped": sorted(set(texts) - set(accounts)), "min_chars": MIN_CHARS,
            "note": "Similarity of writing style is supporting evidence only: short or technical texts look alike across authors."}


# ───────────────────────────── topics & interests ─────────────────────────────

STOPWORDS = set(FUNCTION_WORDS) | set("""able after again against am being below between both did does doing down during each few further here hers
herself him himself his how however itself let lets let's most much must myself nor off once ours ourselves over own same she should such
themselves through too under until while who whom why yours yourself yourselves new use using used get got make made way time thing things
people know think want need see good great work working also even still well back going really much many lot lots via http https www com
yes yeah thanks thank sure maybe something anything everything nothing someone anyone everyone day days year years today now never always
first last next another same different without within around where here there those these every each other into upon onto""".split())

INTERESTS: dict[str, set[str]] = {
    "Offensive security": {"pentest", "pentesting", "exploit", "ctf", "redteam", "red-team", "bugbounty", "bounty", "xss", "sqli", "rce", "metasploit", "burp", "hackthebox", "tryhackme", "osint", "recon", "payload"},
    "Defensive security": {"siem", "soc", "blueteam", "malware", "forensics", "incident", "threat", "detection", "yara", "sigma", "dfir", "vulnerability", "cve"},
    "Web development": {"javascript", "typescript", "react", "vue", "angular", "nextjs", "node", "nodejs", "css", "html", "frontend", "django", "flask", "rails", "laravel", "php", "webdev"},
    "Systems & low-level": {"rust", "c++", "cpp", "kernel", "linux", "embedded", "assembly", "compiler", "llvm", "golang", "unix", "firmware"},
    "Data & ML": {"machine", "learning", "ml", "ai", "pytorch", "tensorflow", "pandas", "numpy", "llm", "neural", "dataset", "kaggle", "nlp", "gpt", "model", "models"},
    "DevOps & cloud": {"docker", "kubernetes", "k8s", "aws", "azure", "gcp", "terraform", "ansible", "devops", "ci", "cd", "helm", "cloud", "serverless"},
    "Mobile": {"android", "ios", "swift", "kotlin", "flutter", "mobile", "xcode"},
    "Competitive programming": {"codeforces", "leetcode", "algorithm", "algorithms", "contest", "competitive", "icpc", "dp", "codewars"},
    "Crypto & web3": {"bitcoin", "ethereum", "crypto", "blockchain", "web3", "solidity", "nft", "defi"},
    "Gaming": {"game", "games", "gaming", "steam", "chess", "minecraft", "valorant", "esports", "dota", "gamedev", "unity", "unreal"},
    "Open source": {"opensource", "open-source", "maintainer", "contributor", "pr", "pull", "github", "foss"},
    "Design": {"design", "figma", "ui", "ux", "illustration", "photoshop", "typography"},
    "Music & media": {"music", "guitar", "producer", "spotify", "photography", "film", "podcast", "youtube"},
    "Sports & fitness": {"football", "soccer", "cricket", "running", "gym", "fitness", "basketball", "cycling"},
    "Academia & research": {"phd", "research", "university", "paper", "thesis", "student", "professor", "lab", "arxiv"},
}


def topics(texts: list[str], tags: list[str] | None = None, languages: list[str] | None = None) -> dict[str, Any]:
    words = [w for t in texts for w in re.findall(r"[a-zA-Z][a-zA-Z0-9+#.-]{2,24}", t.lower())]
    words = [w.strip(".-") for w in words if w.strip(".-") not in STOPWORDS and not w.isdigit()]
    counts = Counter(words)
    for tag in tags or []:
        counts[str(tag).lower()] += 2
    for lang in languages or []:
        counts[str(lang).lower()] += 3
    scores = []
    for name, vocab in INTERESTS.items():
        hits = {w: counts[w] for w in vocab if counts.get(w)}
        if sum(hits.values()) >= 2:
            scores.append({"interest": name, "score": sum(hits.values()), "evidence": [w for w, _ in Counter(hits).most_common(6)]})
    scores.sort(key=lambda s: -s["score"])
    keywords = [{"term": w, "count": c} for w, c in counts.most_common(60) if c >= 2 and len(w) > 3][:25]
    return {"interests": scores[:8], "keywords": keywords, "documents": len(texts), "words": len(words)}


# ───────────────────────────── self-audit ─────────────────────────────

def self_audit(data: dict[str, Any]) -> dict[str, Any]:
    """Defensive view: what this footprint exposes and how the subject could reduce it."""
    prof = data.get("profile") or {}
    ident = prof.get("identity") or {}
    analysis = data.get("analysis") or {}
    items: list[dict[str, str]] = []

    def add(severity: str, title: str, detail: str, fix: str) -> None:
        items.append({"severity": severity, "title": title, "detail": detail, "fix": fix})

    if ident.get("phones"):
        add("high", "Phone number is publicly listed", f"{len(ident['phones'])} number(s) appear on public profiles or pages: " + ", ".join(p["sources"][0] for p in ident["phones"][:3]),
            "Remove the number from bios and contact pages; use a contact form or a separate business number. Phone numbers enable SIM-swap and smishing attacks.")
    email = data.get("email") or {}
    if email.get("breaches"):
        add("high", f"Email found in {len(email['breaches'])} data breach(es)", ", ".join(b["name"] for b in email["breaches"][:8]),
            "Change any password reused on those services, use a password manager and enable app-based 2FA everywhere.")
    if ident.get("emails"):
        add("medium", "Email addresses are discoverable", f"{len(ident['emails'])} address(es) published across profiles, pages or keys.",
            "Use a distinct alias per public profile so a leak on one site cannot be correlated with the others.")
    if email.get("github_commits"):
        add("medium", "Email is embedded in public git history", f"{sum(c['commits'] for c in email['github_commits'])} public commits carry this address.",
            "Enable GitHub's 'keep my email private' setting and commit with the users.noreply.github.com address from now on.")
    if email.get("pgp_keys"):
        add("info", "PGP key on public keyservers links name and email", "; ".join(", ".join(k["uids"][:2]) for k in email["pgp_keys"][:3]),
            "Keyserver entries cannot be deleted. Revoke unused keys, and create future keys with a role address if anonymity matters.")
    found = (data.get("sweep") or {}).get("found") or 0
    if found >= 10:
        add("medium", f"Same username on {found} sites", "Reusing one handle lets anyone enumerate every account with one search.",
            "Compartmentalise: use different handles for professional, personal and gaming identities.")
    if any("perceptual hash" in r for p in data.get("profiles") or [] for r in (p.get("stats") or {}).get("confidence_reasons") or []):
        add("low", "Same profile photo across platforms", "Avatar perceptual hashing linked several accounts.",
            "Use different profile pictures for identities that should not be linked; reverse-image search works on any public photo.")
    if ident.get("primary_location"):
        add("medium" if re.search(r"\d|street|road|block|sector", ident["primary_location"].lower()) else "low", "Location is stated publicly",
            f"Reported location: {ident['primary_location']}.", "State a country or region rather than a city or neighbourhood.")
    if ident.get("organisations"):
        add("low", "Employer / school is listed", ", ".join(o["value"] for o in ident["organisations"][:3]),
            "Fine for professional profiles, but it enables targeted phishing that names your organisation; expect it.")
    if any(p.get("kind") == "link-in-bio" and not p.get("note") for p in (data.get("web") or {}).get("pages") or []):
        add("medium", "Link-in-bio page aggregates all accounts", "One page connects every identity.",
            "Keep only the links meant to be public on it; remove personal accounts.")
    for img in data.get("images") or []:
        if img.get("gps"):
            add("high", "Photo leaks GPS coordinates", f"{img['url']} → {img['gps']['lat']:.4f}, {img['gps']['lon']:.4f}",
                "Strip EXIF metadata before uploading (most phones have a 'remove location' share option).")
            break
    hist = [h for h in data.get("history") or [] if h.get("changes")]
    if hist:
        add("medium", "Old profile versions are archived", f"{sum(len(h['changes']) for h in hist)} changes in Wayback Machine snapshots of {len(hist)} profile(s).",
            "Removed bios and contact details live on in web archives; request exclusion from the Internet Archive if needed.")
    pol = analysis.get("pattern_of_life") or {}
    if pol.get("inferred_label") and pol.get("confidence") in ("medium", "high"):
        add("info", "Activity times reveal the timezone", pol.get("verdict", ""), "Scheduled posting and varied activity hours reduce this signal.")
    for d in data.get("domains") or []:
        dns = d.get("dns") or {}
        for f in dns.get("findings") or []:
            if "DMARC" in f or "SPF" in f:
                add("medium", f"{d['domain']}: email spoofing protection is weak", f, "Publish SPF and a DMARC policy of quarantine or reject.")
                break
        exp = d.get("exposure") or {}
        if exp.get("vulns"):
            add("high", f"{d['domain']}: known CVEs on the host", ", ".join(exp["vulns"][:6]), "Patch the services Shodan reports and close unused ports.")
        elif exp.get("ports") and set(exp["ports"]) - {80, 443}:
            add("low", f"{d['domain']}: extra open ports", ", ".join(map(str, exp["ports"])), "Close or firewall ports that need not be public.")
    tracking = (data.get("web") or {}).get("tracking") or {}
    if tracking.get("shared"):
        add("low", "Analytics IDs link separate sites", ", ".join(f"{s['id']} on {len(s['hosts'])} sites" for s in tracking["shared"][:4]),
            "Use a separate analytics property per site if the sites should not be attributable to one owner.")
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    items.sort(key=lambda i: order[i["severity"]])
    return {"items": items, "counts": dict(Counter(i["severity"] for i in items))}
