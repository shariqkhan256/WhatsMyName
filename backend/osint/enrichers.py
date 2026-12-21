"""Platform enrichers.

Each enricher queries a platform's *public, unauthenticated* API for one username and
returns a normalised Profile, or None when the account does not exist. Enrichers never
log in, never bypass protections and only read data the account owner made public.
"""
from __future__ import annotations

import asyncio
import hashlib
import os
import re
from collections import Counter
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import quote

import httpx

from .extract import clean_text, extract_emails, extract_urls, parse_html_meta
from .models import Profile, iso_from_unix

Enricher = Callable[[httpx.AsyncClient, str], Awaitable[Profile | None]]
BROWSER_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


async def _json(client: httpx.AsyncClient, url: str, headers: dict[str, str] | None = None) -> Any | None:
    response = await client.get(url, headers=headers or {}, follow_redirects=True)
    if response.status_code in (404, 410):
        return None
    if response.status_code == 429 or (response.status_code == 403 and response.headers.get("x-ratelimit-remaining") == "0"):
        raise RateLimited(url)
    response.raise_for_status()
    return response.json()


class RateLimited(Exception):
    pass


def _ints(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


# ───────────────────────────── developer platforms ─────────────────────────────

async def github(client: httpx.AsyncClient, username: str) -> Profile | None:
    headers = {"Accept": "application/vnd.github+json"}
    if token := os.getenv("GITHUB_TOKEN"):
        headers["Authorization"] = f"Bearer {token}"
    user = await _json(client, f"https://api.github.com/users/{quote(username)}", headers)
    if not user or user.get("type") not in ("User", "Organization"):
        return None
    p = Profile(
        "GitHub", user.get("login", username), user.get("html_url"), user.get("name"), clean_text(user.get("bio")),
        user.get("location"), (user.get("company") or "").lstrip("@") or None, user.get("blog") or None,
        [user["email"]] if user.get("email") else [], user.get("avatar_url"), user.get("created_at"),
        _ints(user.get("followers")), _ints(user.get("following")), category="coding",
        stats={"public_repos": user.get("public_repos"), "public_gists": user.get("public_gists"), "account_type": user.get("type"), "hireable": user.get("hireable"), "updated_at": user.get("updated_at")},
    )
    if user.get("twitter_username"):
        p.linked_accounts.append({"service": "Twitter/X", "handle": user["twitter_username"], "url": f"https://x.com/{user['twitter_username']}"})

    async def repos() -> None:
        data = await _json(client, f"https://api.github.com/users/{quote(username)}/repos?per_page=100&sort=pushed", headers) or []
        langs = Counter(r.get("language") for r in data if r.get("language") and not r.get("fork"))
        p.stats["top_languages"] = [lang for lang, _ in langs.most_common(6)]
        p.stats["stars_received"] = sum(r.get("stargazers_count", 0) for r in data)
        p.stats["recent_repos"] = [{"name": r["name"], "url": r["html_url"], "pushed_at": r.get("pushed_at"), "description": clean_text(r.get("description"), 140)} for r in data[:6]]
        if data:
            p.stats["last_activity"] = max((r.get("pushed_at") or "") for r in data) or None

    async def commit_identities() -> None:
        # Classic OSINT pivot: commit metadata in public push events carries author name + email.
        events = await _json(client, f"https://api.github.com/users/{quote(username)}/events/public?per_page=100", headers) or []
        names: Counter[str] = Counter()
        for event in events:
            for commit in (event.get("payload") or {}).get("commits") or []:
                author = commit.get("author") or {}
                for email in extract_emails(author.get("email", "")):
                    if email not in p.emails:
                        p.emails.append(email)
                if author.get("name"):
                    names[author["name"]] += 1
        if names:
            p.stats["commit_author_names"] = [n for n, _ in names.most_common(5)]

    async def social_accounts() -> None:
        # Accounts the user listed in their GitHub profile sidebar (LinkedIn, Instagram, Mastodon, …).
        data = await _json(client, f"https://api.github.com/users/{quote(username)}/social_accounts", headers) or []
        for acct in data:
            url = acct.get("url") or ""
            service = {"generic": "website"}.get(acct.get("provider", ""), acct.get("provider", "")).capitalize()
            handle = url.rstrip("/").rsplit("/", 1)[-1].lstrip("@")
            if url and not any(a["url"] == url for a in p.linked_accounts):
                p.linked_accounts.append({"service": "LinkedIn" if service == "Linkedin" else service, "handle": handle, "url": url, "verified": "github-profile"})

    await asyncio.gather(repos(), commit_identities(), social_accounts(), return_exceptions=True)
    return p


async def gitlab(client: httpx.AsyncClient, username: str) -> Profile | None:
    users = await _json(client, f"https://gitlab.com/api/v4/users?username={quote(username)}")
    if not users:
        return None
    user = await _json(client, f"https://gitlab.com/api/v4/users/{users[0]['id']}") or users[0]
    p = Profile("GitLab", user.get("username", username), user.get("web_url"), user.get("name"), clean_text(user.get("bio")),
                user.get("location") or None, user.get("organization") or None, user.get("website_url") or None,
                [user["public_email"]] if user.get("public_email") else [], user.get("avatar_url"), user.get("created_at"),
                _ints(user.get("followers")), _ints(user.get("following")), category="coding", stats={"job_title": user.get("job_title") or None, "pronouns": user.get("pronouns") or None})
    for key, service, base in (("twitter", "Twitter/X", "https://x.com/"), ("linkedin", "LinkedIn", "https://www.linkedin.com/in/"), ("discord", "Discord", "")):
        if user.get(key):
            p.linked_accounts.append({"service": service, "handle": user[key], "url": base + user[key] if base else ""})
    return p


async def devto(client: httpx.AsyncClient, username: str) -> Profile | None:
    user = await _json(client, f"https://dev.to/api/users/by_username?url={quote(username)}")
    if not user or user.get("error"):
        return None
    p = Profile("dev.to", user.get("username", username), f"https://dev.to/{user.get('username', username)}", user.get("name"), clean_text(user.get("summary")),
                user.get("location") or None, None, user.get("website_url") or None, avatar=user.get("profile_image"), created_at=user.get("joined_at"), category="coding")
    if user.get("twitter_username"):
        p.linked_accounts.append({"service": "Twitter/X", "handle": user["twitter_username"], "url": f"https://x.com/{user['twitter_username']}"})
    if user.get("github_username"):
        p.linked_accounts.append({"service": "GitHub", "handle": user["github_username"], "url": f"https://github.com/{user['github_username']}"})
    return p


async def dockerhub(client: httpx.AsyncClient, username: str) -> Profile | None:
    user = await _json(client, f"https://hub.docker.com/v2/users/{quote(username)}/")
    if not user or not user.get("username"):
        return None
    return Profile("Docker Hub", user["username"], f"https://hub.docker.com/u/{user['username']}", user.get("full_name") or None, None,
                   user.get("location") or None, user.get("company") or None, user.get("profile_url") or None,
                   avatar=user.get("gravatar_url") or None, created_at=user.get("date_joined"), category="coding")


async def npm(client: httpx.AsyncClient, username: str) -> Profile | None:
    data = await _json(client, f"https://registry.npmjs.org/-/v1/search?text=maintainer:{quote(username)}&size=50")
    objects = (data or {}).get("objects") or []
    if not objects:
        return None
    emails: list[str] = []
    for obj in objects:
        for person in [obj["package"].get("publisher") or {}, *(obj["package"].get("maintainers") or [])]:
            if person.get("username", "").lower() == username.lower():
                emails += [e for e in extract_emails(person.get("email", "")) if e not in emails]
    packages = [{"name": o["package"]["name"], "version": o["package"].get("version"), "date": o["package"].get("date")} for o in objects[:10]]
    return Profile("npm", username, f"https://www.npmjs.com/~{username}", emails=emails, category="coding",
                   stats={"packages_maintained": data.get("total", len(objects)), "packages": packages})


async def codeforces(client: httpx.AsyncClient, username: str) -> Profile | None:
    response = await client.get(f"https://codeforces.com/api/user.info?handles={quote(username)}")
    data = response.json() if response.headers.get("content-type", "").startswith("application/json") else {}
    if data.get("status") != "OK":
        return None
    u = data["result"][0]
    name = " ".join(x for x in (u.get("firstName"), u.get("lastName")) if x) or None
    location = ", ".join(x for x in (u.get("city"), u.get("country")) if x) or None
    return Profile("Codeforces", u["handle"], f"https://codeforces.com/profile/{u['handle']}", name, None, location, u.get("organization") or None,
                   avatar=u.get("titlePhoto"), created_at=iso_from_unix(u.get("registrationTimeSeconds")), followers=_ints(u.get("friendOfCount")), category="coding",
                   stats={"rating": u.get("rating"), "rank": u.get("rank"), "max_rating": u.get("maxRating")})


# ───────────────────────────── social / community ─────────────────────────────

async def reddit(client: httpx.AsyncClient, username: str) -> Profile | None:
    data = await _json(client, f"https://www.reddit.com/user/{quote(username)}/about.json", {"User-Agent": BROWSER_UA})
    user = (data or {}).get("data")
    if not user or user.get("is_suspended"):
        return None
    sub = user.get("subreddit") or {}
    return Profile("Reddit", user.get("name", username), f"https://www.reddit.com/user/{user.get('name', username)}", sub.get("title") or None,
                   clean_text(sub.get("public_description")), avatar=(user.get("icon_img") or "").split("?")[0] or None,
                   created_at=iso_from_unix(user.get("created_utc")), category="social",
                   stats={"total_karma": user.get("total_karma"), "link_karma": user.get("link_karma"), "comment_karma": user.get("comment_karma"), "verified_email": user.get("has_verified_email"), "is_mod": user.get("is_mod")})


async def hackernews(client: httpx.AsyncClient, username: str) -> Profile | None:
    user = await _json(client, f"https://hacker-news.firebaseio.com/v0/user/{quote(username)}.json")
    if not user:
        return None
    about = clean_text(user.get("about"), 800)
    return Profile("Hacker News", user["id"], f"https://news.ycombinator.com/user?id={user['id']}", None, about,
                   emails=extract_emails(about), links=extract_urls(about), created_at=iso_from_unix(user.get("created")), category="news",
                   stats={"karma": user.get("karma"), "submissions": len(user.get("submitted") or [])})


async def keybase(client: httpx.AsyncClient, username: str) -> Profile | None:
    data = await _json(client, f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={quote(username)}&fields=basics,profile,proofs_summary,pictures")
    them = (data or {}).get("them") or []
    if not them or not them[0]:
        return None
    u = them[0]
    prof = u.get("profile") or {}
    p = Profile("Keybase", u["basics"]["username"], f"https://keybase.io/{u['basics']['username']}", prof.get("full_name") or None, clean_text(prof.get("bio")),
                prof.get("location") or None, avatar=((u.get("pictures") or {}).get("primary") or {}).get("url"),
                created_at=iso_from_unix(u["basics"].get("ctime")), category="tech")
    # Keybase proofs are cryptographically verified links between identities — the strongest pivot we have.
    for proof in (u.get("proofs_summary") or {}).get("all") or []:
        p.linked_accounts.append({"service": proof.get("proof_type", "").replace("generic_web_site", "website").replace("dns", "domain"),
                                  "handle": proof.get("nametag", ""), "url": proof.get("service_url") or proof.get("proof_url", ""), "verified": "keybase-proof"})
    return p


async def bluesky(client: httpx.AsyncClient, username: str) -> Profile | None:
    actor = username if "." in username else f"{username}.bsky.social"
    try:
        u = await _json(client, f"https://public.api.bsky.app/xrpc/app.bsky.actor.getProfile?actor={quote(actor)}")
    except httpx.HTTPStatusError:
        return None  # the API answers 400 for unknown handles
    if not u:
        return None
    bio = clean_text(u.get("description"))
    return Profile("Bluesky", u["handle"], f"https://bsky.app/profile/{u['handle']}", u.get("displayName") or None, bio,
                   emails=extract_emails(bio), links=extract_urls(bio), avatar=u.get("avatar"), created_at=u.get("createdAt"),
                   followers=_ints(u.get("followersCount")), following=_ints(u.get("followsCount")), category="social", stats={"posts": u.get("postsCount"), "did": u.get("did")})


async def mastodon(client: httpx.AsyncClient, username: str) -> Profile | None:
    u = await _json(client, f"https://mastodon.social/api/v1/accounts/lookup?acct={quote(username)}")
    if not u or not u.get("id"):
        return None
    bio = clean_text(_strip_tags(u.get("note", "")))
    links: list[str] = []
    for f in u.get("fields") or []:
        links += extract_urls(_strip_tags(f.get("value", "")))
    return Profile("Mastodon", u.get("acct", username), u.get("url"), u.get("display_name") or None, bio, emails=extract_emails(bio),
                   links=links + extract_urls(bio), avatar=u.get("avatar"), created_at=u.get("created_at"),
                   followers=_ints(u.get("followers_count")), following=_ints(u.get("following_count")), category="social",
                   stats={"posts": u.get("statuses_count"), "last_status_at": u.get("last_status_at"), "bot": u.get("bot")})


async def gravatar(client: httpx.AsyncClient, username_or_hash: str) -> Profile | None:
    u = await _json(client, f"https://api.gravatar.com/v3/profiles/{quote(username_or_hash)}")
    if not u or not u.get("profile_url"):
        return None
    p = Profile("Gravatar", u.get("hash", username_or_hash), u.get("profile_url"), u.get("display_name") or None, clean_text(u.get("description")),
                u.get("location") or None, u.get("company") or None, avatar=u.get("avatar_url"), category="images",
                stats={"job_title": u.get("job_title") or None, "pronouns": u.get("pronouns") or None})
    for acct in u.get("verified_accounts") or []:
        p.linked_accounts.append({"service": acct.get("service_label", ""), "handle": acct.get("service_label", ""), "url": acct.get("url", ""), "verified": "gravatar"})
    return p


async def telegram(client: httpx.AsyncClient, username: str) -> Profile | None:
    """Public t.me preview page: display name, bio and subscriber/member counts for channels."""
    if not re.match(r"^[A-Za-z]\w{3,31}$", username):
        return None
    r = await client.get(f"https://t.me/{quote(username)}", headers={"User-Agent": BROWSER_UA}, follow_redirects=True)
    if r.status_code != 200:
        return None
    name = re.search(r'<div class="tgme_page_title"[^>]*>\s*<span[^>]*>(.*?)</span>', r.text, re.S)
    if not name:
        return None  # unknown usernames render a generic page without a title
    bio = re.search(r'<div class="tgme_page_description[^"]*"[^>]*>(.*?)</div>', r.text, re.S)
    extra = re.search(r'<div class="tgme_page_extra">(.*?)</div>', r.text, re.S)
    photo = re.search(r'<img class="tgme_page_photo_image" src="([^"]+)"', r.text)
    bio_text = clean_text(_strip_tags(bio.group(1))) if bio else None
    return Profile("Telegram", username, f"https://t.me/{username}", clean_text(_strip_tags(name.group(1)), 120), bio_text,
                   emails=extract_emails(bio_text or ""), links=extract_urls(bio_text or ""), avatar=photo.group(1) if photo else None,
                   category="social", stats={"members": clean_text(_strip_tags(extra.group(1)), 60) if extra else None})


# ───────────────────────────────── gaming ─────────────────────────────────

async def chesscom(client: httpx.AsyncClient, username: str) -> Profile | None:
    u = await _json(client, f"https://api.chess.com/pub/player/{quote(username.lower())}")
    if not u or not u.get("username"):
        return None
    country = (u.get("country") or "").rsplit("/", 1)[-1] or None
    return Profile("Chess.com", u["username"], u.get("url"), u.get("name") or None, None, u.get("location") or country, avatar=u.get("avatar"),
                   created_at=iso_from_unix(u.get("joined")), followers=_ints(u.get("followers")), category="gaming",
                   stats={"country": country, "last_online": iso_from_unix(u.get("last_online")), "status": u.get("status")})


async def lichess(client: httpx.AsyncClient, username: str) -> Profile | None:
    u = await _json(client, f"https://lichess.org/api/user/{quote(username)}")
    if not u or u.get("disabled"):
        return None
    prof = u.get("profile") or {}
    name = " ".join(x for x in (prof.get("firstName") or prof.get("realName"), prof.get("lastName")) if x) or None
    bio = clean_text(prof.get("bio"))
    return Profile("Lichess", u["username"], u.get("url"), name, bio, prof.get("location") or prof.get("flag") or None,
                   links=extract_urls(prof.get("links", "")) + extract_urls(bio), created_at=iso_from_unix(u.get("createdAt"), millis=True),
                   category="gaming", stats={"games": (u.get("count") or {}).get("all"), "last_seen": iso_from_unix(u.get("seenAt"), millis=True)})


# ───────────────────────────── v4: more public APIs ─────────────────────────────

async def stackexchange(client: httpx.AsyncClient, username: str) -> Profile | None:
    """Stack Overflow user by exact display name, plus every linked Stack Exchange site (one network account)."""
    data = await _json(client, f"https://api.stackexchange.com/2.3/users?inname={quote(username)}&site=stackoverflow&pagesize=20&order=desc&sort=reputation")
    items = [u for u in (data or {}).get("items") or [] if (u.get("display_name") or "").lower() == username.lower()]
    if not items:
        return None
    u = items[0]
    p = Profile("Stack Overflow", u["display_name"], u.get("link"), u.get("display_name"), None, _html_unescape(u.get("location")),
                website=u.get("website_url") or None, avatar=u.get("profile_image"), created_at=iso_from_unix(u.get("creation_date")), category="coding",
                stats={"reputation": u.get("reputation"), "badges": u.get("badge_counts"), "user_id": u.get("user_id"), "account_id": u.get("account_id"),
                       "last_access": iso_from_unix(u.get("last_access_date"))})
    if u.get("account_id"):
        assoc = await _json(client, f"https://api.stackexchange.com/2.3/users/{u['account_id']}/associated?pagesize=100") or {}
        sites = [{"site": a.get("site_name"), "url": a.get("site_url"), "reputation": a.get("reputation"), "user_id": a.get("user_id")} for a in assoc.get("items") or []]
        p.stats["network_sites"] = sites
        p.stats["network_site_count"] = len(sites)
    return p


async def codewars(client: httpx.AsyncClient, username: str) -> Profile | None:
    u = await _json(client, f"https://www.codewars.com/api/v1/users/{quote(username)}")
    if not u or not u.get("username"):
        return None
    return Profile("Codewars", u["username"], f"https://www.codewars.com/users/{u['username']}", u.get("name") or None, None, company=u.get("clan") or None,
                   category="coding", stats={"honor": u.get("honor"), "rank": ((u.get("ranks") or {}).get("overall") or {}).get("name"),
                                             "completed": (u.get("codeChallenges") or {}).get("totalCompleted"), "skills": u.get("skills") or [],
                                             "languages": list(((u.get("ranks") or {}).get("languages") or {}).keys())[:8]})


LEETCODE_QUERY = """query($u:String!){matchedUser(username:$u){username profile{realName aboutMe countryName company school websites ranking userAvatar skillTags}
submitStatsGlobal{acSubmissionNum{difficulty count}}}}"""


async def leetcode(client: httpx.AsyncClient, username: str) -> Profile | None:
    r = await client.post("https://leetcode.com/graphql", json={"query": LEETCODE_QUERY, "variables": {"u": username}},
                          headers={"Referer": "https://leetcode.com", "User-Agent": BROWSER_UA, "Content-Type": "application/json"})
    if r.status_code == 429:
        raise RateLimited("leetcode")
    if r.status_code >= 400:
        return None
    u = ((r.json() or {}).get("data") or {}).get("matchedUser")
    if not u:
        return None
    prof = u.get("profile") or {}
    solved = {s["difficulty"]: s["count"] for s in ((u.get("submitStatsGlobal") or {}).get("acSubmissionNum") or [])}
    about = clean_text(prof.get("aboutMe"))
    return Profile("LeetCode", u["username"], f"https://leetcode.com/u/{u['username']}/", prof.get("realName") or None, about, prof.get("countryName") or None,
                   prof.get("company") or None, (prof.get("websites") or [None])[0], extract_emails(about), prof.get("userAvatar"),
                   links=[w for w in prof.get("websites") or [] if w], category="coding",
                   stats={"school": prof.get("school"), "education": prof.get("school"), "ranking": prof.get("ranking"), "solved": solved.get("All"), "skills": prof.get("skillTags") or []})


async def steam(client: httpx.AsyncClient, username: str) -> Profile | None:
    r = await client.get(f"https://steamcommunity.com/id/{quote(username)}/?xml=1", follow_redirects=True)
    if r.status_code >= 400 or "<steamID64>" not in r.text:
        return None
    x = lambda tag: _html_unescape(_xml_tag(r.text, tag))
    if x("privacyState") and x("privacyState") != "public":
        return Profile("Steam", username, f"https://steamcommunity.com/id/{username}", x("steamID"), None, category="gaming", stats={"privacy": x("privacyState"), "steam_id64": x("steamID64")})
    summary = clean_text(_strip_tags(x("summary") or ""))
    return Profile("Steam", username, f"https://steamcommunity.com/id/{username}", x("steamID"), summary, x("location") or None,
                   emails=extract_emails(summary), avatar=x("avatarFull") or None, links=extract_urls(summary), category="gaming",
                   stats={"real_name": x("realname") or None, "member_since": x("memberSince"), "steam_id64": x("steamID64"), "online_state": x("onlineState"),
                          "vac_banned": x("vacBanned") == "1"})


async def medium(client: httpx.AsyncClient, username: str) -> Profile | None:
    r = await client.get(f"https://medium.com/feed/@{quote(username)}", headers={"User-Agent": BROWSER_UA}, follow_redirects=True)
    if r.status_code >= 400 or "<rss" not in r.text[:500]:
        return None
    title = _html_unescape(_xml_tag(r.text, "title"))
    name = re.sub(r"^Stories by (.+?) on Medium$", r"\1", title) if title else None
    posts = []
    for item in re.findall(r"<item>(.*?)</item>", r.text, re.S)[:20]:
        posts.append({"title": _html_unescape(_xml_tag(item, "title")), "url": _xml_tag(item, "link"), "date": _rfc822(_xml_tag(item, "pubDate")),
                      "tags": [_html_unescape(c) for c in re.findall(r"<category><!\[CDATA\[(.*?)\]\]></category>", item)]})
    return Profile("Medium", username, f"https://medium.com/@{username}", name, clean_text(_html_unescape(_xml_tag(r.text, "description"))), category="blog",
                   avatar=_xml_tag(r.text, "url") or None, stats={"recent_posts": posts, "posts_in_feed": len(posts),
                                                                  "last_activity": posts[0]["date"] if posts else None})


async def cratesio(client: httpx.AsyncClient, username: str) -> Profile | None:
    data = await _json(client, f"https://crates.io/api/v1/users/{quote(username)}")
    u = (data or {}).get("user")
    if not u:
        return None
    crates = await _json(client, f"https://crates.io/api/v1/crates?user_id={u['id']}&per_page=20") or {}
    return Profile("crates.io", u["login"], f"https://crates.io/users/{u['login']}", u.get("name") or None, avatar=u.get("avatar"), category="coding",
                   linked_accounts=[{"service": "github", "handle": u["login"], "url": u.get("url") or f"https://github.com/{u['login']}", "verified": "crates.io GitHub login"}],
                   stats={"crates": [c["name"] for c in crates.get("crates") or []], "crate_count": (crates.get("meta") or {}).get("total")})


async def pypi(client: httpx.AsyncClient, username: str) -> Profile | None:
    r = await client.get(f"https://pypi.org/user/{quote(username)}/", headers={"User-Agent": BROWSER_UA}, follow_redirects=True)
    if r.status_code >= 400 or "author-profile" not in r.text:
        return None
    name = re.search(r'author-profile__name">\s*([^<]+)', r.text)
    joined = re.search(r'<time[^>]+datetime="([^"]+)"', r.text)
    projects = re.findall(r'package-snippet__title">\s*([^<]+)', r.text)
    avatar = re.search(r'<img[^>]+src="(https://[^"]*gravatar[^"]*|https://pypi-camo[^"]+)"', r.text)
    return Profile("PyPI", username, f"https://pypi.org/user/{username}/", _html_unescape(name.group(1).strip()) if name else None,
                   avatar=avatar.group(1) if avatar else None, created_at=joined.group(1) if joined else None, category="coding",
                   stats={"projects": [p.strip() for p in projects[:20]], "project_count": len(projects)})


def _xml_tag(text: str, tag: str) -> str:
    m = re.search(rf"<{tag}>(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?</{tag}>", text or "", re.S)
    return m.group(1).strip() if m else ""


def _html_unescape(value: str | None) -> str | None:
    from html import unescape
    return unescape(value) if value else value


def _rfc822(value: str) -> str | None:
    from email.utils import parsedate_to_datetime
    try:
        return parsedate_to_datetime(value).isoformat()
    except (TypeError, ValueError):
        return None


ENRICHERS: dict[str, Enricher] = {
    "GitHub": github, "GitLab": gitlab, "dev.to": devto, "Docker Hub": dockerhub, "npm": npm, "Codeforces": codeforces,
    "Reddit": reddit, "Hacker News": hackernews, "Keybase": keybase, "Bluesky": bluesky, "Mastodon": mastodon,
    "Gravatar": gravatar, "Chess.com": chesscom, "Lichess": lichess, "Telegram": telegram,
    "Stack Overflow": stackexchange, "Codewars": codewars, "LeetCode": leetcode, "Steam": steam, "Medium": medium, "crates.io": cratesio, "PyPI": pypi,
}

# Linked-account service names → enricher, for recursive pivoting (Maigret-style).
SERVICE_ENRICHER = {
    "github": "GitHub", "gitlab": "GitLab", "reddit": "Reddit", "hackernews": "Hacker News", "hacker news": "Hacker News",
    "keybase": "Keybase", "bluesky": "Bluesky", "mastodon": "Mastodon", "dev.to": "dev.to", "devto": "dev.to",
    "docker hub": "Docker Hub", "npm": "npm", "telegram": "Telegram", "lichess": "Lichess", "chess.com": "Chess.com", "codeforces": "Codeforces",
    "stackoverflow": "Stack Overflow", "stack overflow": "Stack Overflow", "codewars": "Codewars", "leetcode": "LeetCode", "steam": "Steam",
    "medium": "Medium", "pypi": "PyPI", "crates.io": "crates.io",
}

# WhatsMyName site names that a dedicated enricher already covers (so we skip generic scraping for them).
COVERED_SITES = {
    "GitHub (User)", "GitHub (Gists)", "GitLab", "dev.to", "Docker Hub (User)", "npm", "Codeforces", "Reddit", "Hacker News",
    "Keybase", "Bluesky Username", "Mastodon API", "Mastodon-mastodon", "Gravatar", "Chess.com", "lichess.org", "Telegram",
    "Codewars", "LeetCode", "Medium", "pypi", "StackOverflow", "Steam",
}


async def html_profile(client: httpx.AsyncClient, site: str, url: str, username: str, category: str = "") -> Profile | None:
    """Fallback enrichment for any discovered profile page: OpenGraph + bio indicators."""
    response = await client.get(url, headers={"User-Agent": BROWSER_UA, "Accept-Language": "en"}, follow_redirects=True)
    if response.status_code >= 400 or "html" not in response.headers.get("content-type", ""):
        return None
    meta = parse_html_meta(response.text)
    description = str(meta["description"])
    if not meta["title"] and not description:
        return None
    image = str(meta["image"]) or None
    if image and image.startswith("/"):
        image = str(response.url.join(image))
    return Profile(site, username, url, str(meta["title"]) or None, description or None, avatar=image, emails=extract_emails(description),
                   links=list(dict.fromkeys(extract_urls(description) + [l for l in meta["rel_me"] if str(l).startswith("http")]))[:10],
                   category=category, source="html")


def gravatar_hash(email: str) -> str:
    return hashlib.sha256(email.strip().lower().encode()).hexdigest()


def _strip_tags(html: str) -> str:
    return re.sub(r"<[^>]+>", " ", html or "")
