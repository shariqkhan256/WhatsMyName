"""Tests for phone intel, search dorking, the identity crawler, avatar matching and recursive pivots (no network)."""
from __future__ import annotations

import base64
import io
import json

import httpx
import pytest

from backend.osint import enrichers as E
from backend.osint import imagematch, phone
from backend.osint.correlate import build_profile
from backend.osint.crawler import Crawler, deobfuscate_emails, page_to_profile
from backend.osint.investigation import Investigation, Investigator, Options
from backend.osint.models import Profile
from backend.osint.search import SearchEngine, _bing_target, classify_social, dorks_for, parse_linkedin, relevant_hit
from backend.osint.targets import TargetType, classify
from backend.config import Settings


# ── phone ──

def test_phone_classification_and_analysis():
    t = classify("0300-1234567", None, "PK")
    assert t.type is TargetType.PHONE and t.phone == "+923001234567"
    assert classify("2024").type is TargetType.USERNAME  # short digit strings stay usernames
    info = phone.analyse("+923001234567")
    assert info["valid"] and info["country"] == "Pakistan" and info["line_type"] == "mobile" and info["carrier"]
    assert {"+923001234567", "0300 1234567", "03001234567"} <= set(info["formats"])
    assert any("wa.me/923001234567" in m["url"] for m in info["manual_checks"])
    assert phone.dorks(info) and all('"+923001234567"' in q for _, q in phone.dorks(info))
    assert phone.analyse("+1 000")["valid"] is False


def test_find_numbers_in_text():
    assert phone.find_numbers("Call +44 20 7946 0958, or local 0300 1234567. Order #12345678.", "PK") == ["+442079460958", "+923001234567"]


# ── search ──

def test_social_url_classification_is_host_anchored():
    assert classify_social("https://www.linkedin.com/in/jane-doe-1a2b") == ("LinkedIn", "jane-doe-1a2b")
    assert classify_social("https://instagram.com/jane.doe/") == ("Instagram", "jane.doe")
    assert classify_social("https://docs.github.com/en/x") is None
    assert classify_social("https://www.instagram.com/p/abc123/") is None
    assert classify_social("https://x.com/home") is None


def test_linkedin_title_parsing_and_relevance():
    parsed = parse_linkedin("Jane Doe - Security Engineer - Acme Corp | LinkedIn", "Location: Lahore, Pakistan · 500+ connections on LinkedIn. Education: FAST NUCES")
    assert parsed == {"name": "Jane Doe", "headline": "Security Engineer", "company": "Acme Corp", "location": "Lahore, Pakistan", "connections": "500+", "education": "FAST NUCES"}
    hit = {"handle": "jane-doe-1a2b", "parsed": parsed}
    assert relevant_hit(hit, ["octocat"], ["Jane Doe"]) and not relevant_hit(hit, ["octocat"], ["John Smith"])
    assert relevant_hit({"handle": "jane_doe", "parsed": {}}, ["jane.doe"], [])


def test_dorks_per_target_type():
    assert any("site:linkedin.com/in" in q for _, q in dorks_for(classify("Jane Doe")))
    assert any('"jane@acme.io"' in q for _, q in dorks_for(classify("jane@acme.io")))
    assert any("filetype:pdf" in q for _, q in dorks_for(classify("acme.io")))


def test_bing_redirect_unwrapping():
    wrapped = "https://www.bing.com/ck/a?!&&p=x&u=a1" + base64.urlsafe_b64encode(b"https://www.linkedin.com/in/jane").decode().rstrip("=") + "&ntb=1"
    assert _bing_target(wrapped) == "https://www.linkedin.com/in/jane"


@pytest.mark.asyncio
async def test_search_engine_parses_results_and_falls_back():
    ddg = ('<div class="result"><a rel="nofollow" class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fwww.linkedin.com%2Fin%2Fjane-doe">Jane Doe - Engineer - Acme | LinkedIn</a>'
           '<a class="result__snippet" href="#">Location: Berlin · jane@acme.io</a></div>')

    def handler(request: httpx.Request) -> httpx.Response:
        if "duckduckgo" in request.url.host:
            return httpx.Response(200, text=ddg) if b"jane" in request.content.lower() else httpx.Response(202, text="anomaly-modal")
        return httpx.Response(429)

    logs = []
    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        engine = SearchEngine(client, lambda m, l="info": logs.append(m), delay=0)
        out = await engine.run([("p1", 'site:linkedin.com/in "Jane Doe"'), ("p2", '"zzz"'), ("p3", '"yyy"')], 5, "US", phone.find_numbers)
    hit = out["hits"][0]
    assert hit["platform"] == "LinkedIn" and hit["parsed"]["company"] == "Acme" and hit["emails"] == ["jane@acme.io"]
    assert out["blocked"] and set(out["throttled"]) == {"DuckDuckGo", "Bing", "Mojeek"}
    assert [q["status"] for q in out["queries"]] == ["done", "blocked", "manual"]
    assert all(q["links"]["Google"].startswith("https://www.google.com/search?q=") for q in out["queries"])


# ── crawler ──

OWNER_HOME = """<html><head><title>Jane Doe</title>
<script type="application/ld+json">{"@context":"https://schema.org","@type":"Person","name":"Jane Doe","jobTitle":"Pentester",
"worksFor":{"@type":"Organization","name":"Acme"},"address":{"addressLocality":"Lahore","addressCountry":"PK"},
"sameAs":["https://github.com/janedoe","https://www.instagram.com/jane.doe"]}</script></head>
<body><a href="/contact">Contact</a><a href="/blog/post-1">A post</a><a href="https://linktr.ee/janedoe">links</a></body></html>"""
OWNER_CONTACT = """<html><body>Write to jane [at] janedoe [dot] dev or <a href="tel:+923001234567">call</a>. <a href="mailto:hi@janedoe.dev">mail</a></body></html>"""
ARTICLE = """<html><head><script type="application/ld+json">{"@type":"BlogPosting","author":{"@type":"Person","name":"Some Author"}}</script></head></html>"""
LINKTREE = """<html><head><meta property="og:title" content="@janedoe"></head><body>
<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"account":{"description":"security nerd","links":[{"url":"https://t.me/janedoe_sec"}]}}}}</script></body></html>"""


def _site(request: httpx.Request) -> httpx.Response:
    html = {"/": OWNER_HOME, "/contact": OWNER_CONTACT, "/blog/post-1": ARTICLE}
    if request.url.host == "janedoe.dev":
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /private", headers={"content-type": "text/plain"})
        if request.url.path in html:
            return httpx.Response(200, text=html[request.url.path], headers={"content-type": "text/html"})
    if request.url.host == "linktr.ee" and request.url.path == "/janedoe":
        return httpx.Response(200, text=LINKTREE, headers={"content-type": "text/html"})
    if request.url.path == "/robots.txt":
        return httpx.Response(404)
    return httpx.Response(404, text="nope", headers={"content-type": "text/html"})


@pytest.mark.asyncio
async def test_crawler_extracts_identity_and_stays_in_scope():
    async with httpx.AsyncClient(transport=httpx.MockTransport(_site)) as client:
        pages = await Crawler(client, max_pages=20, max_depth=2, default_region="PK", platform_hosts={"github.com", "instagram.com"}).crawl([("https://janedoe.dev", "website listed on GitHub")])
    by_url = {p.url: p for p in pages}
    home, contact = by_url["https://janedoe.dev"], by_url["https://janedoe.dev/contact"]
    assert home.person["name"] == "Jane Doe" and home.person["works_for"] == "Acme" and home.person["location"] == "Lahore, PK"
    assert {s["platform"] for s in home.social} >= {"GitHub", "Instagram"}
    assert set(contact.emails) == {"jane@janedoe.dev", "hi@janedoe.dev"} and contact.phones == ["+923001234567"]
    assert "https://janedoe.dev/blog/post-1" not in by_url  # only contact/about pages are followed
    tree = by_url["https://linktr.ee/janedoe"]
    assert tree.kind == "link-in-bio" and any(s["platform"] == "Telegram" for s in tree.social)
    prof = page_to_profile(home)
    assert prof and prof.display_name == "Jane Doe" and prof.company == "Acme" and prof.source == "web"


def test_obfuscated_emails():
    assert deobfuscate_emails("mail jane (at) example (dot) co (dot) uk or bob[at]x[dot]io") == ["jane@example.co.uk", "bob@x.io"]


@pytest.mark.asyncio
async def test_crawler_respects_robots_and_login_walls():
    def handler(request):
        if request.url.path == "/robots.txt":
            return httpx.Response(200, text="User-agent: *\nDisallow: /", headers={"content-type": "text/plain"})
        return httpx.Response(200, text="<html></html>", headers={"content-type": "text/html"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
        pages = await Crawler(client).crawl([("https://blocked.example/me", "seed")])
    assert pages[0].note == "disallowed by robots.txt — skipped"


# ── avatar matching ──

def _png(seed: int, size: int = 64) -> bytes:
    from PIL import Image
    import random
    rnd = random.Random(seed)
    cells = [rnd.randrange(256) for _ in range(64)]  # an 8×8 block pattern: survives downscaling, differs per seed
    img = Image.new("L", (size, size))
    img.putdata([cells[(y * 8 // size) * 8 + (x * 8 // size)] for y in range(size) for x in range(size)])
    buf = io.BytesIO()
    img.save(buf, "PNG")
    return buf.getvalue()


@pytest.mark.skipif(not imagematch.available(), reason="Pillow not installed")
def test_dhash_matches_resized_image_and_ignores_flat_avatars():
    from PIL import Image
    a = imagematch.dhash(_png(1))
    big = io.BytesIO()
    Image.open(io.BytesIO(_png(1))).resize((200, 200)).save(big, "PNG")
    assert imagematch.distance(a, imagematch.dhash(big.getvalue())) <= imagematch.MATCH_DISTANCE
    assert imagematch.distance(a, imagematch.dhash(_png(9))) > imagematch.MATCH_DISTANCE
    flat = io.BytesIO()
    Image.new("L", (64, 64), 200).save(flat, "PNG")
    assert imagematch.dhash(flat.getvalue()) is None


# ── correlation with the new evidence ──

def test_phone_and_avatar_evidence_cluster_profiles():
    t = classify("+923001234567")
    a = Profile("Telegram", "jd", display_name="J D", phones=["+923001234567"])
    b = Profile("janedoe.dev", "janedoe.dev", display_name="Jane Doe", phones=["+923001234567"], source="web")
    c = Profile("GitHub", "janedoe", display_name="Jane Doe", stats={"avatar_hash": "ffff0000ffff0000"})
    d = Profile("Chess.com", "janedoe", display_name="Peter Pan", location="Neverland", stats={"avatar_hash": "ffff0000ffff0001"})
    out = build_profile(t, [a, b, c, d], [], None, [], phone_data=phone.analyse("+923001234567"))
    ident = out["identity"]
    assert {"Telegram", "janedoe.dev", "GitHub", "Chess.com"} == set(ident["primary_cluster"])  # phone + name + avatar edges
    assert "lists the target phone number" in a.stats["confidence_reasons"]
    assert any("perceptual hash" in r for r in d.stats["confidence_reasons"])
    assert "Pakistan" in out["summary"]


def test_pgp_names_anchor_the_identity():
    t = classify("jane@acme.io")
    email = {"freemail": False, "disposable": False, "breaches": [], "pgp_keys": [{"key_id": "ABCD", "created": "2015-01-01T00:00:00+00:00", "uids": ["Jane Doe <jane@acme.io>"]}],
             "github_commits": [{"login": "janed", "name": "Jane Doe", "commits": 3, "first": "2016-01-01T00:00:00Z", "last": "2020-01-01T00:00:00Z", "repos": []}]}
    profiles = [Profile("GitHub", "janed", display_name="Jane Doe"), Profile("Keybase", "jane", display_name="Other Person", location="Oslo")]
    out = build_profile(t, profiles, [], email, [])
    assert out["identity"]["primary_name"] == "Jane Doe" and out["identity"]["primary_cluster"] == ["GitHub"]
    assert any("PGP key ABCD" in e["event"] for e in out["timeline"])


# ── orchestration: recursive pivot + crawl phase ──

@pytest.mark.asyncio
async def test_recursive_pivot_enriches_linked_handles(monkeypatch):
    calls = []

    async def keybase(client, username):
        return Profile("Keybase", username, display_name="Jane Doe", linked_accounts=[{"service": "github", "handle": "jane-gh", "url": "https://github.com/jane-gh"}])

    async def github(client, username):
        calls.append(username)
        return Profile("GitHub", username, url=f"https://github.com/{username}", display_name="Jane Doe") if username == "jane-gh" else None

    monkeypatch.setattr(E, "ENRICHERS", {"Keybase": keybase, "GitHub": github})
    inv = Investigation("t2", "jane", Options(sweep=False, domain_recon=False, web_search=False, crawl=False, avatar_match=False))
    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(404))) as client:
        await Investigator(Settings(), [], client).run(inv)
    data = inv.payload()
    assert data["status"] == "completed" and "jane-gh" in calls
    gh = next(p for p in data["profiles"] if p["username"] == "jane-gh")
    assert gh["via"].startswith("recursive pivot") and data["web"]["pivoted"][0]["found"]
    assert set(data["profile"]["identity"]["primary_cluster"]) == {"Keybase", "GitHub"}



@pytest.mark.asyncio
async def test_site_default_avatars_are_dropped_without_crashing():
    """Regression: 3+ same-site profiles sharing a default avatar used to raise KeyError."""
    import io
    from PIL import Image
    from backend.osint import imagematch
    from backend.osint.models import Profile

    img = Image.new("RGB", (32, 32))
    for x in range(32):
        img.putpixel((x, x), (255, 255, 255))
    buf = io.BytesIO(); img.save(buf, "PNG"); png = buf.getvalue()
    ps = [Profile("Gravatar", f"u{i}", avatar=f"https://img.test/{i}.png") for i in range(4)]
    transport = httpx.MockTransport(lambda r: httpx.Response(200, content=png, headers={"content-type": "image/png"}))
    async with httpx.AsyncClient(transport=transport) as client:
        kept = await imagematch.hash_avatars(client, ps)
    assert kept == 0 and not any("avatar_hash" in p.stats for p in ps)
