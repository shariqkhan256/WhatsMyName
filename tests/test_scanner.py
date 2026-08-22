from __future__ import annotations

import asyncio
from pathlib import Path

import httpx
import pytest

from backend.config import Settings
from backend.scanner.engine import Scanner, build_urls, classify_response
from backend.scanner.models import ResultStatus, SiteDefinition, SiteResult
from backend.scanner.parser import load_sites


DATA = Path(__file__).parents[1] / "wmn-data.json"


def site(**overrides):
    values = dict(name="Example", uri_check="https://example.test/u/{account}", e_code=200, e_string="profile", m_code=404, m_string="missing", category="social")
    values.update(overrides)
    return SiteDefinition(**values)


def test_dataset_parses_without_replacing_source():
    sites = load_sites(DATA)
    assert len(sites) > 700
    assert any(item.name == "AniList" and item.post_body for item in sites)


def test_malformed_site_is_reported_not_raised():
    from backend.scanner.parser import parse_site
    parsed = parse_site({"name": "Broken"}, 2)
    assert parsed.validation_error and parsed.name == "Broken"


def test_url_generation_and_detection():
    definition = site(uri_pretty="https://example.test/@{account}", strip_bad_char=".")
    check, profile = build_urls(definition, "a.b")
    assert check.endswith("/u/ab") and profile.endswith("/@ab")
    assert classify_response(definition, 200, "a profile page") is ResultStatus.FOUND
    assert classify_response(definition, 404, "missing") is ResultStatus.NOT_FOUND
    assert classify_response(definition, 429, "slow down") is ResultStatus.RATE_LIMITED
    assert classify_response(definition, 200, "unexpected") is ResultStatus.ERROR


@pytest.mark.asyncio
async def test_timeout_and_connection_failure_are_site_errors():
    async def handler(request):
        if request.url.path.endswith("timeout"):
            raise httpx.ReadTimeout("slow", request=request)
        raise httpx.ConnectError("offline", request=request)

    transport = httpx.MockTransport(handler)
    client = httpx.AsyncClient(transport=transport)
    settings = Settings(request_timeout=0.2, max_retries=0)
    results = await Scanner(settings, [site(name="timeout", uri_check="https://x/timeout/{account}"), site(name="down", uri_check="https://x/down/{account}")], client).scan("alice")
    await client.aclose()
    assert {result.status for result in results} == {ResultStatus.ERROR}
    assert all(result.error for result in results)


@pytest.mark.asyncio
async def test_concurrency_limit_is_respected():
    sites = [site(name=str(i)) for i in range(8)]
    scanner = Scanner(Settings(max_concurrency=2), sites, httpx.AsyncClient(transport=httpx.MockTransport(lambda request: httpx.Response(200, text="profile", request=request))))
    active = 0
    maximum = 0

    async def fake_request(definition, username, client):
        nonlocal active, maximum
        active += 1
        maximum = max(maximum, active)
        await asyncio.sleep(0.005)
        active -= 1
        return SiteResult(definition.name, username, "https://profile", "https://check", ResultStatus.FOUND)

    scanner._request = fake_request  # type: ignore[method-assign]
    results = await scanner.scan("alice")
    await scanner._client.aclose()
    assert len(results) == 8 and maximum == 2
