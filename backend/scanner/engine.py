from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable, Sequence
from urllib.parse import quote

import httpx

from backend.config import Settings
from .models import ResultStatus, SiteDefinition, SiteResult


ProgressCallback = Callable[[SiteResult], Awaitable[None] | None]
RATE_LIMIT_TERMS = ("captcha", "cloudflare", "rate limit", "too many requests", "try again later", "access denied")


def _username_for(site: SiteDefinition, username: str) -> str:
    cleaned = username.translate(str.maketrans("", "", site.strip_bad_char))
    return quote(cleaned, safe="@._-~")


def _clean_username(site: SiteDefinition, username: str) -> str:
    return username.translate(str.maketrans("", "", site.strip_bad_char))


def build_urls(site: SiteDefinition, username: str) -> tuple[str, str | None]:
    """Return (request URL, user-facing profile URL) from a dataset record."""
    account = _username_for(site, username)
    check_url = site.uri_check.replace("{account}", account)
    profile = site.uri_pretty.replace("{account}", account) if site.uri_pretty else check_url
    return check_url, profile


def classify_response(site: SiteDefinition, status_code: int, body: str) -> ResultStatus:
    body_lower = body.lower()
    if status_code == 429 or any(term in body_lower for term in RATE_LIMIT_TERMS):
        return ResultStatus.RATE_LIMITED
    if status_code == site.e_code and (not site.e_string or site.e_string in body):
        return ResultStatus.FOUND
    if status_code == site.m_code and (not site.m_string or site.m_string in body):
        return ResultStatus.NOT_FOUND
    return ResultStatus.ERROR


class Scanner:
    def __init__(self, settings: Settings, sites: Sequence[SiteDefinition], client: httpx.AsyncClient | None = None):
        self.settings = settings
        self.sites = list(sites)
        self._client = client

    async def _request(self, site: SiteDefinition, username: str, client: httpx.AsyncClient) -> SiteResult:
        check_url, profile_url = build_urls(site, username)
        rendered_body = site.post_body.replace("{account}", _clean_username(site, username)) if site.post_body else None
        method = "POST" if site.post_body else "GET"
        headers = {"User-Agent": self.settings.user_agent, **site.headers}
        last_error: str | None = None
        for attempt in range(self.settings.max_retries + 1):
            if self.settings.request_delay:
                await asyncio.sleep(self.settings.request_delay)
            started = time.perf_counter()
            try:
                response = await client.request(method, check_url, headers=headers, content=rendered_body, follow_redirects=True)
                elapsed = int((time.perf_counter() - started) * 1000)
                status = classify_response(site, response.status_code, response.text)
                error = None if status in (ResultStatus.FOUND, ResultStatus.NOT_FOUND) else f"HTTP {response.status_code} did not match dataset rules"
                return SiteResult(site.name, username, profile_url, check_url, status, site.category, response.status_code, elapsed, error, method)
            except httpx.TimeoutException:
                last_error = "request timed out"
            except httpx.HTTPError as exc:
                last_error = f"{type(exc).__name__}: {exc}"
            except Exception as exc:  # a single site must never abort the scan
                last_error = f"{type(exc).__name__}: {exc}"
            if attempt < self.settings.max_retries:
                await asyncio.sleep(min(0.5 * (attempt + 1), 2.0))
        return SiteResult(site.name, username, profile_url, check_url, ResultStatus.ERROR, site.category, error=last_error, method=method)

    async def scan(self, username: str, on_result: ProgressCallback | None = None) -> list[SiteResult]:
        semaphore = asyncio.Semaphore(self.settings.max_concurrency)
        client = self._client or httpx.AsyncClient(timeout=self.settings.request_timeout)
        own_client = self._client is None

        async def one(site: SiteDefinition) -> SiteResult:
            async with semaphore:
                if site.validation_error:
                    result = SiteResult(site.name, username, None, None, ResultStatus.ERROR, site.category, error=f"Invalid site definition: {site.validation_error}")
                else:
                    result = await self._request(site, username, client)
                if on_result:
                    callback_result = on_result(result)
                    if asyncio.iscoroutine(callback_result):
                        await callback_result
                return result

        try:
            return list(await asyncio.gather(*(one(site) for site in self.sites)))
        finally:
            if own_client:
                await client.aclose()
