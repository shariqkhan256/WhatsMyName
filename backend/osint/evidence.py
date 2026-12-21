"""Evidence capture with chain of custody.

For each URL: the raw HTTP response body (exactly as served) and, when a Chromium-family browser
is installed, a full-page headless screenshot. Every artefact gets a SHA-256 digest and UTC
timestamp; a manifest lists them and is itself hashed. The manifest digest is written to the
hash-chained audit log, so later tampering with either the files or the manifest is detectable.
"""
from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import httpx

from .enrichers import BROWSER_UA

COLLECTOR = "WhatsMyName OSINT Console v4 evidence collector"
CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe", r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
]


def find_browser() -> str | None:
    if (env := os.getenv("CHROME_PATH")) and Path(env).exists():
        return env
    for c in CANDIDATES:
        if Path(c).exists():
            return c
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable", "microsoft-edge", "msedge", "chrome"):
        if found := shutil.which(name):
            return found
    return None


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


async def run_browser(browser: str, args: list[str], timeout: float = 45) -> bool:
    profile = tempfile.mkdtemp(prefix="osint-chrome-")
    cmd = [browser, "--headless=new", "--disable-gpu", "--hide-scrollbars", "--no-first-run", "--no-default-browser-check", "--disable-extensions",
           "--mute-audio", f"--user-data-dir={profile}", *args]
    # Chromium's sandbox needs user namespaces, which Docker's default seccomp profile blocks; inside a
    # container (or as root) the container is the isolation boundary, so the sandbox is disabled there.
    in_container = Path("/.dockerenv").exists() or os.getenv("CHROME_NO_SANDBOX") == "1"
    if sys.platform.startswith("linux") and (in_container or os.geteuid() == 0):
        cmd.insert(1, "--no-sandbox")
    try:
        proc = await asyncio.create_subprocess_exec(*cmd, stdout=asyncio.subprocess.DEVNULL, stderr=asyncio.subprocess.DEVNULL)
        try:
            await asyncio.wait_for(proc.wait(), timeout=timeout)
        except asyncio.TimeoutError:
            proc.kill()
            return False
        return proc.returncode == 0
    except (OSError, NotImplementedError):
        return False
    finally:
        shutil.rmtree(profile, ignore_errors=True)


async def screenshot(browser: str, url: str, out: Path) -> bool:
    ok = await run_browser(browser, ["--window-size=1366,2200", f"--screenshot={out}", url])
    return ok and out.exists() and out.stat().st_size > 0


async def html_to_pdf(html: str, browser: str | None = None) -> bytes | None:
    browser = browser or find_browser()
    if not browser:
        return None
    with tempfile.TemporaryDirectory(prefix="osint-pdf-") as tmp:
        src, dst = Path(tmp) / "report.html", Path(tmp) / "report.pdf"
        src.write_text(html, encoding="utf-8")
        ok = await run_browser(browser, ["--no-pdf-header-footer", f"--print-to-pdf={dst}", src.as_uri()], timeout=60)
        return dst.read_bytes() if ok and dst.exists() else None


async def capture(client: httpx.AsyncClient, inv_id: str, items: list[dict[str, str]], base: Path, analyst: str, log=lambda *_: None) -> dict[str, Any]:
    """items: [{url, label}] → manifest dict (also written to <base>/<inv_id>/manifest.json)."""
    folder = base / inv_id
    folder.mkdir(parents=True, exist_ok=True)
    browser = find_browser()
    sem = asyncio.Semaphore(2)
    entries: list[dict[str, Any]] = []

    async def one(i: int, item: dict[str, str]) -> None:
        url = item["url"]
        entry: dict[str, Any] = {"n": i, "url": url, "label": item.get("label"), "captured_at": datetime.now(timezone.utc).isoformat(), "artefacts": []}
        async with sem:
            try:
                r = await client.get(url, headers={"User-Agent": BROWSER_UA, "Accept-Language": "en"}, follow_redirects=True, timeout=20)
                body = folder / f"{i:03d}-response.bin"
                body.write_bytes(r.content)
                entry.update({"http_status": r.status_code, "final_url": str(r.url), "content_type": r.headers.get("content-type"),
                              "server_date": r.headers.get("date")})
                entry["artefacts"].append({"type": "http-body", "file": body.name, "bytes": body.stat().st_size, "sha256": sha256_file(body)})
            except httpx.HTTPError as exc:
                entry["error"] = f"{type(exc).__name__}"
            if browser:
                shot = folder / f"{i:03d}-screenshot.png"
                if await screenshot(browser, url, shot):
                    entry["artefacts"].append({"type": "screenshot", "file": shot.name, "bytes": shot.stat().st_size, "sha256": sha256_file(shot)})
        entries.append(entry)

    await asyncio.gather(*(one(i + 1, it) for i, it in enumerate(items)))
    entries.sort(key=lambda e: e["n"])
    manifest = {"case": inv_id, "collector": COLLECTOR, "analyst": analyst, "created_at": datetime.now(timezone.utc).isoformat(),
                "browser": Path(browser).name if browser else None, "hash_algorithm": "SHA-256", "items": entries}
    body = json.dumps(manifest, indent=2, sort_keys=True)
    (folder / "manifest.json").write_text(body, encoding="utf-8")
    manifest["manifest_sha256"] = hashlib.sha256(body.encode()).hexdigest()
    log(f"Evidence: {sum(len(e['artefacts']) for e in entries)} artefacts from {len(entries)} URLs hashed (manifest {manifest['manifest_sha256'][:16]}…).", "success")
    return manifest


def verify(inv_id: str, base: Path, expected_manifest_sha: str | None) -> dict[str, Any]:
    folder = base / inv_id
    mf = folder / "manifest.json"
    if not mf.exists():
        return {"valid": False, "reason": "no manifest"}
    body = mf.read_text(encoding="utf-8")
    actual = hashlib.sha256(body.encode()).hexdigest()
    problems = [] if not expected_manifest_sha or actual == expected_manifest_sha else ["manifest digest differs from the audit-log record"]
    for e in json.loads(body)["items"]:
        for a in e["artefacts"]:
            f = folder / a["file"]
            if not f.exists():
                problems.append(f"{a['file']} missing")
            elif sha256_file(f) != a["sha256"]:
                problems.append(f"{a['file']} modified")
    return {"valid": not problems, "manifest_sha256": actual, "problems": problems}
