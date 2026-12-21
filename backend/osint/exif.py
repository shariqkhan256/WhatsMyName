"""Image intelligence: EXIF / GPS extraction from photos the person published, and
reverse-image-search links for every avatar (Google Lens, Yandex, Bing, TinEye).

Most platforms strip EXIF on upload; personal websites and blogs often do not.
"""
from __future__ import annotations

import asyncio
import io
from typing import Any
from urllib.parse import quote

import httpx

MAX_BYTES = 8 * 1024 * 1024
TAGS = {0x010F: "make", 0x0110: "model", 0x0131: "software", 0x0132: "modified", 0x013B: "artist", 0x8298: "copyright"}
EXIF_IFD, GPS_IFD = 0x8769, 0x8825
EXIF_TAGS = {0x9003: "taken", 0xA434: "lens", 0xA431: "camera_serial", 0x9010: "utc_offset"}


def available() -> bool:
    try:
        import PIL  # noqa: F401
        return True
    except ImportError:
        return False


def _ratio(v: Any) -> float:
    try:
        return float(v)
    except (TypeError, ValueError, ZeroDivisionError):
        num, den = v
        return num / den if den else 0.0


def _dms(values: Any, ref: str) -> float | None:
    try:
        d, m, s = (_ratio(x) for x in values)
    except (TypeError, ValueError):
        return None
    deg = d + m / 60 + s / 3600
    return -deg if str(ref).upper() in ("S", "W") else deg


def extract_exif(data: bytes) -> dict[str, Any] | None:
    from PIL import Image, UnidentifiedImageError
    try:
        img = Image.open(io.BytesIO(data))
        exif = img.getexif()
    except (UnidentifiedImageError, OSError, ValueError):
        return None
    if not exif:
        return None
    out: dict[str, Any] = {"format": img.format, "size": list(img.size)}
    for tag, name in TAGS.items():
        if exif.get(tag):
            out[name] = str(exif[tag]).strip("\x00 ")[:120]
    try:
        sub = exif.get_ifd(EXIF_IFD)
        for tag, name in EXIF_TAGS.items():
            if sub.get(tag):
                out[name] = str(sub[tag]).strip("\x00 ")[:120]
    except (KeyError, AttributeError):
        pass
    try:
        gps = exif.get_ifd(GPS_IFD)
    except (KeyError, AttributeError):
        gps = {}
    if gps and 2 in gps and 4 in gps:
        lat, lon = _dms(gps[2], gps.get(1, "N")), _dms(gps[4], gps.get(3, "E"))
        if lat is not None and lon is not None and (lat or lon):
            out["gps"] = {"lat": round(lat, 6), "lon": round(lon, 6), "map": f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=16/{lat:.6f}/{lon:.6f}"}
            if 6 in gps:
                out["gps"]["altitude_m"] = round(_ratio(gps[6]), 1)
    return out if len(out) > 2 else None


async def scan_images(client: httpx.AsyncClient, items: list[tuple[str, str]], limit: int = 24, log=lambda *_: None) -> list[dict[str, Any]]:
    """items: (image URL, page it was found on)."""
    if not available():
        return []
    sem = asyncio.Semaphore(4)
    results: list[dict[str, Any]] = []

    async def one(url: str, page: str) -> None:
        async with sem:
            try:
                async with client.stream("GET", url, follow_redirects=True, timeout=20) as r:
                    if r.status_code >= 400 or not r.headers.get("content-type", "image").startswith("image"):
                        return
                    buf = bytearray()
                    async for chunk in r.aiter_bytes():
                        buf += chunk
                        if len(buf) > MAX_BYTES:
                            return
            except httpx.HTTPError:
                return
        meta = extract_exif(bytes(buf))
        if meta:
            results.append({"url": url, "page": page, **meta})
            if meta.get("gps"):
                log(f"EXIF  GPS {meta['gps']['lat']}, {meta['gps']['lon']} in {url}", "found")

    seen: set[str] = set()
    jobs = []
    for url, page in items:
        if url not in seen and url.startswith("http"):
            seen.add(url)
            jobs.append(one(url, page))
    await asyncio.gather(*jobs[:limit])
    return results


def reverse_image_links(image_url: str) -> list[dict[str, str]]:
    u = quote(image_url, safe="")
    return [
        {"name": "Google Lens", "url": f"https://lens.google.com/uploadbyurl?url={u}"},
        {"name": "Yandex", "url": f"https://yandex.com/images/search?rpt=imageview&url={u}"},
        {"name": "Bing", "url": f"https://www.bing.com/images/search?view=detailv2&iss=sbi&q=imgurl:{u}"},
        {"name": "TinEye", "url": f"https://tineye.com/search?url={u}"},
    ]
