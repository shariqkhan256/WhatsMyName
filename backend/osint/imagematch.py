"""Avatar correlation by perceptual hashing.

People reuse the same profile photo across platforms. Each avatar is downscaled to a
9×8 grayscale grid and turned into a 64-bit difference hash (dHash): robust to resizing,
re-compression and small crops. Two avatars within a small Hamming distance are almost
certainly the same image, which is strong evidence that two accounts share an owner.

Low-detail images (platform default avatars, flat colours, initials) are ignored so they
cannot create false links.
"""
from __future__ import annotations

import asyncio
import io
from statistics import pstdev

import httpx

from .enrichers import BROWSER_UA
from .models import Profile

try:
    from PIL import Image
except ImportError:
    Image = None  # type: ignore[assignment]

MAX_BYTES = 3_000_000
MATCH_DISTANCE = 6


def available() -> bool:
    return Image is not None


def dhash(data: bytes) -> int | None:
    if not Image:
        return None
    try:
        with Image.open(io.BytesIO(data)) as img:
            img.seek(0)
            gray = img.convert("L").resize((9, 8), Image.Resampling.LANCZOS)
            px = list(gray.getdata())
    except Exception:
        return None
    if pstdev(px) < 18:  # flat / default avatar → useless as evidence
        return None
    bits = 0
    for row in range(8):
        for col in range(8):
            bits = (bits << 1) | (px[row * 9 + col] > px[row * 9 + col + 1])
    return bits


def distance(a: int, b: int) -> int:
    return (a ^ b).bit_count()


async def hash_avatars(client: httpx.AsyncClient, profiles: list[Profile], limit: int = 40, log=lambda *_: None) -> int:
    """Download avatars and store `stats['avatar_hash']`. Returns number hashed."""
    if not Image:
        log("Pillow not installed — avatar matching skipped.", "warn")
        return 0
    sem = asyncio.Semaphore(8)
    targets = [p for p in profiles if p.avatar and p.avatar.startswith("http")][:limit]

    async def one(p: Profile) -> None:
        async with sem:
            try:
                r = await client.get(p.avatar, headers={"User-Agent": BROWSER_UA}, follow_redirects=True, timeout=10)
            except httpx.HTTPError:
                return
        if r.status_code != 200 or not r.headers.get("content-type", "").startswith("image") or len(r.content) > MAX_BYTES:
            return
        h = await asyncio.to_thread(dhash, r.content)
        if h is not None:
            p.stats["avatar_hash"] = f"{h:016x}"

    await asyncio.gather(*(one(p) for p in targets))
    hashed = [p for p in targets if "avatar_hash" in p.stats]
    # A hash shared by many accounts on the same site family is a site default, not a person.
    families: dict[str, set[str]] = {}
    totals: dict[str, int] = {}
    for p in hashed:
        h = p.stats["avatar_hash"]
        families.setdefault(h, set()).add(p.platform.split(".")[0].split(" ")[0].lower())
        totals[h] = totals.get(h, 0) + 1
    defaults = {h for h, fam in families.items() if len(fam) == 1 and totals[h] > 2}
    for p in hashed:
        if p.stats["avatar_hash"] in defaults:
            p.stats.pop("avatar_hash")
    return sum(1 for p in targets if "avatar_hash" in p.stats)


def same_avatar(a: Profile, b: Profile) -> bool:
    ha, hb = a.stats.get("avatar_hash"), b.stats.get("avatar_hash")
    if not ha or not hb:
        return False
    return distance(int(ha, 16), int(hb, 16)) <= MATCH_DISTANCE
