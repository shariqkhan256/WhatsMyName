"""Redaction mode: mask email addresses and phone numbers everywhere in a case payload.

Used for presentations, screenshots and the "send to AI" path. Masking keeps enough shape to be
recognisable to the analyst (first letter, domain TLD, country code, last two digits) while
removing the value itself.
"""
from __future__ import annotations

import copy
import re
from typing import Any

EMAIL = re.compile(r"(?<![\w.+-])([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9-])[A-Za-z0-9.-]*?(\.[A-Za-z]{2,24})\b")
PHONE = re.compile(r"(?<![\w/=])(\+\d{1,3})?[\s.-]?(?:\(?\d{2,5}\)?[\s.-]?){2,5}(\d{2})\b")
SKIP_KEYS = {"id", "started_at", "finished_at", "t", "ts", "date", "created_at", "first", "last", "hash", "sha256", "duration_ms",
             "key_id", "did", "avatar_hash", "manifest_sha256", "captured_at", "timestamp"}


def mask_email(match: re.Match) -> str:
    return f"{match.group(1)}•••@{match.group(2)}•••{match.group(3)}"


def mask_phone(match: re.Match) -> str:
    raw = match.group(0)
    digits = re.sub(r"\D", "", raw)
    if len(digits) < 7 or len(digits) > 15 or re.fullmatch(r"(19|20)\d{2}\D?\d{2}\D?\d{2}.*", raw.strip()):  # leave dates alone
        return raw
    return f"{(match.group(1) or '').strip()} ••• ••{match.group(2)}".strip()


def redact_text(text: str) -> str:
    return PHONE.sub(mask_phone, EMAIL.sub(mask_email, text))


def redact(data: Any, key: str | None = None) -> Any:
    if isinstance(data, dict):
        return {k: (v if k in SKIP_KEYS else redact(v, k)) for k, v in data.items()}
    if isinstance(data, list):
        return [redact(v, key) for v in data]
    if isinstance(data, str):
        return redact_text(data)
    return data


def redact_payload(payload: dict[str, Any]) -> dict[str, Any]:
    out = redact(copy.deepcopy(payload))
    out["redacted"] = True
    return out
