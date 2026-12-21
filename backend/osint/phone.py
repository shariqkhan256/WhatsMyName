"""Phone-number intelligence (PhoneInfoga-style methodology).

1. Offline analysis with libphonenumber: validity, country, carrier of the number's
   original allocation, line type, time zones and every common written format.
2. Format permutations used as exact-match search dorks (people write the same number
   many ways: +92 300 1234567, 0300-1234567, 923001234567 …).
3. Optional NumVerify API lookup (NUMVERIFY_API_KEY).
4. Manual-verification links for services that require an account or app to query.

No calling, no SMS, no HLR lookups and no scraping of caller-ID apps.
"""
from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import quote_plus

import httpx

try:
    import phonenumbers
    from phonenumbers import carrier, geocoder, timezone
    from phonenumbers.phonenumberutil import NumberParseException
except ImportError:  # the rest of the tool keeps working without it
    phonenumbers = None  # type: ignore[assignment]

LINE_TYPES = {
    0: "fixed line", 1: "mobile", 2: "fixed line or mobile", 3: "toll free", 4: "premium rate", 5: "shared cost",
    6: "VoIP", 7: "personal number", 8: "pager", 9: "UAN", 10: "voicemail", 99: "unknown",
}


def available() -> bool:
    return phonenumbers is not None


def parse(raw: str, default_region: str = "US"):
    if not phonenumbers:
        return None
    try:
        return phonenumbers.parse(raw, None if raw.strip().startswith("+") else (default_region or "US").upper())
    except NumberParseException:
        return None


def normalise(raw: str, default_region: str = "US") -> str | None:
    """E.164 form of a phone number, or None if it is not a valid number."""
    num = parse(raw, default_region)
    if num is None or not phonenumbers.is_valid_number(num):
        return None
    return phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)


def find_numbers(text: str, default_region: str = "US", limit: int = 20) -> list[str]:
    """Valid phone numbers in free text, as E.164 (far fewer false positives than a regex)."""
    if not phonenumbers or not text:
        return []
    out: list[str] = []
    try:
        for match in phonenumbers.PhoneNumberMatcher(text[:200_000], (default_region or "US").upper(), leniency=phonenumbers.Leniency.VALID):
            e164 = phonenumbers.format_number(match.number, phonenumbers.PhoneNumberFormat.E164)
            if e164 not in out:
                out.append(e164)
            if len(out) >= limit:
                break
    except Exception:
        pass
    return out


def formats(num) -> list[str]:
    """Written variants of one number, used as exact-match search terms."""
    F = phonenumbers.PhoneNumberFormat
    e164 = phonenumbers.format_number(num, F.E164)
    intl = phonenumbers.format_number(num, F.INTERNATIONAL)
    national = phonenumbers.format_number(num, F.NATIONAL)
    nsn = phonenumbers.national_significant_number(num)
    variants = [e164, intl, national, e164.lstrip("+"), re.sub(r"\D", "", national), nsn,
                intl.replace(" ", "-"), national.replace(" ", "-"), f"00{e164.lstrip('+')}"]
    return list(dict.fromkeys(v for v in variants if len(re.sub(r"\D", "", v)) >= 6))


def analyse(raw: str, default_region: str = "US") -> dict[str, Any]:
    result: dict[str, Any] = {"input": raw, "valid": False, "library": available()}
    if not phonenumbers:
        result["error"] = "Install the 'phonenumbers' package for phone analysis."
        return result
    num = parse(raw, default_region)
    if num is None:
        result["error"] = "Could not parse this as a phone number (add the +country code)."
        return result
    F = phonenumbers.PhoneNumberFormat
    e164 = phonenumbers.format_number(num, F.E164)
    region = phonenumbers.region_code_for_number(num)
    digits = e164.lstrip("+")
    result.update({
        "valid": phonenumbers.is_valid_number(num), "possible": phonenumbers.is_possible_number(num),
        "e164": e164, "international": phonenumbers.format_number(num, F.INTERNATIONAL), "national": phonenumbers.format_number(num, F.NATIONAL),
        "rfc3966": phonenumbers.format_number(num, F.RFC3966), "country_code": num.country_code, "region": region,
        "country": geocoder.country_name_for_number(num, "en") or None, "location": geocoder.description_for_number(num, "en") or None,
        "carrier": carrier.name_for_number(num, "en") or None, "line_type": LINE_TYPES.get(phonenumbers.number_type(num), "unknown"),
        "timezones": list(timezone.time_zones_for_number(num)), "formats": formats(num),
        "notes": [],
        # Services that need an account / app to query — listed for the analyst to check by hand.
        "manual_checks": [
            {"name": "WhatsApp (opens chat if the number is registered)", "url": f"https://wa.me/{digits}"},
            {"name": "Telegram (public username lookup)", "url": f"https://t.me/+{digits}"},
            {"name": "Google exact-match search", "url": f"https://www.google.com/search?q=%22{quote_plus(e164)}%22+OR+%22{quote_plus(phonenumbers.format_number(num, F.NATIONAL))}%22"},
            {"name": "Truecaller (requires sign-in)", "url": f"https://www.truecaller.com/search/{region.lower() if region else 'us'}/{phonenumbers.national_significant_number(num)}"},
            {"name": "Sync.ME (caller ID)", "url": f"https://sync.me/search/?number={digits}"},
        ],
    })
    if result["carrier"]:
        result["notes"].append("Carrier is the original allocation; the number may have been ported since.")
    if result["line_type"] == "VoIP":
        result["notes"].append("VoIP numbers are often virtual / disposable.")
    if not result["valid"]:
        result["notes"].append("Number is not valid for its country's numbering plan.")
    return result


async def numverify(client: httpx.AsyncClient, e164: str) -> dict[str, Any] | None:
    key = os.getenv("NUMVERIFY_API_KEY")
    if not key:
        return None
    response = await client.get("http://apilayer.net/api/validate", params={"access_key": key, "number": e164.lstrip("+")})
    data = response.json()
    if not data.get("valid") and data.get("error"):
        return None
    return {k: data.get(k) for k in ("valid", "country_name", "location", "carrier", "line_type")}


def dorks(info: dict[str, Any]) -> list[tuple[str, str]]:
    """PhoneInfoga-style dork set: exact-match formats across social, reputation and people-search sites."""
    if not info.get("valid"):
        return []
    fm = info["formats"]
    quoted = " OR ".join(f'"{f}"' for f in fm[:4])
    return [
        ("phone · anywhere", quoted),
        ("phone · social media", f"({quoted}) (site:facebook.com OR site:instagram.com OR site:linkedin.com OR site:twitter.com OR site:x.com OR site:tiktok.com)"),
        ("phone · reputation / spam reports", f"({quoted}) (site:tellows.com OR site:800notes.com OR site:whocallsme.com OR site:shouldianswer.com OR site:spamcalls.net)"),
        ("phone · documents & pastes", f"({quoted}) (filetype:pdf OR filetype:doc OR filetype:xls OR site:pastebin.com)"),
        ("phone · classifieds & business listings", f"({quoted}) (ads OR classified OR contact OR business)"),
    ]
