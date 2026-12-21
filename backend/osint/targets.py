"""Classify what the analyst typed and derive pivots (candidate usernames) from it."""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from .extract import domain_of


class TargetType(str, Enum):
    USERNAME = "username"
    EMAIL = "email"
    DOMAIN = "domain"
    FULL_NAME = "name"
    URL = "url"
    PHONE = "phone"


EMAIL_FULL = re.compile(r"^[a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}$")
DOMAIN_FULL = re.compile(r"^(?=.{4,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,24}$")
PHONE_FULL = re.compile(r"^\+?[\d\s().\-]{7,22}$")
USERNAME_OK = re.compile(r"^[\w.\-]{1,60}$", re.UNICODE)

# Webmail providers: the domain says nothing about the person, so skip domain recon for these.
FREEMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
    "me.com", "aol.com", "proton.me", "protonmail.com", "gmx.com", "gmx.de", "yandex.com", "yandex.ru", "mail.ru",
    "zoho.com", "tutanota.com", "hey.com", "fastmail.com", "qq.com", "163.com",
}


@dataclass
class Target:
    raw: str
    type: TargetType
    value: str
    usernames: list[str] = field(default_factory=list)
    email: str | None = None
    domain: str | None = None
    full_name: str | None = None
    phone: str | None = None

    def as_dict(self) -> dict:
        return {"raw": self.raw, "type": self.type.value, "value": self.value, "usernames": self.usernames,
                "email": self.email, "domain": self.domain, "full_name": self.full_name, "phone": self.phone}


def username_variants(first: str, last: str) -> list[str]:
    f, l = first.lower(), last.lower()
    combos = [f + l, f"{f}.{l}", f"{f}_{l}", f"{f}-{l}", f[0] + l, f + l[0], l + f, f"{l}.{f}", f"{f[0]}.{l}", f"{l}{f[0]}"]
    return list(dict.fromkeys(c for c in combos if c))


def classify(raw: str, forced: str | None = None, default_region: str = "US") -> Target:
    """Detect the target type. `forced` lets the analyst override auto-detection."""
    text = raw.strip()
    kind = TargetType(forced) if forced and forced != "auto" else None

    if kind is None:
        digits = re.sub(r"\D", "", text)
        if PHONE_FULL.match(text) and 7 <= len(digits) <= 15 and (text.startswith("+") or len(digits) >= 9 or " " in text or "-" in text):
            kind = TargetType.PHONE
        elif EMAIL_FULL.match(text):
            kind = TargetType.EMAIL
        elif text.lower().startswith(("http://", "https://")):
            kind = TargetType.URL
        elif DOMAIN_FULL.match(text):
            # usernames can contain dots (john.doe) — only call it a domain if the TLD looks real
            kind = TargetType.DOMAIN if _looks_like_tld(text.rsplit(".", 1)[-1]) else TargetType.USERNAME
        elif " " in text and all(part.replace("-", "").replace("'", "").isalpha() for part in text.split()):
            kind = TargetType.FULL_NAME
        else:
            kind = TargetType.USERNAME

    if kind is TargetType.PHONE:
        from .phone import normalise
        e164 = normalise(text, default_region) or ("+" + re.sub(r"\D", "", text) if text.startswith("+") else re.sub(r"[^\d+]", "", text))
        return Target(raw, kind, e164, [], phone=e164)
    if kind is TargetType.EMAIL:
        email = text.lower()
        local, domain = email.split("@", 1)
        base = local.split("+", 1)[0]
        usernames = list(dict.fromkeys(u for u in (base, base.replace(".", ""), base.replace(".", "_")) if USERNAME_OK.match(u)))
        return Target(raw, kind, email, usernames, email=email, domain=None if domain in FREEMAIL else domain)
    if kind is TargetType.URL:
        domain = domain_of(text)
        path = [p for p in text.split("://", 1)[-1].split("/")[1:] if p and not p.startswith("?")]
        handle = path[0].lstrip("@") if path else ""
        usernames = [handle] if handle and USERNAME_OK.match(handle) else []
        return Target(raw, kind, text, usernames, domain=domain or None)
    if kind is TargetType.DOMAIN:
        domain = text.lower().removeprefix("www.")
        label = domain.split(".")[0]
        return Target(raw, kind, domain, [label] if USERNAME_OK.match(label) else [], domain=domain)
    if kind is TargetType.FULL_NAME:
        parts = [p for p in re.split(r"\s+", text) if p]
        usernames = username_variants(parts[0], parts[-1]) if len(parts) >= 2 else [parts[0].lower()]
        return Target(raw, kind, text, usernames, full_name=" ".join(p.capitalize() for p in parts))
    handle = text.lstrip("@")
    return Target(raw, TargetType.USERNAME, handle, [handle])


_COMMON_TLDS = {
    "com", "net", "org", "io", "dev", "app", "co", "ai", "me", "info", "biz", "edu", "gov", "mil", "xyz", "tech", "site",
    "online", "store", "blog", "cloud", "uk", "us", "de", "fr", "nl", "ru", "cn", "in", "pk", "jp", "br", "au", "ca",
    "es", "it", "se", "no", "fi", "pl", "ch", "at", "be", "dk", "ie", "nz", "za", "tv", "gg", "sh", "so", "to", "ly",
    "eu", "asia", "pro", "page", "link", "space", "live", "news", "agency", "studio", "design", "systems", "security",
}


def _looks_like_tld(tld: str) -> bool:
    return tld.lower() in _COMMON_TLDS
