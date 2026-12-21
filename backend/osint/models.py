from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any


def iso_from_unix(value: Any, millis: bool = False) -> str | None:
    try:
        seconds = float(value) / (1000 if millis else 1)
        return datetime.fromtimestamp(seconds, tz=timezone.utc).isoformat()
    except (TypeError, ValueError, OverflowError, OSError):
        return None


@dataclass
class Profile:
    """Normalised view of one public account, whichever platform it came from."""

    platform: str
    username: str
    url: str | None = None
    display_name: str | None = None
    bio: str | None = None
    location: str | None = None
    company: str | None = None
    website: str | None = None
    emails: list[str] = field(default_factory=list)
    avatar: str | None = None
    created_at: str | None = None
    followers: int | None = None
    following: int | None = None
    links: list[str] = field(default_factory=list)
    linked_accounts: list[dict[str, str]] = field(default_factory=list)  # [{service, handle, url}]
    stats: dict[str, Any] = field(default_factory=dict)
    category: str = ""
    source: str = "api"  # api | html
    confidence: int = 0
    phones: list[str] = field(default_factory=list)
    via: str | None = None  # how this account was reached (e.g. recursive pivot from Keybase)

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)
