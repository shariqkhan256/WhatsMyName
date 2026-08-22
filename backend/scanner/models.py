from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ResultStatus(str, Enum):
    FOUND = "FOUND"
    NOT_FOUND = "NOT FOUND"
    ERROR = "ERROR"
    RATE_LIMITED = "RATE LIMITED"
    SKIPPED = "SKIPPED"


@dataclass(slots=True)
class SiteDefinition:
    name: str
    uri_check: str
    e_code: int
    e_string: str
    m_code: int
    m_string: str
    category: str = ""
    uri_pretty: str | None = None
    post_body: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    strip_bad_char: str = ""
    protection: list[str] = field(default_factory=list)
    validation_error: str | None = None
    raw: dict[str, Any] = field(default_factory=dict, repr=False)


@dataclass(slots=True)
class SiteResult:
    site: str
    username: str
    profile_url: str | None
    check_url: str | None
    status: ResultStatus
    category: str = ""
    http_status: int | None = None
    response_time_ms: int | None = None
    error: str | None = None
    method: str = "GET"

    def as_dict(self) -> dict[str, Any]:
        data = {
            "site": self.site,
            "username": self.username,
            "profile_url": self.profile_url,
            "check_url": self.check_url,
            "status": self.status.value,
            "category": self.category,
            "http_status": self.http_status,
            "response_time_ms": self.response_time_ms,
            "error": self.error,
            "method": self.method,
        }
        return data
