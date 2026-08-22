from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .models import SiteDefinition


class DatasetError(ValueError):
    """Raised when the dataset cannot be loaded at all."""


REQUIRED = ("name", "uri_check", "e_code", "e_string", "m_code", "m_string", "known", "cat")


def load_dataset(path: Path) -> dict[str, Any]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        raise DatasetError(f"Unable to load dataset {path}: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("sites"), list):
        raise DatasetError("Dataset must be an object containing a sites array")
    return data


def parse_site(raw: Any, index: int = 0) -> SiteDefinition:
    """Parse one record without allowing a bad record to abort a scan."""
    if not isinstance(raw, dict):
        return SiteDefinition(str(index), "", 0, "", 0, "", validation_error="site is not an object")
    missing = [key for key in REQUIRED if key not in raw]
    name = str(raw.get("name") or f"Site {index + 1}")
    if missing:
        return SiteDefinition(name, str(raw.get("uri_check", "")), 0, "", 0, "", category=str(raw.get("cat", "")), validation_error=f"missing fields: {', '.join(missing)}", raw=raw)
    try:
        e_code, m_code = int(raw["e_code"]), int(raw["m_code"])
        if not (100 <= e_code <= 599 and 100 <= m_code <= 599):
            raise ValueError("HTTP codes must be between 100 and 599")
        uri = str(raw["uri_check"])
        if not raw.get("post_body") and "{account}" not in uri:
            raise ValueError("uri_check must contain {account} unless post_body is set")
        if raw.get("post_body") and "{account}" not in str(raw["post_body"]):
            raise ValueError("post_body must contain {account}")
        headers = raw.get("headers", {})
        if not isinstance(headers, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in headers.items()):
            raise ValueError("headers must be a string-to-string object")
        return SiteDefinition(
            name=name, uri_check=uri, e_code=e_code, e_string=str(raw["e_string"] or ""),
            m_code=m_code, m_string=str(raw["m_string"] or ""), category=str(raw.get("cat", "")),
            uri_pretty=str(raw["uri_pretty"]) if raw.get("uri_pretty") else None,
            post_body=str(raw["post_body"]) if raw.get("post_body") else None,
            headers=headers, strip_bad_char=str(raw.get("strip_bad_char", "")),
            protection=[str(item) for item in raw.get("protection", [])], raw=raw,
        )
    except (TypeError, ValueError) as exc:
        return SiteDefinition(name, str(raw.get("uri_check", "")), 0, "", 0, "", category=str(raw.get("cat", "")), validation_error=str(exc), raw=raw)


def load_sites(path: Path, *, include_invalid: bool = False) -> list[SiteDefinition]:
    data = load_dataset(path)
    sites: list[SiteDefinition] = []
    for index, raw in enumerate(data["sites"]):
        if isinstance(raw, dict) and raw.get("valid") is False and not include_invalid:
            continue
        sites.append(parse_site(raw, index))
    return sites
