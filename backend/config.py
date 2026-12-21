from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


@dataclass(frozen=True, slots=True)
class Settings:
    data_file: Path = ROOT / "wmn-data.json"
    request_timeout: float = 10.0
    max_concurrency: int = 10
    user_agent: str = "WhatsMyName-Local/1.0 (+https://github.com/WebBreacher/WhatsMyName)"
    max_retries: int = 1
    request_delay: float = 0.0
    store_dir: Path | None = ROOT / "data" / "investigations"

    @classmethod
    def from_env(cls) -> "Settings":
        defaults = cls()

        def number(name: str, default: float, minimum: float) -> float:
            try:
                return max(minimum, float(os.getenv(name, default)))
            except (TypeError, ValueError):
                return default

        return cls(
            data_file=Path(os.getenv("WMN_DATA_FILE", str(defaults.data_file))).expanduser(),
            request_timeout=number("REQUEST_TIMEOUT", defaults.request_timeout, 0.1),
            max_concurrency=max(1, int(number("MAX_CONCURRENCY", defaults.max_concurrency, 1))),
            user_agent=os.getenv("USER_AGENT", defaults.user_agent),
            max_retries=max(0, int(number("MAX_RETRIES", defaults.max_retries, 0))),
            request_delay=number("REQUEST_DELAY", defaults.request_delay, 0.0),
            store_dir=None if os.getenv("OSINT_STORE", "") == "off" else Path(os.getenv("OSINT_STORE", str(defaults.store_dir))).expanduser(),
        )
