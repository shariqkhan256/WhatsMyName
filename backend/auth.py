"""Authentication and role-based access control.

* Passwords: PBKDF2-HMAC-SHA256, 310 000 iterations, per-user 16-byte salt (OWASP 2023 guidance).
* Sessions: 256-bit random token in an HttpOnly, SameSite=Strict cookie; only its SHA-256 is stored.
* CSRF: state-changing requests must carry the X-Requested-With header (a cross-site form cannot
  set it, and a cross-origin fetch with it is blocked by CORS preflight).
* Brute force: 5 failures per username+IP → 5-minute lockout.
* Roles: admin (users, audit log, everything) ⊃ analyst (run investigations, cases, monitors) ⊃ viewer (read-only).
"""
from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import defaultdict

ITERATIONS = 310_000
ROLES = ("viewer", "analyst", "admin")
COOKIE = "osint_session"
CSRF_HEADER = "x-requested-with"
CSRF_VALUE = "osint-console"
MIN_PASSWORD = 10


def hash_password(password: str, iterations: int = ITERATIONS) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"pbkdf2_sha256${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algo, iterations, salt, digest = stored.split("$")
        if algo != "pbkdf2_sha256":
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt), int(iterations))
        return hmac.compare_digest(candidate.hex(), digest)
    except (ValueError, TypeError):
        return False


def new_token() -> tuple[str, str]:
    token = secrets.token_urlsafe(32)
    return token, token_hash(token)


def token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def has_role(user: dict | None, needed: str) -> bool:
    return bool(user) and ROLES.index(user["role"]) >= ROLES.index(needed)


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."
    if username and username.lower() in password.lower():
        return "Password must not contain the username."
    if len(set(password)) < 5:
        return "Password is too repetitive."
    return None


class LoginThrottle:
    def __init__(self, max_failures: int = 5, lockout_seconds: int = 300):
        self.max_failures, self.lockout = max_failures, lockout_seconds
        self.failures: dict[str, list[float]] = defaultdict(list)

    def _key(self, username: str, ip: str | None) -> str:
        return f"{username.lower()}|{ip or '-'}"

    def locked(self, username: str, ip: str | None) -> int:
        recent = [t for t in self.failures[self._key(username, ip)] if time.time() - t < self.lockout]
        self.failures[self._key(username, ip)] = recent
        return int(self.lockout - (time.time() - recent[0])) if len(recent) >= self.max_failures else 0

    def fail(self, username: str, ip: str | None) -> None:
        self.failures[self._key(username, ip)].append(time.time())

    def reset(self, username: str, ip: str | None) -> None:
        self.failures.pop(self._key(username, ip), None)
