"""Pure, network-free helpers that pull indicators out of text and HTML."""
from __future__ import annotations

import re
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urlparse

EMAIL_RE = re.compile(r"(?<![\w.+-])([a-zA-Z0-9._%+-]{1,64}@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24})(?![\w-])")
URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]{}|\\^`]+", re.I)
HANDLE_RE = re.compile(r"(?<![\w@/.])@([A-Za-z0-9_](?:[A-Za-z0-9_.]{0,28}[A-Za-z0-9_])?)\b")
PHONE_RE = re.compile(r"(?<!\w)(\+\d{1,3}[\s.-]?\(?\d{1,4}\)?(?:[\s.-]?\d{2,4}){2,4})(?!\w)")

# Hosts that are infrastructure noise rather than a person's own presence.
NOISE_HOSTS = (
    "w3.org", "schema.org", "googleapis.com", "gstatic.com", "cloudflare.com", "jsdelivr.net",
    "unpkg.com", "fontawesome.com", "googletagmanager.com", "google-analytics.com", "gravatar.com/avatar",
)
NOISE_EMAIL_DOMAINS = ("users.noreply.github.com", "noreply.github.com", "example.com", "sentry.io", "localhost")
# Role / system mailboxes of organisations — never a person's own address.
ROLE_LOCALPARTS = {
    "privacy", "copyright", "dpo", "abuse", "legal", "noreply", "no-reply", "donotreply", "do-not-reply", "support", "help", "press",
    "security", "webmaster", "postmaster", "hostmaster", "billing", "sales", "jobs", "careers", "media", "marketing", "partners",
    "compliance", "notifications", "mailer-daemon", "root", "dmca", "gdpr", "feedback", "newsletter", "accessibility",
}
IMAGE_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp")


def clean_text(value: object, limit: int = 600) -> str:
    text = re.sub(r"\s+", " ", unescape(str(value or ""))).strip()
    return text[:limit]


def extract_emails(text: str) -> list[str]:
    found: list[str] = []
    for match in EMAIL_RE.findall(text or ""):
        email = match.strip(".").lower()
        domain = email.split("@", 1)[1]
        if domain.endswith(NOISE_EMAIL_DOMAINS) or email.endswith(IMAGE_EXT) or email.split("@", 1)[0] in ROLE_LOCALPARTS:
            continue
        if email not in found:
            found.append(email)
    return found


def extract_urls(text: str) -> list[str]:
    found: list[str] = []
    for url in URL_RE.findall(text or ""):
        url = url.rstrip(".,;:!?")
        if any(noise in url for noise in NOISE_HOSTS) or url.lower().endswith(IMAGE_EXT):
            continue
        if url not in found:
            found.append(url)
    return found


def extract_handles(text: str) -> list[str]:
    found: list[str] = []
    for handle in HANDLE_RE.findall(text or ""):
        if handle.lower() not in (h.lower() for h in found):
            found.append(handle)
    return found


def extract_phones(text: str) -> list[str]:
    found: list[str] = []
    for phone in PHONE_RE.findall(text or ""):
        digits = re.sub(r"\D", "", phone)
        if 8 <= len(digits) <= 15 and phone not in found:
            found.append(phone.strip())
    return found


def indicators(text: str) -> dict[str, list[str]]:
    return {"emails": extract_emails(text), "urls": extract_urls(text), "handles": extract_handles(text), "phones": extract_phones(text)}


def domain_of(url: str) -> str:
    try:
        host = urlparse(url if "://" in url else f"https://{url}").hostname or ""
    except ValueError:
        return ""
    return host.lower().removeprefix("www.")


class _MetaParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.meta: dict[str, str] = {}
        self.links: list[str] = []
        self._in_title = False
        self.title = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "meta":
            key = (attr.get("property") or attr.get("name") or attr.get("itemprop") or "").lower()
            if key and attr.get("content") and key not in self.meta:
                self.meta[key] = attr["content"]
        elif tag == "title":
            self._in_title = True
        elif tag == "a" and attr.get("rel", "").lower().find("me") >= 0 and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "link" and "me" in attr.get("rel", "").lower().split() and attr.get("href"):
            self.links.append(attr["href"])

    def handle_endtag(self, tag: str) -> None:
        if tag == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title and len(self.title) < 300:
            self.title += data


def parse_html_meta(html: str) -> dict[str, object]:
    """Extract OpenGraph / Twitter-card / standard meta and rel=me links from a page."""
    parser = _MetaParser()
    try:
        parser.feed(html[:400_000])
    except Exception:  # malformed markup should never break enrichment
        pass
    m = parser.meta
    return {
        "title": clean_text(m.get("og:title") or m.get("twitter:title") or parser.title, 200),
        "description": clean_text(m.get("og:description") or m.get("twitter:description") or m.get("description"), 500),
        "image": m.get("og:image") or m.get("twitter:image") or m.get("twitter:image:src") or "",
        "site_name": clean_text(m.get("og:site_name"), 80),
        "rel_me": list(dict.fromkeys(parser.links))[:20],
    }
