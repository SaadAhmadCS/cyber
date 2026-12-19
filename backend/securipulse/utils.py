"""Small helpers shared by check modules."""

from __future__ import annotations

import re
import secrets
import string

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def html_title(text: str) -> str:
    m = _TITLE_RE.search(text or "")
    return re.sub(r"\s+", " ", m.group(1)).strip()[:200] if m else ""


def canary(prefix: str = "sp", n: int = 8) -> str:
    """Unique, harmless alphanumeric marker used to detect reflection."""
    alphabet = string.ascii_lowercase + string.digits
    return prefix + "".join(secrets.choice(alphabet) for _ in range(n))


def snippet(text: str, needle: str, radius: int = 80) -> str:
    """Return a short excerpt of ``text`` around ``needle`` for evidence."""
    idx = text.find(needle)
    if idx < 0:
        return text[: radius * 2]
    start = max(0, idx - radius)
    end = min(len(text), idx + len(needle) + radius)
    out = text[start:end].replace("\r", " ").replace("\n", " ")
    return ("..." if start else "") + out + ("..." if end < len(text) else "")


DESTRUCTIVE_WORDS = re.compile(
    r"log-?out|sign-?out|delete|remove|destroy|reset|setup|install|drop|truncate|"
    r"change-?password|unsubscribe|disable|deactivate|wipe|purge|shutdown|reboot",
    re.I,
)


def looks_destructive(url_or_name: str) -> bool:
    """Heuristic used by the crawler to never follow links or submit forms
    that could change or destroy state (logout, delete, reset ...)."""
    return bool(DESTRUCTIVE_WORDS.search(url_or_name or ""))
