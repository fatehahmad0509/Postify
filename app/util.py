from __future__ import annotations

import hashlib
import re
import secrets
from datetime import datetime, timedelta, timezone

from starlette.requests import Request


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def in_seconds(n: int) -> datetime:
    return utcnow() + timedelta(seconds=n)


def new_public_id() -> str:
    return secrets.token_urlsafe(9)  # 12 url-safe characters


def new_token() -> str:
    return secrets.token_urlsafe(32)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


_NEXT_RE = re.compile(r"^/[A-Za-z0-9_\-./?=&%#]*$")


def safe_next(url: str | None, default: str = "/") -> str:
    """Only allow same-site relative paths (prevents open redirects)."""
    if not url or not url.startswith("/") or url.startswith("//") or "\\" in url or not _NEXT_RE.match(url):
        return default
    return url
