from __future__ import annotations

import hashlib
import ipaddress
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
    """Client address for rate limiting and logs.

    With TRUSTED_PROXY_HOPS=n, the n-th X-Forwarded-For entry from the right is used: that entry was written by our
    own outermost proxy, while anything further left was supplied by the client and is ignored.
    """
    from .config import get_settings

    hops = get_settings().trusted_proxy_hops
    if hops:
        parts = [p.strip() for p in ",".join(request.headers.getlist("x-forwarded-for")).split(",") if p.strip()]
        if len(parts) >= hops:
            try:
                return str(ipaddress.ip_address(parts[-hops]))
            except ValueError:
                pass
    return request.client.host if request.client else "unknown"


_NEXT_RE = re.compile(r"^/[A-Za-z0-9_\-./?=&%#]*$")


def safe_next(url: str | None, default: str = "/") -> str:
    """Only allow same-site relative paths (prevents open redirects)."""
    if not url or not url.startswith("/") or url.startswith("//") or "\\" in url or not _NEXT_RE.match(url):
        return default
    return url
