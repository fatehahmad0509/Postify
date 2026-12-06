"""Keeps one-time tokens (email verification / password reset links) out of the access log.

uvicorn's access log records the full path including the query string, so `GET /reset-password?token=...` would
otherwise write a working reset token into the hosting provider's logs.
"""
from __future__ import annotations

import logging
from urllib.parse import parse_qsl

SENSITIVE_PATHS = frozenset({"/reset-password", "/verify-email"})
SENSITIVE_KEYS = frozenset({"token"})


def redact(full_path: str) -> str:
    """Drops the whole query string when it carries a token or belongs to a token page."""
    path, sep, query = full_path.partition("?")
    if not sep:
        return full_path
    try:
        keys = {k.lower() for k, _ in parse_qsl(query, keep_blank_values=True)}
    except ValueError:
        keys = set()
    if keys & SENSITIVE_KEYS or path.rstrip("/") in SENSITIVE_PATHS:
        return f"{path}?[redacted]"
    return full_path


class RedactTokens(logging.Filter):
    """uvicorn.access records carry (client_addr, method, full_path, http_version, status_code) as args."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            record.args = args[:2] + (redact(args[2]),) + args[3:]
        return True


def install() -> None:
    logger = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, RedactTokens) for f in logger.filters):
        logger.addFilter(RedactTokens())
