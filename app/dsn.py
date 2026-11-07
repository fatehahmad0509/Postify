"""Connection-string helpers for hosted PostgreSQL (Neon, Render, Heroku-style URLs)."""
from __future__ import annotations

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

# libpq-only options that asyncpg would otherwise forward to the server as (invalid) settings
_LIBPQ_ONLY = {"channel_binding"}


def normalise_dsn(dsn: str) -> str:
    if dsn.startswith("postgres://"):
        dsn = "postgresql://" + dsn[len("postgres://"):]
    parts = urlsplit(dsn)
    if not parts.query:
        return dsn
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in _LIBPQ_ONLY]
    return urlunsplit(parts._replace(query=urlencode(kept)))


def is_pooler(dsn: str) -> bool:
    """PgBouncer-style poolers (e.g. Neon '-pooler' hosts) run in transaction mode: no server-side prepared statements."""
    host = urlsplit(dsn).hostname or ""
    return "-pooler" in host or "pgbouncer" in host
