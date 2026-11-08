"""Startup diagnostics: prints readable, secret-free messages, then exits non-zero if the app cannot start.

Runs before migrations (see scripts/start.sh) so that a bad deploy explains itself in the host's log.
Never prints values of secrets (only variable names, error types and short messages).
"""
from __future__ import annotations

import asyncio
import os
import re
import sys
from pathlib import Path

from dotenv import dotenv_values

REQUIRED = ("DATABASE_URL", "REDIS_URL", "SECRET_KEY")


def say(msg: str) -> None:
    print(f"[preflight] {msg}", flush=True)


def _present(name: str) -> bool:
    return bool(os.environ.get(name) or dotenv_values(".env").get(name))


def known_revisions() -> set[str]:
    """Migration revision ids shipped with this app (parsed from migrations/versions)."""
    out = set()
    for f in (Path(__file__).resolve().parent.parent / "migrations" / "versions").glob("*.py"):
        m = re.search(r'^revision\s*=\s*["\']([^"\']+)["\']', f.read_text(), re.M)
        if m:
            out.add(m.group(1))
    return out


async def check_db(dsn: str) -> str | None:
    import asyncpg

    from app.dsn import is_pooler, normalise_dsn

    dsn = normalise_dsn(dsn)
    try:
        conn = await asyncio.wait_for(asyncpg.connect(dsn, statement_cache_size=0 if is_pooler(dsn) else 100), 20)
        try:
            await conn.fetchval("SELECT 1")
            has_citext = await conn.fetchval("SELECT EXISTS (SELECT 1 FROM pg_available_extensions WHERE name='citext')")
            has_alembic = await conn.fetchval("SELECT to_regclass('public.alembic_version') IS NOT NULL")
            version = await conn.fetchval("SELECT version_num FROM alembic_version LIMIT 1") if has_alembic else None
            has_users = await conn.fetchval("SELECT to_regclass('public.users') IS NOT NULL")
        finally:
            await conn.close()
    except Exception as exc:
        return f"{type(exc).__name__}: {str(exc)[:200]}"
    say("database: connected" + ("" if has_citext else " (WARNING: citext extension not available on this server)"))
    if version is not None and version not in known_revisions():
        return (f"this database already has migration history '{version}' from a different project, so Alembic cannot continue. "
                "Use an empty database (e.g. create a new database or branch in Neon) or ask for help before deleting anything")
    if version is None and has_users:
        return "this database already contains a 'users' table that was not created by this app's migrations. Use an empty database"
    return None


async def check_redis(url: str) -> str | None:
    import redis.asyncio as redis

    try:
        r = redis.from_url(url, socket_connect_timeout=10, socket_timeout=10)
        try:
            await r.ping()
        finally:
            await r.aclose()
    except Exception as exc:
        return f"{type(exc).__name__}: {str(exc)[:200]}"
    say("redis: connected")
    return None


def main() -> int:
    problems: list[str] = []
    reported: set[str] = set()
    for name in REQUIRED:
        if not _present(name):
            problems.append(f"{name} is missing or empty")
            reported.add(name)
    try:
        from app.config import get_settings
        s = get_settings()
    except Exception as exc:  # pydantic ValidationError etc.: print field + message only (never input values)
        errors = getattr(exc, "errors", None)
        if callable(errors):
            for e in errors(include_input=False, include_url=False):
                loc = ".".join(str(x) for x in e["loc"]).upper() or "settings"
                if loc in reported:
                    continue
                problems.append(f"{loc}: {e['msg']}")
        else:
            problems.append(f"{type(exc).__name__}: {str(exc)[:200]}")
        s = None
    if s is not None:
        say(f"configuration OK (environment={s.environment}, email={s.email_backend}, storage={s.storage_backend}, base_url={s.base_url})")
        err = asyncio.run(check_db(s.database_url))
        if err:
            problems.append(f"database connection failed: {err}")
        err = asyncio.run(check_redis(s.redis_url))
        if err:
            problems.append(f"redis connection failed: {err}")
    if problems:
        say("CANNOT START:")
        for p in problems:
            say(f"  - {p}")
        return 1
    say("all checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
