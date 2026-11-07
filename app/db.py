"""AsyncPG connection pool helpers."""
from __future__ import annotations

import contextlib
from typing import AsyncIterator

import asyncpg

from .dsn import is_pooler

_pool: asyncpg.Pool | None = None


async def init_pool(dsn: str, max_size: int = 10) -> None:
    global _pool
    # Poolers in transaction mode (PgBouncer / Neon "-pooler") cannot keep prepared statements -> disable asyncpg's cache.
    # Idle connections are recycled quickly because serverless databases (Neon) suspend and drop idle sessions.
    _pool = await asyncpg.create_pool(
        dsn, min_size=1, max_size=max_size, command_timeout=30, max_inactive_connection_lifetime=120,
        statement_cache_size=0 if is_pooler(dsn) else 100)


async def close_pool() -> None:
    global _pool
    if _pool is not None:
        await _pool.close()
        _pool = None


def pool() -> asyncpg.Pool:
    if _pool is None:
        raise RuntimeError("database pool not initialised")
    return _pool


@contextlib.asynccontextmanager
async def connection() -> AsyncIterator[asyncpg.Connection]:
    async with pool().acquire() as conn:
        yield conn


@contextlib.asynccontextmanager
async def transaction() -> AsyncIterator[asyncpg.Connection]:
    async with pool().acquire() as conn:
        async with conn.transaction():
            yield conn
