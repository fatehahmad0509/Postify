"""Redis client holder."""
from __future__ import annotations

import redis.asyncio as redis

_client: redis.Redis | None = None


async def init_redis(url: str) -> None:
    global _client
    _client = redis.from_url(url, decode_responses=True, socket_timeout=2, socket_connect_timeout=2)
    await _client.ping()  # fail fast at startup


async def close_redis() -> None:
    global _client
    if _client is not None:
        await _client.aclose()
        _client = None


def client() -> redis.Redis:
    if _client is None:
        raise RuntimeError("redis not initialised")
    return _client
