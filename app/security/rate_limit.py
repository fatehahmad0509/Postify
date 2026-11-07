"""Fixed-window rate limiting in Redis; falls back to an in-process limiter if Redis is unavailable."""
from __future__ import annotations

import logging
import time

from redis.exceptions import RedisError

from .. import redis_client

log = logging.getLogger("postify.ratelimit")
_mem: dict[str, tuple[int, float]] = {}


async def allow(key: str, limit: int, window: int) -> bool:
    """Count a hit; return True if still within the limit."""
    try:
        r = redis_client.client()
        k = f"rl:{key}"
        n = await r.incr(k)
        if n == 1:
            await r.expire(k, window)
        return n <= limit
    except RedisError:
        log.warning("redis unavailable for rate limiting; using in-process fallback")
        now = time.monotonic()
        count, reset = _mem.get(key, (0, now + window))
        if now > reset:
            count, reset = 0, now + window
        count += 1
        _mem[key] = (count, reset)
        if len(_mem) > 10000:
            for k2 in [k2 for k2, (_, r2) in _mem.items() if r2 < now]:
                _mem.pop(k2, None)
        return count <= limit
