"""Fixed-window rate limiting in Redis; falls back to an in-process limiter if Redis is unavailable."""
from __future__ import annotations

import hashlib
import logging
import time

from redis.exceptions import RedisError

from .. import redis_client

log = logging.getLogger("postify.ratelimit")
_mem: dict[str, tuple[int, float]] = {}


def ident_key(prefix: str, value: str) -> str:
    """Key for a client-supplied value (login identifier, email). Form fields may be up to 1 MB, and the value is a
    key NAME, so it is hashed: every key has a fixed small size however large the input is."""
    return f"{prefix}:{hashlib.sha256(value.encode('utf-8', 'surrogatepass')).hexdigest()}"


async def allow(key: str, limit: int, window: int, amount: int = 1) -> bool:
    """Count `amount` hits (e.g. bytes); return True if the total is still within the limit."""
    try:
        r = redis_client.client()
        k = f"rl:{key}"
        # One MULTI/EXEC: the key is created WITH its TTL (SET NX EX) before INCRBY, so a timeout can never leave a
        # counter without expiry (which would block the key forever). TTL -1 heals counters left by older code.
        pipe = r.pipeline(transaction=True)
        pipe.set(k, 0, ex=window, nx=True)
        pipe.incrby(k, amount)
        pipe.ttl(k)
        _, n, ttl = await pipe.execute()
        if ttl == -1:
            await r.expire(k, window)
        return n <= limit
    except RedisError:
        log.warning("redis unavailable for rate limiting; using in-process fallback")
        now = time.monotonic()
        count, reset = _mem.get(key, (0, now + window))
        if now > reset:
            count, reset = 0, now + window
        count += amount
        _mem[key] = (count, reset)
        if len(_mem) > 10000:
            for k2 in [k2 for k2, (_, r2) in _mem.items() if r2 < now]:
                _mem.pop(k2, None)
        return count <= limit


# DECRBY only while the counter still exists: a counter that expired in the meantime must not be recreated without a
# TTL (or go negative and hand out extra attempts).
_RELEASE_LUA = "if redis.call('EXISTS', KEYS[1]) == 1 then return redis.call('DECRBY', KEYS[1], ARGV[1]) end return 0"


async def release(key: str, amount: int = 1) -> None:
    """Take back hits counted by allow() that turned out not to need limiting (e.g. a login with the right password)."""
    try:
        await redis_client.client().eval(_RELEASE_LUA, 1, f"rl:{key}", amount)
    except RedisError:
        log.warning("redis unavailable for rate limiting; using in-process fallback")
        if key in _mem:
            count, reset = _mem[key]
            _mem[key] = (max(count - amount, 0), reset)
