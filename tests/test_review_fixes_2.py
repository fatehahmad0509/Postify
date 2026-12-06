"""Regression tests for the second code-review round (see changes.md, section 7)."""
import asyncio
import threading
import time

from app import redis_client
from app.security import passwords, rate_limit

from .conftest import PASSWORD, register_verify_login

NEW = "a-totally-new-password"


# ---------- 7.1 rate-limit counters always expire ----------

async def _with_redis(rds, coro_fn):
    saved = redis_client._client
    redis_client._client = rds
    try:
        return await coro_fn()
    finally:
        redis_client._client = saved


async def test_rate_limit_counter_is_created_with_ttl(rds):
    async def run():
        return [await rate_limit.allow("ttl-test", 3, 60) for _ in range(5)]
    assert await _with_redis(rds, run) == [True, True, True, False, False]
    assert 0 < await rds.ttl("rl:ttl-test") <= 60


async def test_rate_limit_heals_counter_left_without_ttl(rds):
    # A counter whose EXPIRE was lost (old INCR-then-EXPIRE code hitting a timeout) used to block its key forever.
    await rds.set("rl:legacy", 10)
    assert await rds.ttl("rl:legacy") == -1
    assert await _with_redis(rds, lambda: rate_limit.allow("legacy", 3, 60)) is False
    assert 0 < await rds.ttl("rl:legacy") <= 60


# ---------- 7.2 /settings/password is rate limited ----------

async def test_password_change_is_rate_limited(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    codes = []
    for _ in range(6):
        r = await anon.post("/settings/password", {"current_password": "wrong-guess-123", "new_password": NEW,
                                                   "new_password_confirm": NEW}, token_from="/settings")
        codes.append(r.status_code)
    assert codes[:5] == [422] * 5 and codes[5] == 429  # RL_LOGIN_IDENT=5 in the test server
    r = await anon.post("/settings/password", {"current_password": PASSWORD, "new_password": NEW, "new_password_confirm": NEW},
                        token_from="/settings")
    assert r.status_code == 429  # even the right password is refused while limited


# ---------- 7.3 concurrent Argon2 work is bounded ----------

async def test_password_hashing_concurrency_is_bounded(monkeypatch):
    lock = threading.Lock()
    state = {"now": 0, "max": 0}

    def slow_verify(hash_, password):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.05)
        with lock:
            state["now"] -= 1
        return False

    monkeypatch.setattr(passwords, "_verify", slow_verify)
    await asyncio.gather(*[passwords.verify_password("h", "p") for _ in range(8)], *[passwords.burn_verify("p") for _ in range(4)])
    assert state["max"] <= passwords.MAX_CONCURRENT_HASHES
