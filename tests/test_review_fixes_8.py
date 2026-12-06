"""Regression tests for the login lockout fix (see changes.md, section 16)."""
from app.security import rate_limit

from .conftest import PASSWORD, register

WRONG = "wrong-password-1"


def _ip(n: int) -> dict:
    # The test server runs with TRUSTED_PROXY_HOPS=1, so the rightmost X-Forwarded-For entry is the client IP.
    return {"headers": {"X-Forwarded-For": f"203.0.113.{n}"}}


async def _login(site, ident, password, n):
    return (await site.post("/login", {"identifier": ident, "password": password}, **_ip(n))).status_code


# ---------- 16.1 wrong guesses from one IP no longer lock the account for everyone ----------

async def test_attacker_cannot_lock_out_the_owner(anon, make_site):
    await register(anon, "alice")
    attacker, owner = await make_site(), await make_site()
    codes = [await _login(attacker, "alice", WRONG, 1) for _ in range(7)]
    assert codes == [401] * 5 + [429] * 2  # RL_LOGIN_IDENT=5 per (identifier, IP) still stops this IP
    assert await _login(attacker, "alice", PASSWORD, 1) == 429  # that IP stays limited, even with the right password
    assert await _login(owner, "alice", PASSWORD, 2) == 303  # the owner, from another IP, logs in


async def test_successful_logins_are_not_counted(anon, make_site):
    await register(anon, "alice")
    for _ in range(8):  # more than RL_LOGIN_IDENT, same IP
        site = await make_site()
        assert await _login(site, "alice", PASSWORD, 3) == 303


async def test_wrong_guesses_spread_over_ips_hit_the_global_cap(anon, make_site):
    await register(anon, "alice")
    attacker, owner = await make_site(), await make_site()
    # RL_LOGIN_IDENT_GLOBAL=12 in the test server: 3 IPs x 4 wrong guesses, each IP below its own limit of 5
    codes = [await _login(attacker, "alice", WRONG, 10 + n) for n in range(3) for _ in range(4)]
    assert codes == [401] * 12
    assert await _login(attacker, "alice", WRONG, 20) == 429
    # Accepted trade-off: past the global cap the account is limited for the rest of the window from every IP.
    assert await _login(owner, "alice", PASSWORD, 21) == 429


async def test_release_never_recreates_an_expired_counter(server, rds):
    # Runs in the test process: point the app's Redis client at the test Redis.
    from app import redis_client
    from .conftest import TEST_REDIS
    await redis_client.init_redis(TEST_REDIS)
    try:
        await rate_limit.release("login-id:gone")
        assert await rds.exists("rl:login-id:gone") == 0
        assert await rate_limit.allow("login-id:x", 5, 60)
        await rate_limit.release("login-id:x")
        assert await rds.get("rl:login-id:x") == "0" and 0 < await rds.ttl("rl:login-id:x") <= 60
    finally:
        await redis_client.close_redis()
