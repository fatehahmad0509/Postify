"""Server-side sessions: opaque random IDs, only their SHA-256 is stored (Redis authoritative, Postgres mirror)."""
from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass

from redis.exceptions import RedisError

from .. import db, redis_client
from ..config import get_settings
from ..util import hash_token, in_seconds, utcnow

log = logging.getLogger("postify.sessions")

# Redis is authoritative for reads, but a revocation can miss Redis (timeout, outage) after Postgres was updated.
# Each session therefore re-checks its Postgres revoked_at at most this often, bounding how long a missed Redis
# delete can keep a revoked session alive. Only an explicit revoked_at counts: rows of long-lived sessions are
# pruned by maintenance, so a missing row is not a revocation.
REVOCATION_CHECK_SECONDS = 60


class SessionBackendUnavailable(Exception):
    pass


@dataclass
class Session:
    id_hash: str
    user_id: int
    csrf: str
    created_at: float


def _key(h: str) -> str:
    return f"sess:{h}"


def _ukey(uid: int) -> str:
    return f"usess:{uid}"


async def create_session(user_id: int, ip: str, user_agent: str) -> str:
    """Create a brand-new session (always a fresh ID => no fixation) and return the raw cookie value."""
    s = get_settings()
    token = secrets.token_urlsafe(32)
    h = hash_token(token)
    try:
        r = redis_client.client()
        pipe = r.pipeline()
        now = int(utcnow().timestamp())
        pipe.hset(_key(h), mapping={"user_id": user_id, "csrf": secrets.token_urlsafe(32), "created": now, "chk": now})
        pipe.expire(_key(h), s.session_ttl_seconds)
        pipe.sadd(_ukey(user_id), h)
        pipe.expire(_ukey(user_id), s.session_absolute_max_seconds)
        await pipe.execute()
    except RedisError as exc:
        log.error("redis unavailable creating session: %s", type(exc).__name__)
        raise SessionBackendUnavailable() from exc
    try:
        async with db.connection() as conn:
            await conn.execute(
                "INSERT INTO sessions (user_id, session_hash, expires_at, ip, user_agent) VALUES ($1,$2,$3,$4,$5)",
                user_id, h, in_seconds(s.session_ttl_seconds), ip[:64], (user_agent or "")[:255],
            )
    except Exception:
        await _redis_delete(h, user_id)
        raise
    return token


async def get_session(token: str | None) -> Session | None:
    if not token or len(token) > 128:
        return None
    s = get_settings()
    h = hash_token(token)
    try:
        r = redis_client.client()
        data = await r.hgetall(_key(h))
        if not data:
            return None
        try:
            user_id, created, csrf_secret = int(data["user_id"]), float(data["created"]), data["csrf"]
        except (KeyError, ValueError):
            # Not a session: e.g. the "chk" HSET below raced a revocation and recreated the key with only that field.
            # Left in place it would fail every request of this browser until its TTL ran out.
            await _redis_delete(h, None)
            return None
        now = utcnow().timestamp()
        if now - created > s.session_absolute_max_seconds:
            await revoke_hash(h, user_id)
            return None
        if now - float(data.get("chk", 0)) > REVOCATION_CHECK_SECONDS:
            if await _revoked_in_db(h):
                await _redis_delete(h, user_id)
                return None
            await r.hset(_key(h), "chk", int(now))
        await r.expire(_key(h), s.session_ttl_seconds)  # sliding idle timeout
        return Session(h, user_id, csrf_secret, created)
    except RedisError as exc:
        log.warning("redis unavailable reading session (%s); treating as logged out", type(exc).__name__)
        return None


async def purge_stale_rows(conn, absolute_max_seconds: int) -> None:
    """Delete Postgres session rows only once no Redis copy of the session can still exist (absolute cap + margin).
    A row's revoked_at is what rejects a session whose Redis delete was missed; pruning it earlier (the old rule was
    expires_at + 7 days, i.e. 14 days after login, while sliding sessions live up to the 30-day cap) let such a
    revoked session work again."""
    await conn.execute("DELETE FROM sessions WHERE created_at < now() - make_interval(secs => $1)",
                       float(absolute_max_seconds + 7 * 24 * 3600))


async def _revoked_in_db(h: str) -> bool:
    async with db.connection() as conn:
        return bool(await conn.fetchval("SELECT revoked_at IS NOT NULL FROM sessions WHERE session_hash = $1", h))


async def _redis_delete(h: str, user_id: int | None) -> None:
    try:
        r = redis_client.client()
        await r.delete(_key(h))
        if user_id is not None:
            await r.srem(_ukey(user_id), h)
    except RedisError as exc:
        log.error("redis unavailable revoking session: %s", type(exc).__name__)


async def revoke_hash(h: str, user_id: int | None = None) -> None:
    # Postgres first: if the Redis delete then fails, get_session's periodic check still rejects the session.
    async with db.connection() as conn:
        await conn.execute("UPDATE sessions SET revoked_at = now() WHERE session_hash = $1 AND revoked_at IS NULL", h)
    await _redis_delete(h, user_id)


async def revoke_token(token: str, user_id: int | None = None) -> None:
    await revoke_hash(hash_token(token), user_id)


async def revoke_all_for_user(user_id: int) -> bool:
    """Revoke every session of a user. Postgres is updated first so that, even if Redis cannot be reached, each
    session is rejected by get_session's revocation check within REVOCATION_CHECK_SECONDS. Returns False when the
    Redis delete failed (sessions then end within that bound instead of immediately)."""
    async with db.connection() as conn:
        rows = await conn.fetch(
            "UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL RETURNING session_hash", user_id)
    db_hashes = {row["session_hash"] for row in rows}
    for attempt in (1, 2):
        try:
            r = redis_client.client()
            hashes = set(await r.smembers(_ukey(user_id))) | db_hashes
            if hashes:
                await r.delete(*[_key(h) for h in hashes])
            await r.delete(_ukey(user_id))
            return True
        except RedisError as exc:
            log.error("redis unavailable revoking all sessions (attempt %d): %s", attempt, type(exc).__name__)
    return False
