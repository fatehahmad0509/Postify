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
        pipe.hset(_key(h), mapping={"user_id": user_id, "csrf": secrets.token_urlsafe(32), "created": int(utcnow().timestamp())})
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
        created = float(data.get("created", 0))
        if utcnow().timestamp() - created > s.session_absolute_max_seconds:
            await revoke_hash(h, int(data["user_id"]))
            return None
        await r.expire(_key(h), s.session_ttl_seconds)  # sliding idle timeout
        return Session(h, int(data["user_id"]), data["csrf"], created)
    except RedisError as exc:
        log.warning("redis unavailable reading session (%s); treating as logged out", type(exc).__name__)
        return None


async def _redis_delete(h: str, user_id: int | None) -> None:
    try:
        r = redis_client.client()
        await r.delete(_key(h))
        if user_id is not None:
            await r.srem(_ukey(user_id), h)
    except RedisError as exc:
        log.error("redis unavailable revoking session: %s", type(exc).__name__)


async def revoke_hash(h: str, user_id: int | None = None) -> None:
    await _redis_delete(h, user_id)
    async with db.connection() as conn:
        await conn.execute("UPDATE sessions SET revoked_at = now() WHERE session_hash = $1 AND revoked_at IS NULL", h)


async def revoke_token(token: str, user_id: int | None = None) -> None:
    await revoke_hash(hash_token(token), user_id)


async def revoke_all_for_user(user_id: int) -> None:
    try:
        r = redis_client.client()
        hashes = await r.smembers(_ukey(user_id))
        if hashes:
            await r.delete(*[_key(h) for h in hashes])
        await r.delete(_ukey(user_id))
    except RedisError as exc:
        log.error("redis unavailable revoking all sessions: %s", type(exc).__name__)
    async with db.connection() as conn:
        await conn.execute("UPDATE sessions SET revoked_at = now() WHERE user_id = $1 AND revoked_at IS NULL", user_id)
