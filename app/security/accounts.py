"""Account lookup with a short-lived Redis cache (PostgreSQL remains the source of truth)."""
from __future__ import annotations

import logging
from dataclasses import dataclass

from redis.exceptions import RedisError

from .. import db, redis_client

log = logging.getLogger("postify.accounts")
CACHE_TTL = 300


@dataclass(frozen=True)
class Account:
    id: int
    username: str
    display_name: str
    role: str
    status: str
    verified: bool

    @property
    def is_admin(self) -> bool:
        return self.role == "admin"


def _key(uid: int) -> str:
    return f"acct:{uid}"


async def get_account(user_id: int) -> Account | None:
    try:
        data = await redis_client.client().hgetall(_key(user_id))
        if data:
            return Account(int(data["id"]), data["username"], data["display_name"], data["role"], data["status"], data["verified"] == "1")
    except RedisError as exc:
        log.warning("account cache read failed: %s", type(exc).__name__)
    async with db.connection() as conn:
        row = await conn.fetchrow(
            "SELECT u.id, u.username::text AS username, p.display_name, u.role, u.status, (u.email_verified_at IS NOT NULL) AS verified "
            "FROM users u JOIN user_profiles p ON p.user_id = u.id WHERE u.id = $1", user_id)
    if not row:
        return None
    acct = Account(row["id"], row["username"], row["display_name"], row["role"], row["status"], row["verified"])
    try:
        r = redis_client.client()
        await r.hset(_key(user_id), mapping={"id": acct.id, "username": acct.username, "display_name": acct.display_name,
                                             "role": acct.role, "status": acct.status, "verified": "1" if acct.verified else "0"})
        await r.expire(_key(user_id), CACHE_TTL)
    except RedisError as exc:
        log.warning("account cache write failed: %s", type(exc).__name__)
    return acct


async def invalidate(user_id: int) -> None:
    try:
        await redis_client.client().delete(_key(user_id))
    except RedisError as exc:
        log.warning("account cache invalidation failed: %s", type(exc).__name__)
