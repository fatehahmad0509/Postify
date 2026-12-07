"""Single-use expiring token storage. Table names are fixed constants (never user input)."""
from __future__ import annotations

_SQL = {
    "verify": {
        "create": "INSERT INTO email_verification_tokens (user_id, token_hash, new_email, expires_at) VALUES ($1,$2,$3,$4)",
        "consume": "UPDATE email_verification_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING user_id, new_email",
        "invalidate": "UPDATE email_verification_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
        # only pending email *changes*; a first-time verification link stays usable
        "invalidate_change": "UPDATE email_verification_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL AND new_email IS NOT NULL",
        "peek": "SELECT 1 FROM email_verification_tokens WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    },
    "reset": {
        "consume": "UPDATE password_reset_tokens SET used_at = now() WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now() RETURNING user_id",
        "invalidate": "UPDATE password_reset_tokens SET used_at = now() WHERE user_id = $1 AND used_at IS NULL",
        "peek": "SELECT 1 FROM password_reset_tokens WHERE token_hash = $1 AND used_at IS NULL AND expires_at > now()",
    },
}


async def create(conn, kind: str, user_id: int, token_hash: str, expires_at, new_email: str | None = None) -> None:
    if kind == "reset":
        await conn.execute("INSERT INTO password_reset_tokens (user_id, token_hash, expires_at) VALUES ($1,$2,$3)", user_id, token_hash, expires_at)
    else:
        await conn.execute(_SQL["verify"]["create"], user_id, token_hash, new_email, expires_at)


async def consume(conn, kind: str, token_hash: str):
    return await conn.fetchrow(_SQL[kind]["consume"], token_hash)


async def peek(conn, kind: str, token_hash: str):
    return await conn.fetchrow(_SQL[kind]["peek"], token_hash)


async def invalidate_user(conn, kind: str, user_id: int) -> None:
    await conn.execute(_SQL[kind]["invalidate"], user_id)


async def invalidate_email_changes(conn, user_id: int) -> None:
    await conn.execute(_SQL["verify"]["invalidate_change"], user_id)
