from __future__ import annotations


async def create(conn, username: str, email: str, password_hash: str):
    return await conn.fetchrow(
        "INSERT INTO users (username, email, password_hash) VALUES ($1, $2, $3) RETURNING id", username, email, password_hash)


async def get_by_id(conn, user_id: int):
    """Account details without the password hash."""
    return await conn.fetchrow("SELECT id, username, email, status, email_verified_at FROM users WHERE id = $1", user_id)


async def get_credentials(conn, user_id: int):
    """Only for re-checking the current password (password / email change)."""
    return await conn.fetchrow("SELECT id, username, email, password_hash FROM users WHERE id = $1", user_id)


async def get_by_login(conn, login: str):
    return await conn.fetchrow("SELECT id, password_hash, status FROM users WHERE username = $1 OR email = $1 LIMIT 1", login)


async def get_by_email(conn, email: str):
    return await conn.fetchrow("SELECT id, username, email, status FROM users WHERE email = $1", email)


async def mark_verified(conn, user_id: int) -> None:
    await conn.execute("UPDATE users SET email_verified_at = COALESCE(email_verified_at, now()), updated_at = now() WHERE id = $1", user_id)


async def set_email_verified(conn, user_id: int, email: str) -> None:
    await conn.execute("UPDATE users SET email = $2, email_verified_at = now(), updated_at = now() WHERE id = $1", user_id, email)


async def set_password(conn, user_id: int, password_hash: str) -> None:
    await conn.execute("UPDATE users SET password_hash = $2, updated_at = now() WHERE id = $1", user_id, password_hash)


async def set_username(conn, user_id: int, username: str) -> None:
    await conn.execute("UPDATE users SET username = $2, updated_at = now() WHERE id = $1", user_id, username)


async def set_status(conn, user_id: int, status: str) -> None:
    await conn.execute("UPDATE users SET status = $2, updated_at = now() WHERE id = $1", user_id, status)
