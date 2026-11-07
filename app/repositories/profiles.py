from __future__ import annotations

PROFILE_SELECT = (
    "SELECT u.id AS user_id, u.username::text AS username, u.status, u.role, u.created_at AS joined_at, "
    "(u.email_verified_at IS NOT NULL) AS verified, p.display_name, p.bio, p.visibility, p.avatar_media_id, "
    "m.storage_key AS avatar_key "
    "FROM users u JOIN user_profiles p ON p.user_id = u.id LEFT JOIN media m ON m.id = p.avatar_media_id "
)


async def create(conn, user_id: int, display_name: str) -> None:
    await conn.execute("INSERT INTO user_profiles (user_id, display_name) VALUES ($1, $2)", user_id, display_name)


async def get_by_username(conn, username: str):
    return await conn.fetchrow(PROFILE_SELECT + "WHERE u.username = $1", username)


async def get_by_user_id(conn, user_id: int):
    return await conn.fetchrow(PROFILE_SELECT + "WHERE u.id = $1", user_id)


async def update(conn, user_id: int, display_name: str, bio: str, visibility: str) -> None:
    await conn.execute(
        "UPDATE user_profiles SET display_name=$2, bio=$3, visibility=$4, updated_at=now() WHERE user_id=$1",
        user_id, display_name, bio, visibility)


async def set_avatar(conn, user_id: int, media_id: int | None) -> None:
    await conn.execute("UPDATE user_profiles SET avatar_media_id=$2, updated_at=now() WHERE user_id=$1", user_id, media_id)
