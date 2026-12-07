from __future__ import annotations

POST_SELECT = (
    "SELECT p.id, p.public_id, p.author_id, p.body, p.visibility, p.like_count, p.created_at, p.updated_at, p.edited_at, u.username::text AS author_username, u.status AS author_status, "
    "pr.display_name AS author_display_name, pr.visibility AS author_profile_visibility, "
    "am.storage_key AS author_avatar_key "
    "FROM posts p JOIN users u ON u.id = p.author_id JOIN user_profiles pr ON pr.user_id = u.id "
    "LEFT JOIN media am ON am.id = pr.avatar_media_id "
)


async def create(conn, public_id: str, author_id: int, body: str, visibility: str):
    return await conn.fetchrow(
        "INSERT INTO posts (public_id, author_id, body, visibility) VALUES ($1,$2,$3,$4) RETURNING id",
        public_id, author_id, body, visibility)


async def get_by_public_id(conn, public_id: str):
    return await conn.fetchrow(POST_SELECT + "WHERE p.public_id = $1", public_id)


async def get_by_id(conn, post_id: int):
    return await conn.fetchrow(POST_SELECT + "WHERE p.id = $1", post_id)


async def update(conn, public_id: str, author_id: int, body: str, visibility: str) -> None:
    await conn.execute(
        "UPDATE posts SET body=$3, visibility=$4, updated_at=now(), edited_at=now() "
        "WHERE public_id=$1 AND author_id=$2", public_id, author_id, body, visibility)


async def delete(conn, public_id: str, author_id: int):
    return await conn.fetchrow("DELETE FROM posts WHERE public_id=$1 AND author_id=$2 RETURNING id", public_id, author_id)


async def delete_by_id(conn, post_id: int) -> None:
    """Moderation: hard delete (comments, media rows, likes and feed rows cascade; reports keep their snapshot)."""
    await conn.execute("DELETE FROM posts WHERE id=$1", post_id)


async def list_by_author(conn, author_id: int, visibilities: list[str], limit: int, offset: int):
    return await conn.fetch(
        POST_SELECT + "WHERE p.author_id=$1 AND p.visibility = ANY($2::text[]) "
        "ORDER BY p.created_at DESC, p.id DESC LIMIT $3 OFFSET $4", author_id, visibilities, limit, offset)
