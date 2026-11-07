from __future__ import annotations

COMMENT_SELECT = (
    "SELECT c.*, u.username::text AS author_username, u.status AS author_status, pr.display_name AS author_display_name, "
    "p.public_id AS post_public_id "
    "FROM comments c JOIN users u ON u.id = c.author_id JOIN user_profiles pr ON pr.user_id = u.id "
    "JOIN posts p ON p.id = c.post_id "
)


async def create(conn, public_id: str, post_id: int, author_id: int, body: str):
    return await conn.fetchrow(
        "INSERT INTO comments (public_id, post_id, author_id, body) VALUES ($1,$2,$3,$4) RETURNING *",
        public_id, post_id, author_id, body)


async def get_by_public_id(conn, public_id: str):
    return await conn.fetchrow(COMMENT_SELECT + "WHERE c.public_id = $1", public_id)


async def list_for_post(conn, post_id: int, viewer_id: int | None, limit: int = 200):
    return await conn.fetch(
        COMMENT_SELECT.replace("SELECT c.*,", "SELECT c.*, EXISTS (SELECT 1 FROM likes l WHERE l.comment_id = c.id AND l.user_id = $2) AS liked,")
        + "WHERE c.post_id = $1 AND c.status = 'active' AND u.status = 'active' ORDER BY c.created_at, c.id LIMIT $3",
        post_id, viewer_id, limit)


async def update(conn, public_id: str, author_id: int, body: str):
    return await conn.fetchrow(
        "UPDATE comments SET body=$3, updated_at=now(), edited_at=now() WHERE public_id=$1 AND author_id=$2 AND status='active' RETURNING *",
        public_id, author_id, body)


async def delete(conn, public_id: str, author_id: int):
    return await conn.fetchrow("DELETE FROM comments WHERE public_id=$1 AND author_id=$2 RETURNING id", public_id, author_id)


async def set_removed(conn, comment_id: int, reason: str) -> None:
    await conn.execute("UPDATE comments SET status='removed', removed_reason=$2, updated_at=now() WHERE id=$1", comment_id, reason)
