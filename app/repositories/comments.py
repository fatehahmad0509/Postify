from __future__ import annotations

COMMENT_SELECT = (
    "SELECT c.id, c.public_id, c.post_id, c.author_id, c.body, c.like_count, c.created_at, c.updated_at, c.edited_at, u.username::text AS author_username, u.status AS author_status, pr.display_name AS author_display_name, "
    "p.public_id AS post_public_id "
    "FROM comments c JOIN users u ON u.id = c.author_id JOIN user_profiles pr ON pr.user_id = u.id "
    "JOIN posts p ON p.id = c.post_id "
)


async def create(conn, public_id: str, post_id: int, author_id: int, body: str):
    return await conn.fetchrow(
        "INSERT INTO comments (public_id, post_id, author_id, body) VALUES ($1,$2,$3,$4) RETURNING id",
        public_id, post_id, author_id, body)


async def get_by_public_id(conn, public_id: str):
    return await conn.fetchrow(COMMENT_SELECT + "WHERE c.public_id = $1", public_id)


async def cursor_exists(conn, post_id: int, public_id: str) -> bool:
    return await conn.fetchval("SELECT EXISTS (SELECT 1 FROM comments WHERE post_id = $1 AND public_id = $2)", post_id, public_id)


async def newer_count(conn, post_id: int, public_id: str, cap: int) -> int:
    """How many visible comments are newer than `public_id` (counting stops at `cap`)."""
    return await conn.fetchval(
        "SELECT count(*) FROM (SELECT 1 FROM comments c JOIN users u ON u.id = c.author_id "
        "WHERE c.post_id = $1 AND u.status = 'active' AND (c.created_at, c.id) > "
        "(SELECT k.created_at, k.id FROM comments k WHERE k.post_id = $1 AND k.public_id = $2) LIMIT $3) t",
        post_id, public_id, cap)


async def list_for_post(conn, post_id: int, viewer_id: int | None, limit: int, upto: str | None = None):
    """Newest first, at most `limit` rows. `upto` (a comment public_id of this post, already checked with
    cursor_exists) limits the page to that comment and older ones. Uses comments_post_idx (post_id, created_at, id)."""
    return await conn.fetch(
        COMMENT_SELECT.replace("SELECT c.id,", "SELECT EXISTS (SELECT 1 FROM likes l WHERE l.comment_id = c.id AND l.user_id = $2) AS liked, c.id,")
        + "WHERE c.post_id = $1 AND u.status = 'active' "
        "AND ($4::text IS NULL OR (c.created_at, c.id) <= "
        "(SELECT k.created_at, k.id FROM comments k WHERE k.post_id = $1 AND k.public_id = $4)) "
        "ORDER BY c.created_at DESC, c.id DESC LIMIT $3",
        post_id, viewer_id, limit, upto)


async def update(conn, public_id: str, author_id: int, body: str) -> None:
    await conn.execute(
        "UPDATE comments SET body=$3, updated_at=now(), edited_at=now() WHERE public_id=$1 AND author_id=$2",
        public_id, author_id, body)


async def delete(conn, public_id: str, author_id: int):
    return await conn.fetchrow("DELETE FROM comments WHERE public_id=$1 AND author_id=$2 RETURNING id", public_id, author_id)


async def delete_by_id(conn, comment_id: int) -> None:
    """Moderation: hard delete (media rows and likes cascade; reports keep their snapshot)."""
    await conn.execute("DELETE FROM comments WHERE id=$1", comment_id)
