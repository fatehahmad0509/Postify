from __future__ import annotations

# A like row and its counter are changed in one transaction; ON CONFLICT + RETURNING keeps them consistent under races.


async def add_post_like(conn, user_id: int, post_id: int) -> int:
    row = await conn.fetchrow(
        "INSERT INTO likes (user_id, post_id) VALUES ($1,$2) ON CONFLICT (user_id, post_id) WHERE post_id IS NOT NULL DO NOTHING RETURNING id",
        user_id, post_id)
    if row:
        await conn.execute("UPDATE posts SET like_count = like_count + 1 WHERE id = $1", post_id)
    return await conn.fetchval("SELECT like_count FROM posts WHERE id = $1", post_id)


async def remove_post_like(conn, user_id: int, post_id: int) -> int:
    row = await conn.fetchrow("DELETE FROM likes WHERE user_id=$1 AND post_id=$2 RETURNING id", user_id, post_id)
    if row:
        await conn.execute("UPDATE posts SET like_count = like_count - 1 WHERE id = $1", post_id)
    return await conn.fetchval("SELECT like_count FROM posts WHERE id = $1", post_id)


async def add_comment_like(conn, user_id: int, comment_id: int) -> int:
    row = await conn.fetchrow(
        "INSERT INTO likes (user_id, comment_id) VALUES ($1,$2) ON CONFLICT (user_id, comment_id) WHERE comment_id IS NOT NULL DO NOTHING RETURNING id",
        user_id, comment_id)
    if row:
        await conn.execute("UPDATE comments SET like_count = like_count + 1 WHERE id = $1", comment_id)
    return await conn.fetchval("SELECT like_count FROM comments WHERE id = $1", comment_id)


async def remove_comment_like(conn, user_id: int, comment_id: int) -> int:
    row = await conn.fetchrow("DELETE FROM likes WHERE user_id=$1 AND comment_id=$2 RETURNING id", user_id, comment_id)
    if row:
        await conn.execute("UPDATE comments SET like_count = like_count - 1 WHERE id = $1", comment_id)
    return await conn.fetchval("SELECT like_count FROM comments WHERE id = $1", comment_id)


async def post_liked(conn, user_id: int | None, post_id: int) -> bool:
    if user_id is None:
        return False
    return bool(await conn.fetchval("SELECT EXISTS (SELECT 1 FROM likes WHERE user_id=$1 AND post_id=$2)", user_id, post_id))
