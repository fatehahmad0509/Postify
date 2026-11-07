from __future__ import annotations


async def create(conn, reporter_id: int, target_type: str, post_id, comment_id, user_id, excerpt: str, category: str, explanation: str):
    return await conn.fetchrow(
        "INSERT INTO reports (reporter_id, target_type, post_id, comment_id, reported_user_id, target_excerpt, category, explanation) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *",
        reporter_id, target_type, post_id, comment_id, user_id, excerpt[:300], category, explanation)
