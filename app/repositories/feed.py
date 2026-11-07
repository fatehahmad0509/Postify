from __future__ import annotations


async def create_session(conn, user_id: int | None, audience: str, visibilities: list[str], cap: int, ttl_seconds: int):
    """Snapshot a random ordering of eligible posts. One INSERT..SELECT, so the ordering is immutable afterwards."""
    fs = await conn.fetchrow(
        "INSERT INTO feed_sessions (user_id, audience, expires_at) VALUES ($1, $2, now() + make_interval(secs => $3)) RETURNING id",
        user_id, audience, float(ttl_seconds))
    total = await conn.fetchval(
        "WITH ins AS ("
        " INSERT INTO feed_session_posts (feed_session_id, position, post_id) "
        " SELECT $1, row_number() OVER (ORDER BY r), id FROM ("
        "   SELECT p.id, random() AS r FROM posts p JOIN users u ON u.id = p.author_id JOIN user_profiles pr ON pr.user_id = u.id "
        "   WHERE p.status = 'active' AND u.status = 'active' AND p.visibility = ANY($2::text[]) AND pr.visibility = ANY($2::text[]) "
        "   ORDER BY r LIMIT $3) s "
        " RETURNING 1) SELECT count(*) FROM ins",
        fs["id"], visibilities, cap)
    await conn.execute("UPDATE feed_sessions SET total = $2 WHERE id = $1", fs["id"], total)
    return fs["id"], total


async def get_session(conn, feed_id):
    return await conn.fetchrow("SELECT * FROM feed_sessions WHERE id = $1 AND expires_at > now()", feed_id)


async def page(conn, feed_id, after: int, visibilities: list[str], limit: int):
    """Next page after position `after`. Eligibility is re-checked at read time so removed/private posts never leak."""
    return await conn.fetch(
        "SELECT fsp.position, p.*, u.username::text AS author_username, pr.display_name AS author_display_name, "
        "am.storage_key AS author_avatar_key "
        "FROM feed_session_posts fsp JOIN posts p ON p.id = fsp.post_id JOIN users u ON u.id = p.author_id "
        "JOIN user_profiles pr ON pr.user_id = u.id LEFT JOIN media am ON am.id = pr.avatar_media_id "
        "WHERE fsp.feed_session_id = $1 AND fsp.position > $2 AND p.status='active' AND u.status='active' "
        "AND p.visibility = ANY($3::text[]) AND pr.visibility = ANY($3::text[]) "
        "ORDER BY fsp.position LIMIT $4", feed_id, after, visibilities, limit)


async def delete_expired(conn) -> int:
    r = await conn.execute("DELETE FROM feed_sessions WHERE expires_at < now()")
    return int(r.split()[-1])
