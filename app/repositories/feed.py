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
        "   WHERE u.status = 'active' AND p.visibility = ANY($2::text[]) AND pr.visibility = ANY($2::text[]) "
        "   ORDER BY r LIMIT $3) s "
        " RETURNING 1) SELECT count(*) FROM ins",
        fs["id"], visibilities, cap)
    await conn.execute("UPDATE feed_sessions SET total = $2 WHERE id = $1", fs["id"], total)
    return fs["id"], total


async def reusable_anonymous_session(conn, window_seconds: int, pool: int):
    """A random anonymous snapshot made within the last `window_seconds`, but only once `pool` of them exist; else None.
    Anonymous snapshots contain only public posts and are readable by anyone holding their id, so sharing is safe."""
    return await conn.fetchrow(
        "WITH recent AS (SELECT id, total FROM feed_sessions WHERE user_id IS NULL AND expires_at > now() "
        " AND created_at > now() - make_interval(secs => $1)) "
        "SELECT id, total FROM recent WHERE (SELECT count(*) FROM recent) >= $2 ORDER BY random() LIMIT 1",
        float(window_seconds), pool)


async def prune_user_sessions(conn, user_id: int, keep: int) -> None:
    """Delete all but the `keep` newest feed sessions of a user (their snapshot rows cascade)."""
    await conn.execute(
        "DELETE FROM feed_sessions WHERE user_id = $1 AND id NOT IN "
        "(SELECT id FROM feed_sessions WHERE user_id = $1 ORDER BY created_at DESC, id LIMIT $2)", user_id, keep)


async def get_session(conn, feed_id):
    return await conn.fetchrow("SELECT user_id, total FROM feed_sessions WHERE id = $1 AND expires_at > now()", feed_id)


async def page(conn, feed_id, after: int, visibilities: list[str], limit: int):
    """Next page after position `after`. Eligibility is re-checked at read time so private posts / suspended authors never leak."""
    return await conn.fetch(
        "SELECT fsp.position, p.id, p.public_id, p.author_id, p.body, p.visibility, p.like_count, p.created_at, p.updated_at, p.edited_at, u.username::text AS author_username, pr.display_name AS author_display_name, "
        "am.storage_key AS author_avatar_key "
        "FROM feed_session_posts fsp JOIN posts p ON p.id = fsp.post_id JOIN users u ON u.id = p.author_id "
        "JOIN user_profiles pr ON pr.user_id = u.id LEFT JOIN media am ON am.id = pr.avatar_media_id "
        "WHERE fsp.feed_session_id = $1 AND fsp.position > $2 AND u.status='active' "
        "AND p.visibility = ANY($3::text[]) AND pr.visibility = ANY($3::text[]) "
        "ORDER BY fsp.position LIMIT $4", feed_id, after, visibilities, limit)


async def delete_expired(conn) -> int:
    r = await conn.execute("DELETE FROM feed_sessions WHERE expires_at < now()")
    return int(r.split()[-1])
