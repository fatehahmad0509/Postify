from __future__ import annotations


async def create(conn, owner_id: int, key: str, filename: str, mime: str, kind: str, size: int,
                 post_id: int | None = None, comment_id: int | None = None, position: int = 0):
    return await conn.fetchrow(
        "INSERT INTO media (owner_id, storage_key, original_filename, mime_type, kind, size_bytes, post_id, comment_id, position) "
        "VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id",
        owner_id, key, filename[:100], mime, kind, size, post_id, comment_id, position)


async def get_by_key(conn, key: str):
    return await conn.fetchrow("SELECT id, owner_id, storage_key, original_filename, mime_type, kind, size_bytes, post_id, comment_id, position, created_at FROM media WHERE storage_key = $1", key)


async def for_post(conn, post_id: int):
    return await conn.fetch("SELECT id, owner_id, storage_key, original_filename, mime_type, kind, size_bytes, post_id, comment_id, position, created_at FROM media WHERE post_id = $1 ORDER BY position, id", post_id)


async def for_posts(conn, post_ids: list[int]):
    return await conn.fetch("SELECT id, owner_id, storage_key, original_filename, mime_type, kind, size_bytes, post_id, comment_id, position, created_at FROM media WHERE post_id = ANY($1::bigint[]) ORDER BY position, id", post_ids)


async def for_comments(conn, comment_ids: list[int]):
    return await conn.fetch("SELECT id, owner_id, storage_key, original_filename, mime_type, kind, size_bytes, post_id, comment_id, position, created_at FROM media WHERE comment_id = ANY($1::bigint[]) ORDER BY position, id", comment_ids)


async def keys_for_post_tree(conn, post_id: int) -> list[str]:
    """All storage keys that disappear when a post is deleted (its media + its comments' media)."""
    rows = await conn.fetch(
        "SELECT storage_key FROM media WHERE post_id = $1 OR comment_id IN (SELECT id FROM comments WHERE post_id = $1)", post_id)
    return [r["storage_key"] for r in rows]


async def keys_for_comment(conn, comment_id: int) -> list[str]:
    rows = await conn.fetch("SELECT storage_key FROM media WHERE comment_id = $1", comment_id)
    return [r["storage_key"] for r in rows]


async def delete_ids(conn, ids: list[int]) -> None:
    await conn.execute("DELETE FROM media WHERE id = ANY($1::bigint[])", ids)


async def purge_orphan_blobs(conn) -> int:
    """Blobs written before a failed/crashed transaction never got a media row; remove them after a grace period."""
    r = await conn.execute(
        "DELETE FROM media_blobs b WHERE b.created_at < now() - interval '1 hour' "
        "AND NOT EXISTS (SELECT 1 FROM media m WHERE m.storage_key = b.media_key)")
    return int(r.split()[-1])
