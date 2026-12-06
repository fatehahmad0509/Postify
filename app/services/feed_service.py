from __future__ import annotations

import uuid

from .. import db
from ..config import get_settings
from ..errors import NotFound
from ..repositories import feed as feed_repo
from ..repositories import media as media_repo
from ..security.accounts import Account
from . import visibility


# Serialises creation of anonymous snapshots so concurrent visitors cannot all overshoot the pool at once.
_ANON_FEED_LOCK = 0x706F7374_66656564  # "postfeed"


async def start(viewer: Account | None):
    """Start (or, for anonymous visitors once the pool is full, join) a feed session. Returns (id, total).

    Every snapshot stores up to FEED_SNAPSHOT_CAP rows for FEED_SESSION_TTL_SECONDS, so the number of live snapshots
    must not grow with traffic: accounts keep their newest FEED_SESSIONS_PER_USER, and anonymous visitors create at
    most FEED_ANON_POOL per FEED_ANON_REUSE_WINDOW, then get a random one of those."""
    s = get_settings()
    levels = visibility.audience(viewer)
    async with db.transaction() as conn:
        if viewer is None:
            for locked in (False, True):
                found = await feed_repo.reusable_anonymous_session(conn, s.feed_anon_reuse_window, s.feed_anon_pool)
                if found:
                    return found["id"], found["total"]
                if not locked:  # re-check under the lock: another request may have just filled the pool
                    await conn.execute("SELECT pg_advisory_xact_lock($1)", _ANON_FEED_LOCK)
        else:
            await feed_repo.prune_user_sessions(conn, viewer.id, s.feed_sessions_per_user - 1)
        return await feed_repo.create_session(conn, viewer.id if viewer else None, levels[-1], levels, s.feed_snapshot_cap, s.feed_session_ttl_seconds)


async def page(viewer: Account | None, feed_id_str: str, after: int):
    """Returns (posts, media_by_post, next_after or None). Raises NotFound if the session is unknown/expired/foreign."""
    s = get_settings()
    try:
        feed_id = uuid.UUID(feed_id_str)
    except ValueError:
        raise NotFound("Feed session not found")
    async with db.connection() as conn:
        fs = await feed_repo.get_session(conn, feed_id)
        if not fs or (fs["user_id"] is not None and (viewer is None or viewer.id != fs["user_id"])):
            raise NotFound("Feed session not found")
        levels = visibility.audience(viewer) if fs["user_id"] is not None else ["public"]
        rows = await feed_repo.page(conn, feed_id, max(after, 0), levels, s.feed_page_size)
        media = await media_repo.for_posts(conn, [r["id"] for r in rows]) if rows else []
    by_post: dict[int, list] = {}
    for m in media:
        by_post.setdefault(m["post_id"], []).append(m)
    next_after = rows[-1]["position"] if len(rows) == s.feed_page_size and rows[-1]["position"] < fs["total"] else None
    return rows, by_post, next_after
