from __future__ import annotations

from .. import db
from ..repositories import likes
from ..security.accounts import Account
from . import post_service


async def like_post(user: Account, public_id: str, add: bool) -> tuple[int, bool, str]:
    async with db.transaction() as conn:
        post = await post_service.load_viewable_post(conn, user, public_id)
        if post["status"] != "active":
            from ..errors import NotFound
            raise NotFound("Post not found")
        count = await (likes.add_post_like if add else likes.remove_post_like)(conn, user.id, post["id"])
    return count, add, public_id


async def like_comment(user: Account, public_id: str, add: bool) -> tuple[int, bool, str]:
    async with db.transaction() as conn:
        c, _ = await post_service.load_viewable_comment(conn, user, public_id)
        if c["status"] != "active":
            from ..errors import NotFound
            raise NotFound("Comment not found")
        count = await (likes.add_comment_like if add else likes.remove_comment_like)(conn, user.id, c["id"])
    return count, add, c["post_public_id"]
