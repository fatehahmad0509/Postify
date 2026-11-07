"""Authorised media delivery. Files are never served from a public static directory."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from .. import db, web
from ..errors import NotFound
from ..repositories import comments as comments_repo
from ..repositories import media as media_repo
from ..repositories import posts as posts_repo
from ..repositories import profiles
from ..services import post_service, visibility
from ..storage.local import KEY_RE
from ..web import Ctx

router = APIRouter()


@router.get("/media/{key}")
async def get_media(key: str, ctx: Ctx = Depends(web.get_ctx)):
    if not KEY_RE.match(key):
        raise NotFound()
    viewer = ctx.user
    async with db.connection() as conn:
        m = await media_repo.get_by_key(conn, key)
        if not m:
            raise NotFound()
        allowed = False
        if m["post_id"]:
            allowed = post_service.post_visible(viewer, await posts_repo.get_by_id(conn, m["post_id"]))
        elif m["comment_id"]:
            c = await comments_repo.get_by_public_id(conn, await conn.fetchval("SELECT public_id FROM comments WHERE id=$1", m["comment_id"]))
            post = await posts_repo.get_by_id(conn, c["post_id"])
            is_admin = bool(viewer and viewer.is_admin)
            allowed = post_service.post_visible(viewer, post) and (is_admin or (c["status"] == "active" and c["author_status"] == "active"))
        else:
            prof = await profiles.get_by_user_id(conn, m["owner_id"])
            if prof and prof["avatar_media_id"] == m["id"]:
                allowed = visibility.can_view(viewer, owner_id=prof["user_id"], owner_status=prof["status"],
                                              item_visibility="public", profile_visibility=prof["visibility"])
            else:
                allowed = bool(viewer and (viewer.id == m["owner_id"] or viewer.is_admin))
    if not allowed:
        raise NotFound()
    resp = await ctx.storage.response(key, m["mime_type"], ctx.request)  # bytes are only read after authorisation
    if resp is None:
        raise NotFound()
    return resp
