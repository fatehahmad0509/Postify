from __future__ import annotations

import asyncpg

from .. import db
from ..errors import FormError, NotFound
from ..repositories import media as media_repo
from ..repositories import posts as posts_repo
from ..repositories import profiles, users
from ..security import accounts
from ..security.accounts import Account
from ..storage.base import Storage
from . import forms, media_service, visibility

PAGE = 20


async def view_profile(viewer: Account | None, username: str, page: int):
    """Returns (profile, posts, has_more, media_by_post) or raises NotFound / needs-login."""
    async with db.connection() as conn:
        prof = await profiles.get_by_username(conn, username)
        if not prof or not visibility.can_view(
                viewer, owner_id=prof["user_id"], owner_status=prof["status"], item_visibility="public",
                profile_visibility=prof["visibility"]):
            raise NotFound("Profile not found")
        owner_or_admin = viewer is not None and (viewer.id == prof["user_id"] or viewer.is_admin)
        levels = ["public", "members", "private"] if owner_or_admin else visibility.audience(viewer)
        rows = await posts_repo.list_by_author(conn, prof["user_id"], levels, PAGE + 1, page * PAGE)
        has_more = len(rows) > PAGE
        rows = rows[:PAGE]
        media = await media_repo.for_posts(conn, [r["id"] for r in rows]) if rows else []
    by_post: dict[int, list] = {}
    for m in media:
        by_post.setdefault(m["post_id"], []).append(m)
    return prof, rows, has_more, by_post


async def get_own_profile(user_id: int):
    async with db.connection() as conn:
        return await profiles.get_by_user_id(conn, user_id)


async def update_profile(user: Account, form, avatar, remove_avatar: bool, storage: Storage) -> None:
    display_name = forms.text(form, "display_name")
    bio = forms.text(form, "bio")
    username = forms.text(form, "username")
    vis = forms.text(form, "visibility")
    errors: dict[str, str] = {}
    if not 1 <= len(display_name) <= 50:
        errors["display_name"] = "Display name must be 1-50 characters."
    if len(bio) > 500:
        errors["bio"] = "Bio must be at most 500 characters."
    forms.validate_username(username, errors)
    forms.validate_visibility(vis, errors)
    forms.raise_if(errors)
    stored = None
    try:
        if avatar is not None:
            stored = await media_service.process_and_store(avatar, storage, "avatar", images_only=True, owner_id=user.id)
        old_keys: list[str] = []
        async with db.transaction() as conn:
            if username.lower() != user.username.lower() or username != user.username:
                await users.set_username(conn, user.id, username)
            await profiles.update(conn, user.id, display_name, bio, vis)
            cur = await profiles.get_by_user_id(conn, user.id)
            if stored or remove_avatar:
                if cur["avatar_media_id"]:
                    old_keys.append(cur["avatar_key"])
                    await profiles.set_avatar(conn, user.id, None)
                    await media_repo.delete_ids(conn, [cur["avatar_media_id"]])
            if stored:
                m = await media_repo.create(conn, user.id, stored.key, stored.filename, stored.mime, stored.kind, stored.size)
                await profiles.set_avatar(conn, user.id, m["id"])
    except asyncpg.UniqueViolationError:
        if stored:
            await media_service.cleanup(storage, [stored])
        raise FormError({"username": "That username is taken."}, 409)
    except BaseException:
        if stored:
            await media_service.cleanup(storage, [stored])
        raise
    await media_service.cleanup(storage, old_keys)
    await accounts.invalidate(user.id)
