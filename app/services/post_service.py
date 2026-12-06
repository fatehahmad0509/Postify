"""Posts and comments: CRUD with ownership + visibility enforcement."""
from __future__ import annotations

import re

from .. import db
from ..config import get_settings
from ..errors import FormError, Forbidden, NotFound
from ..repositories import comments as comments_repo
from ..repositories import likes as likes_repo
from ..repositories import media as media_repo
from ..repositories import posts as posts_repo
from ..security.accounts import Account
from ..storage.base import Storage
from ..util import new_public_id
from . import forms, media_service, visibility

BODY_MAX = 5000
COMMENT_MAX = 2000
COMMENTS_PAGE = 50
_CURSOR_RE = re.compile(r"[A-Za-z0-9_-]{1,32}")  # comment public ids (util.new_public_id)


def post_visible(viewer: Account | None, post) -> bool:
    return visibility.can_view(
        viewer, owner_id=post["author_id"], owner_status=post["author_status"], item_visibility=post["visibility"],
        profile_visibility=post["author_profile_visibility"])


async def load_viewable_post(conn, viewer: Account | None, public_id: str):
    post = await posts_repo.get_by_public_id(conn, public_id)
    if not post or not post_visible(viewer, post):
        raise NotFound("Post not found")
    return post


async def load_viewable_comment(conn, viewer: Account | None, public_id: str):
    c = await comments_repo.get_by_public_id(conn, public_id)
    if not c:
        raise NotFound("Comment not found")
    post = await posts_repo.get_by_id(conn, c["post_id"])
    if not post_visible(viewer, post) or (c["author_status"] != "active" and not (viewer and viewer.is_admin)):
        raise NotFound("Comment not found")
    return c, post


async def _store_all(uploads, storage: Storage, owner_id: int, images_only: bool = False):
    stored = []
    try:
        for up in uploads:
            stored.append(await media_service.process_and_store(up, storage, "files", images_only, owner_id=owner_id))
    except BaseException:
        await media_service.cleanup(storage, stored)
        raise
    return stored


async def create_post(user: Account, form, uploads, storage: Storage) -> str:
    body = forms.text(form, "body")
    vis = forms.text(form, "visibility") or "public"
    errors: dict[str, str] = {}
    forms.validate_visibility(vis, errors)
    if len(body) > BODY_MAX:
        errors["body"] = f"Post is too long (max {BODY_MAX} characters)."
    if len(uploads) > get_settings().max_post_media:
        errors["files"] = f"At most {get_settings().max_post_media} files per post."
    if not body and not uploads:
        errors["body"] = "Write something or attach an image."
    forms.raise_if(errors)
    stored = await _store_all(uploads, storage, user.id)
    public_id = new_public_id()
    try:
        async with db.transaction() as conn:
            post = await posts_repo.create(conn, public_id, user.id, body, vis)
            for i, s in enumerate(stored):
                await media_repo.create(conn, user.id, s.key, s.filename, s.mime, s.kind, s.size, post_id=post["id"], position=i)
    except BaseException:
        await media_service.cleanup(storage, stored)
        raise
    return public_id


async def _known_cursor(conn, post_id: int, cursor: str | None) -> str | None:
    if cursor is None or not _CURSOR_RE.fullmatch(cursor) or not await comments_repo.cursor_exists(conn, post_id, cursor):
        return None  # unknown / deleted / foreign cursor: fall back to the newest comments instead of an empty page
    return cursor


async def get_post_page(viewer: Account | None, public_id: str, upto: str | None = None, focus: str | None = None):
    """Shows the newest COMMENTS_PAGE comments (oldest at the top). `upto` pages back through older ones: the page
    ends at that comment. `focus` (used after liking/editing a comment) picks the page that contains that comment.
    Returns (post, media, comments, media_by_comment, liked, older_cursor, upto_used)."""
    async with db.connection() as conn:
        post = await load_viewable_post(conn, viewer, public_id)
        media = await media_repo.for_post(conn, post["id"])
        upto = await _known_cursor(conn, post["id"], upto)
        focus = await _known_cursor(conn, post["id"], focus)
        if upto is None and focus is not None                 and await comments_repo.newer_count(conn, post["id"], focus, COMMENTS_PAGE) >= COMMENTS_PAGE:
            upto = focus  # not on the newest page: show the older page that ends at it
        rows = await comments_repo.list_for_post(conn, post["id"], viewer.id if viewer else None, COMMENTS_PAGE + 1, upto)
        older_cursor = rows[COMMENTS_PAGE]["public_id"] if len(rows) > COMMENTS_PAGE else None
        comments = list(reversed(rows[:COMMENTS_PAGE]))
        cmedia = await media_repo.for_comments(conn, [c["id"] for c in comments]) if comments else []
        liked = await likes_repo.post_liked(conn, viewer.id if viewer else None, post["id"])
    by_comment: dict[int, list] = {}
    for m in cmedia:
        by_comment.setdefault(m["comment_id"], []).append(m)
    return post, media, comments, by_comment, liked, older_cursor, upto


async def get_post_for_edit(user: Account, public_id: str):
    async with db.connection() as conn:
        post = await posts_repo.get_by_public_id(conn, public_id)
        if not post or (post["author_id"] != user.id and not _hidden_ok(user, post)):
            raise NotFound("Post not found")
        if post["author_id"] != user.id:
            raise Forbidden("Only the author can edit this post")
        media = await media_repo.for_post(conn, post["id"])
    return post, media


def _hidden_ok(user: Account, post) -> bool:
    return post_visible(user, post)


async def edit_post(user: Account, public_id: str, form, storage: Storage) -> None:
    body = forms.text(form, "body")
    vis = forms.text(form, "visibility") or "public"
    remove_ids = {int(x) for x in form.getlist("remove_media") if isinstance(x, str) and x.isdigit()}
    errors: dict[str, str] = {}
    forms.validate_visibility(vis, errors)
    if len(body) > BODY_MAX:
        errors["body"] = f"Post is too long (max {BODY_MAX} characters)."
    forms.raise_if(errors)
    removed_keys: list[str] = []
    async with db.transaction() as conn:
        post = await posts_repo.get_by_public_id(conn, public_id)
        if not post:
            raise NotFound("Post not found")
        if post["author_id"] != user.id:
            if not post_visible(user, post):
                raise NotFound("Post not found")
            raise Forbidden("Only the author can edit this post")
        media = await media_repo.for_post(conn, post["id"])
        gone = [m for m in media if m["id"] in remove_ids]  # only media that belong to this post
        if not body and len(gone) == len(media):
            raise FormError({"body": "A post needs text or at least one attachment."})
        await posts_repo.update(conn, public_id, user.id, body, vis)
        if gone:
            await media_repo.delete_ids(conn, [m["id"] for m in gone])
            removed_keys = [m["storage_key"] for m in gone]
    await media_service.cleanup(storage, removed_keys)


async def delete_post(user: Account, public_id: str, storage: Storage) -> None:
    async with db.transaction() as conn:
        post = await posts_repo.get_by_public_id(conn, public_id)
        if not post:
            raise NotFound("Post not found")
        if post["author_id"] != user.id:
            if not post_visible(user, post):
                raise NotFound("Post not found")
            raise Forbidden("Only the author can delete this post")
        keys = await media_repo.keys_for_post_tree(conn, post["id"])
        await posts_repo.delete(conn, public_id, user.id)
    await media_service.cleanup(storage, keys)


# ---- comments ----
async def create_comment(user: Account, post_public_id: str, form, uploads, storage: Storage) -> tuple[str, str]:
    body = forms.text(form, "body")
    errors: dict[str, str] = {}
    if len(body) > COMMENT_MAX:
        errors["body"] = f"Comment is too long (max {COMMENT_MAX} characters)."
    if len(uploads) > 1:
        errors["files"] = "At most one attachment per comment."
    if not body and not uploads:
        errors["body"] = "Write a comment or attach a file."
    forms.raise_if(errors)
    async with db.connection() as conn:
        post = await load_viewable_post(conn, user, post_public_id)
    stored = await _store_all(uploads, storage, user.id)
    cid = new_public_id()
    try:
        async with db.transaction() as conn:
            c = await comments_repo.create(conn, cid, post["id"], user.id, body)
            for i, s in enumerate(stored):
                await media_repo.create(conn, user.id, s.key, s.filename, s.mime, s.kind, s.size, comment_id=c["id"], position=i)
    except BaseException:
        await media_service.cleanup(storage, stored)
        raise
    return post_public_id, cid


async def get_comment_for_edit(user: Account, public_id: str):
    async with db.connection() as conn:
        c, _post = await load_viewable_comment(conn, user, public_id)
        if c["author_id"] != user.id:
            raise Forbidden("Only the author can edit this comment")
        media = await media_repo.for_comments(conn, [c["id"]])
    return c, media


async def edit_comment(user: Account, public_id: str, form) -> str:
    body = forms.text(form, "body")
    if len(body) > COMMENT_MAX:
        raise FormError({"body": f"Comment is too long (max {COMMENT_MAX} characters)."})
    async with db.transaction() as conn:
        c, _post = await load_viewable_comment(conn, user, public_id)
        if c["author_id"] != user.id:
            raise Forbidden("Only the author can edit this comment")
        has_media = await conn.fetchval("SELECT EXISTS (SELECT 1 FROM media WHERE comment_id=$1)", c["id"])
        if not body and not has_media:
            raise FormError({"body": "A comment needs text or an attachment."})
        await comments_repo.update(conn, public_id, user.id, body)
    return c["post_public_id"]


async def delete_comment(user: Account, public_id: str, storage: Storage) -> str:
    async with db.transaction() as conn:
        c, _post = await load_viewable_comment(conn, user, public_id)
        if c["author_id"] != user.id:
            raise Forbidden("Only the author can delete this comment")
        keys = await media_repo.keys_for_comment(conn, c["id"])
        await comments_repo.delete(conn, public_id, user.id)
    await media_service.cleanup(storage, keys)
    return c["post_public_id"]
