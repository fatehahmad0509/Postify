from __future__ import annotations

import asyncpg

from .. import db
from ..errors import FormError, NotFound
from ..repositories import profiles, reports, users
from ..security.accounts import Account
from . import forms, post_service, visibility


async def target_preview(user: Account, kind: str, ident: str) -> dict:
    """Resolve a reportable target the reporter is allowed to see. Returns {type, label, excerpt, ids}."""
    async with db.connection() as conn:
        if kind == "post":
            p = await post_service.load_viewable_post(conn, user, ident)
            if p["author_id"] == user.id:
                raise FormError({"target": "You cannot report your own content."}, 400)
            return {"type": "post", "label": f"post by @{p['author_username']}", "excerpt": p["body"], "post_id": p["id"]}
        if kind == "comment":
            c, _ = await post_service.load_viewable_comment(conn, user, ident)
            if c["author_id"] == user.id:
                raise FormError({"target": "You cannot report your own content."}, 400)
            return {"type": "comment", "label": f"comment by @{c['author_username']}", "excerpt": c["body"], "comment_id": c["id"]}
        if kind == "user":
            prof = await profiles.get_by_username(conn, ident)
            if not prof or not visibility.can_view(user, owner_id=prof["user_id"], owner_status=prof["status"],
                                                   item_visibility="public", profile_visibility=prof["visibility"]):
                raise NotFound("User not found")
            if prof["user_id"] == user.id:
                raise FormError({"target": "You cannot report yourself."}, 400)
            return {"type": "user", "label": f"account @{prof['username']}", "excerpt": prof["bio"], "user_id": prof["user_id"]}
    raise NotFound()


async def submit(user: Account, kind: str, ident: str, form) -> None:
    category = forms.text(form, "category")
    explanation = forms.text(form, "explanation")
    errors: dict[str, str] = {}
    if category not in forms.REPORT_CATEGORIES:
        errors["category"] = "Choose a category."
    if len(explanation) > 1000:
        errors["explanation"] = "Explanation must be at most 1000 characters."
    forms.raise_if(errors)
    t = await target_preview(user, kind, ident)
    try:
        async with db.transaction() as conn:
            await reports.create(conn, user.id, t["type"], t.get("post_id"), t.get("comment_id"), t.get("user_id"),
                                 t["excerpt"], category, explanation)
    except asyncpg.UniqueViolationError:
        raise FormError({"target": "You already have an open report for this item."}, 409)
