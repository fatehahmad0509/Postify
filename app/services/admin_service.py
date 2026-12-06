"""Admin actions. Every mutation writes an audit row in the same transaction."""
from __future__ import annotations

from .. import db
from ..errors import AppError, FormError, NotFound
from ..repositories import admin as admin_repo
from ..repositories import media as media_repo
from ..repositories import audit, comments, posts, users
from ..security import accounts, sessions
from ..security.accounts import Account
from ..storage.base import Storage
from . import forms, media_service


def _reason(form, required: bool = True) -> str:
    reason = forms.text(form, "reason")
    if required and not reason:
        raise FormError({"reason": "A reason is required."})
    if len(reason) > 500:
        raise FormError({"reason": "Reason must be at most 500 characters."})
    return reason


async def remove_post(admin: Account, public_id: str, form, ip: str, storage: Storage) -> None:
    """Moderation deletes the post for real. Its reports keep their text snapshot (post_id becomes NULL), and the
    audit row records who deleted what and why; body, media, comments and likes are gone."""
    reason = _reason(form)
    report_id = forms.text(form, "report_id")
    async with db.transaction() as conn:
        p = await posts.get_by_public_id(conn, public_id)
        if not p:
            raise NotFound("Post not found")
        # Reports are matched by post_id, so they are resolved before the delete sets it to NULL.
        await admin_repo.resolve_reports_for(conn, "post", p["id"], admin.id, f"Post deleted: {reason}")
        await audit.log(conn, admin.id, "post.remove", "post", public_id, f"author={p['author_username']}; reason={reason}; report={report_id}", ip)
        keys = await media_repo.keys_for_post_tree(conn, p["id"])
        await posts.delete_by_id(conn, p["id"])
    await media_service.cleanup(storage, keys)


async def remove_comment(admin: Account, public_id: str, form, ip: str, storage: Storage) -> None:
    """Hard delete, like remove_post: reports keep their text snapshot, the audit row records who and why."""
    reason = _reason(form)
    async with db.transaction() as conn:
        c = await comments.get_by_public_id(conn, public_id)
        if not c:
            raise NotFound("Comment not found")
        # Reports are matched by comment_id, so they are resolved before the delete sets it to NULL.
        await admin_repo.resolve_reports_for(conn, "comment", c["id"], admin.id, f"Comment deleted: {reason}")
        await audit.log(conn, admin.id, "comment.remove", "comment", public_id, f"author={c['author_username']}; reason={reason}", ip)
        keys = await media_repo.keys_for_comment(conn, c["id"])
        await comments.delete_by_id(conn, c["id"])
    await media_service.cleanup(storage, keys)


async def suspend_user(admin: Account, user_id: int, form, ip: str) -> None:
    reason = _reason(form)
    async with db.transaction() as conn:
        u = await admin_repo.get_user(conn, user_id)
        if not u:
            raise NotFound("User not found")
        if u["id"] == admin.id:
            raise AppError(400, "You cannot suspend yourself.")
        if u["role"] == "admin":
            raise AppError(400, "Administrators cannot be suspended.")
        await users.set_status(conn, user_id, "suspended")
        await admin_repo.resolve_reports_for(conn, "user", user_id, admin.id, f"User suspended: {reason}")
        await audit.log(conn, admin.id, "user.suspend", "user", user_id, f"username={u['username']}; reason={reason}", ip)
    await sessions.revoke_all_for_user(user_id)  # privilege change => kill sessions
    await accounts.invalidate(user_id)


async def restore_user(admin: Account, user_id: int, form, ip: str) -> None:
    reason = _reason(form, required=False)
    async with db.transaction() as conn:
        u = await admin_repo.get_user(conn, user_id)
        if not u:
            raise NotFound("User not found")
        await users.set_status(conn, user_id, "active")
        await audit.log(conn, admin.id, "user.restore", "user", user_id, f"username={u['username']}; reason={reason}", ip)
    await accounts.invalidate(user_id)


async def resolve_report(admin: Account, report_id: int, form, ip: str) -> None:
    status = forms.text(form, "status")
    if status not in ("reviewing", "actioned", "dismissed"):
        raise FormError({"status": "Invalid status."})
    note = _reason(form, required=False)
    async with db.transaction() as conn:
        if not await admin_repo.set_report_status(conn, report_id, status, admin.id, note):
            raise NotFound("Report not found")
        await audit.log(conn, admin.id, "report." + status, "report", report_id, note, ip)
