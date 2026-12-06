from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, Query

from .. import web
from ..config import get_settings
from ..errors import AppError, FormError
from ..security import rate_limit
from ..services import auth_service, email_service, forms, media_service, profile_service
from ..util import client_ip
from ..web import Ctx

router = APIRouter()


@router.get("/u/{username}")
async def profile(username: str, page: int = Query(0, ge=0, le=100_000), ctx: Ctx = Depends(web.get_ctx)):
    prof, posts, has_more, media = await profile_service.view_profile(ctx.user, username, max(page, 0))
    return web.render(ctx, "pages/profile.html", prof=prof, posts=posts, media=media, has_more=has_more, page=max(page, 0),
                      is_owner=bool(ctx.user and ctx.user.id == prof["user_id"]))


async def _settings_page(ctx: Ctx, status: int = 200, errors: dict | None = None, which: str = ""):
    prof = await profile_service.get_own_profile(ctx.user.id)
    return web.render(ctx, "pages/settings.html", status, prof=prof, errors=errors or {}, which=which)


@router.get("/settings")
async def settings_page(ctx: Ctx = Depends(web.user_ctx)):
    return await _settings_page(ctx)


@router.post("/settings/profile")
async def settings_profile(ctx: Ctx = Depends(web.user_post_ctx)):
    s = get_settings()
    if not await rate_limit.allow(f"profile:{ctx.user.id}", s.rl_profile, s.rl_profile_window):
        raise AppError(429, "Too many profile updates. Please wait and try again.")
    f = ctx.form
    uploads = media_service.real_uploads(f.getlist("avatar"))
    try:
        if len(uploads) > 1:
            raise FormError({"avatar": "Upload a single image."})
        await profile_service.update_profile(ctx.user, f, uploads[0] if uploads else None, bool(f.get("remove_avatar")), ctx.storage)
    except FormError as e:
        return await _settings_page(ctx, e.status, e.errors, "profile")
    return web.redirect("/settings", "profile_saved")


@router.post("/settings/password")
async def settings_password(background: BackgroundTasks, ctx: Ctx = Depends(web.user_post_ctx)):
    s = get_settings()
    # Each attempt is a guess at the current password: without a limit, a stolen session could brute-force it.
    if not await rate_limit.allow(f"pwchange:{ctx.user.id}", s.rl_login_ident, s.rl_login_window):
        raise AppError(429, "Too many attempts. Please wait and try again.")
    f = ctx.form
    try:
        token, email, username = await auth_service.change_password(
            ctx.user.id, forms.raw(f, "current_password"), forms.raw(f, "new_password"), forms.raw(f, "new_password_confirm"),
            client_ip(ctx.request), ctx.request.headers.get("user-agent", ""))
    except FormError as e:
        return await _settings_page(ctx, e.status, e.errors, "password")
    background.add_task(email_service.safe_send, ctx.email, email_service.password_changed_email(email, username))
    resp = web.redirect("/settings", "password_changed")
    web.set_session_cookie(resp, token)
    return resp


@router.post("/settings/email")
async def settings_email(background: BackgroundTasks, ctx: Ctx = Depends(web.user_post_ctx)):
    s = get_settings()
    f = ctx.form
    if not await rate_limit.allow(f"emailchange:{ctx.user.id}", 5, 3600):
        raise AppError(429, "Too many attempts. Please wait and try again.")
    new_email = forms.text(f, "new_email").lower()
    try:
        username, token = await auth_service.request_email_change(ctx.user.id, forms.raw(f, "email_password"), new_email)
    except FormError as e:
        return await _settings_page(ctx, e.status, e.errors, "email")
    background.add_task(email_service.safe_send, ctx.email, email_service.verification_email(s, new_email, username, token, change=True))
    return web.redirect("/settings", "email_pending")
