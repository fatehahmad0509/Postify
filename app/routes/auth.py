"""Authentication routes. Requests: application/x-www-form-urlencoded. Responses: HTML / 303 redirects."""
from __future__ import annotations

from fastapi import APIRouter, BackgroundTasks, Depends, Request

from .. import web
from ..config import get_settings
from ..errors import AppError, FormError
from ..security import rate_limit, sessions
from ..services import auth_service, email_service, forms
from ..util import client_ip, safe_next
from ..web import Ctx

router = APIRouter()


def _too_many() -> AppError:
    return AppError(429, "Too many attempts. Please wait a while and try again.")


@router.get("/register")
async def register_form(ctx: Ctx = Depends(web.get_ctx)):
    if ctx.user:
        return web.redirect("/")
    return web.render(ctx, "pages/register.html", values={}, errors={})


@router.post("/register")
async def register(background: BackgroundTasks, ctx: Ctx = Depends(web.post_ctx)):
    s = get_settings()
    if not await rate_limit.allow(f"register:{client_ip(ctx.request)}", s.rl_register_ip, s.rl_register_window):
        raise _too_many()
    f = ctx.form
    username, email = forms.text(f, "username"), forms.text(f, "email").lower()
    try:
        _uid, token = await auth_service.register(username, email, forms.raw(f, "password"), forms.raw(f, "password_confirm"))
    except FormError as e:
        return web.render(ctx, "pages/register.html", e.status, values={"username": username, "email": email}, errors=e.errors)
    background.add_task(email_service.safe_send, ctx.email, email_service.verification_email(s, email, username, token))
    return web.redirect("/check-email")


@router.get("/check-email")
async def check_email(ctx: Ctx = Depends(web.get_ctx)):
    return web.render(ctx, "pages/message.html", title="Check your email",
                      text="We sent you a verification link. It is valid for 24 hours and can be used once.")


@router.get("/verify-email")
async def verify_email_page(token: str = "", ctx: Ctx = Depends(web.get_ctx)):
    # GET never consumes the token (mail scanners/prefetchers); the POST below does.
    if not token or not await auth_service.peek_token("verify", token):
        raise AppError(400, "This verification link is invalid or has expired.")
    return web.render(ctx, "pages/verify_confirm.html", token=token)


@router.post("/verify-email")
async def verify_email(ctx: Ctx = Depends(web.post_ctx)):
    token = forms.raw(ctx.form, "token")
    uid, same_user = await auth_service.verify_email(token, ctx.user.id if ctx.user else None)
    if same_user and ctx.session:  # privilege change => rotate the session
        new = await sessions.create_session(uid, client_ip(ctx.request), ctx.request.headers.get("user-agent", ""))
        await sessions.revoke_hash(ctx.session.id_hash, uid)
        resp = web.redirect("/", "verified")
        web.set_session_cookie(resp, new)
        return resp
    return web.redirect("/login", "verified")


@router.get("/login")
async def login_form(next: str = "/", ctx: Ctx = Depends(web.get_ctx)):
    if ctx.user:
        return web.redirect(safe_next(next))
    return web.render(ctx, "pages/login.html", values={}, error=None, next=safe_next(next))


@router.post("/login")
async def login(ctx: Ctx = Depends(web.post_ctx)):
    s = get_settings()
    f = ctx.form
    ident, password, nxt = forms.text(f, "identifier"), forms.raw(f, "password"), safe_next(forms.text(f, "next"))
    ip = client_ip(ctx.request)
    ok_ip = await rate_limit.allow(f"login-ip:{ip}", s.rl_login_ip, s.rl_login_window)
    ok_id = await rate_limit.allow(f"login-id:{ident.lower()}", s.rl_login_ident, s.rl_login_window)
    if not (ok_ip and ok_id):
        raise _too_many()
    try:
        token, uid = await auth_service.login(ident, password, ip, ctx.request.headers.get("user-agent", ""))
    except auth_service.AuthFailed:
        return web.render(ctx, "pages/login.html", 401, values={"identifier": ident}, error="Invalid username/email or password.", next=nxt)
    except auth_service.AccountSuspended:
        return web.render(ctx, "pages/login.html", 403, values={"identifier": ident}, error="This account is suspended.", next=nxt)
    except sessions.SessionBackendUnavailable:
        raise AppError(503, "Login is temporarily unavailable. Please try again shortly.")
    if ctx.session:  # drop any pre-existing session of this browser
        await sessions.revoke_hash(ctx.session.id_hash, ctx.session.user_id)
    resp = web.redirect(nxt)
    web.set_session_cookie(resp, token)
    return resp


@router.post("/logout")
async def logout(ctx: Ctx = Depends(web.post_ctx)):
    if ctx.session:
        await sessions.revoke_hash(ctx.session.id_hash, ctx.session.user_id)
    resp = web.redirect("/login", "logged_out")
    web.clear_session_cookie(resp)
    return resp


@router.get("/forgot-password")
async def forgot_form(ctx: Ctx = Depends(web.get_ctx)):
    return web.render(ctx, "pages/forgot.html")


@router.post("/forgot-password")
async def forgot(background: BackgroundTasks, ctx: Ctx = Depends(web.post_ctx)):
    s = get_settings()
    email = forms.text(ctx.form, "email").lower()
    ok_ip = await rate_limit.allow(f"reset-ip:{client_ip(ctx.request)}", s.rl_reset_ip, s.rl_reset_window)
    ok_id = await rate_limit.allow(f"reset-id:{email}", s.rl_reset_ident, s.rl_reset_window)
    if not (ok_ip and ok_id):
        raise _too_many()
    found = await auth_service.request_password_reset(email) if email else None
    if found:
        to, username, token = found
        background.add_task(email_service.safe_send, ctx.email, email_service.reset_email(s, to, username, token))
    return web.redirect("/login", "reset_sent")  # identical outcome whether or not the account exists


@router.get("/reset-password")
async def reset_form(token: str = "", ctx: Ctx = Depends(web.get_ctx)):
    if not token or not await auth_service.peek_token("reset", token):
        raise AppError(400, "This reset link is invalid or has expired.")
    return web.render(ctx, "pages/reset.html", token=token, errors={})


@router.post("/reset-password")
async def reset(background: BackgroundTasks, ctx: Ctx = Depends(web.post_ctx)):
    f = ctx.form
    token = forms.raw(f, "token")
    try:
        to, username = await auth_service.reset_password(token, forms.raw(f, "password"), forms.raw(f, "password_confirm"))
    except FormError as e:
        return web.render(ctx, "pages/reset.html", e.status, token=token, errors=e.errors)
    background.add_task(email_service.safe_send, ctx.email, email_service.password_changed_email(to, username))
    return web.redirect("/login", "password_reset")


@router.post("/resend-verification")
async def resend(background: BackgroundTasks, ctx: Ctx = Depends(web.user_post_ctx)):
    s = get_settings()
    if not await rate_limit.allow(f"resend:{ctx.user.id}", s.rl_resend, 3600):
        raise _too_many()
    found = await auth_service.resend_verification(ctx.user.id)
    if found:
        to, username, token = found
        background.add_task(email_service.safe_send, ctx.email, email_service.verification_email(s, to, username, token))
    return web.redirect("/", "verification_sent")
