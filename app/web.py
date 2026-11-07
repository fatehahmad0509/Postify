"""Request context, CSRF enforcement, auth dependencies and response helpers."""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import quote

from fastapi import Depends, Request
from starlette.datastructures import FormData
from starlette.responses import HTMLResponse, RedirectResponse, Response

from . import db
from .config import get_settings
from .errors import AppError, RedirectTo
from .security import accounts, csrf, sessions
from .security.accounts import Account
from .templating import NOTICES, env
from .util import safe_next

log = logging.getLogger("postify.web")


@dataclass
class Ctx:
    request: Request
    user: Account | None
    session: sessions.Session | None
    csrf_token: str
    set_anon_cookie: str | None = None
    form: FormData | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def storage(self):
        return self.request.app.state.storage

    @property
    def email(self):
        return self.request.app.state.email_sender


async def get_ctx(request: Request) -> Ctx:
    s = get_settings()
    session = await sessions.get_session(request.cookies.get(s.session_cookie))
    user = None
    if session:
        user = await accounts.get_account(session.user_id)
        if user is None or user.status != "active":
            await sessions.revoke_hash(session.id_hash, session.user_id)
            session, user = None, None
    if session:
        token, set_cookie = session.csrf, None
    else:
        existing = request.cookies.get(s.anon_csrf_cookie_name)
        if csrf.valid_anon_token(existing, s.secret_key):
            token, set_cookie = existing, None
        else:
            token = csrf.new_anon_token(s.secret_key)
            set_cookie = token
    return Ctx(request, user, session, token, set_cookie)


async def post_ctx(request: Request, ctx: Ctx = Depends(get_ctx)) -> Ctx:
    """State-changing request: parse the form, then validate the CSRF token (constant-time)."""
    s = get_settings()
    form = await request.form()
    submitted = form.get("csrf_token")
    submitted = submitted if isinstance(submitted, str) else None
    if ctx.session:
        ok = csrf.tokens_match(submitted, ctx.session.csrf)
    else:
        cookie = request.cookies.get(s.anon_csrf_cookie_name)
        ok = csrf.valid_anon_token(cookie, s.secret_key) and csrf.tokens_match(submitted, cookie)
    if not ok:
        raise AppError(403, "Invalid or missing CSRF token. Reload the page and try again.")
    ctx.form = form
    return ctx


def _login_redirect(request: Request) -> RedirectTo:
    target = request.url.path + (("?" + request.url.query) if request.url.query else "")
    return RedirectTo("/login?next=" + quote(safe_next(target), safe=""))


async def user_ctx(ctx: Ctx = Depends(get_ctx)) -> Ctx:
    if not ctx.user:
        raise _login_redirect(ctx.request)
    return ctx


async def verified_ctx(ctx: Ctx = Depends(user_ctx)) -> Ctx:
    if not ctx.user.verified:
        raise AppError(403, "Verify your email address to use this feature.")
    return ctx


async def admin_ctx(ctx: Ctx = Depends(user_ctx)) -> Ctx:
    # Authorisation is re-checked against PostgreSQL, never against cached or client-visible state.
    async with db.connection() as conn:
        row = await conn.fetchrow("SELECT role, status FROM users WHERE id = $1", ctx.user.id)
    if not row or row["role"] != "admin" or row["status"] != "active":
        raise AppError(403, "Administrator access required.")
    return ctx


async def user_post_ctx(ctx: Ctx = Depends(post_ctx)) -> Ctx:
    if not ctx.user:
        raise AppError(401, "Please log in to continue.")
    return ctx


async def verified_post_ctx(ctx: Ctx = Depends(user_post_ctx)) -> Ctx:
    if not ctx.user.verified:
        raise AppError(403, "Verify your email address to use this feature.")
    return ctx


async def admin_post_ctx(ctx: Ctx = Depends(user_post_ctx)) -> Ctx:
    async with db.connection() as conn:
        row = await conn.fetchrow("SELECT role, status FROM users WHERE id = $1", ctx.user.id)
    if not row or row["role"] != "admin" or row["status"] != "active":
        raise AppError(403, "Administrator access required.")
    return ctx


def _apply_anon_cookie(ctx: Ctx | None, resp: Response) -> None:
    if ctx and ctx.set_anon_cookie:
        s = get_settings()
        resp.set_cookie(s.anon_csrf_cookie_name, ctx.set_anon_cookie, max_age=4 * 3600, httponly=True,
                        secure=s.secure_cookies, samesite="lax", path="/")


def render(ctx: Ctx | None, template: str, status: int = 200, **kw: Any) -> HTMLResponse:
    notice = None
    if ctx is not None:
        notice = NOTICES.get(ctx.request.query_params.get("notice", ""))
    html = env.get_template(template).render(
        user=ctx.user if ctx else None, csrf_token=ctx.csrf_token if ctx else "", notice=notice, **kw)
    resp = HTMLResponse(html, status_code=status)
    _apply_anon_cookie(ctx, resp)
    return resp


def fragment(template: str, **kw: Any) -> HTMLResponse:
    return HTMLResponse(env.get_template(template).render(**kw))


def redirect(location: str, notice: str | None = None) -> RedirectResponse:
    if notice:
        location += ("&" if "?" in location else "?") + "notice=" + notice
    return RedirectResponse(location, status_code=303)


def set_session_cookie(resp: Response, token: str) -> None:
    s = get_settings()
    resp.set_cookie(s.session_cookie, token, max_age=s.session_ttl_seconds, httponly=True, secure=s.secure_cookies,
                    samesite="lax", path="/")


def clear_session_cookie(resp: Response) -> None:
    s = get_settings()
    resp.delete_cookie(s.session_cookie, path="/", secure=s.secure_cookies, httponly=True, samesite="lax")


def is_htmx(request: Request) -> bool:
    return request.headers.get("hx-request") == "true"
