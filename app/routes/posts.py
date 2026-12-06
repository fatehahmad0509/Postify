"""Posts, comments and likes. Requests are form-urlencoded or multipart; responses HTML / redirects / HTML fragments."""
from __future__ import annotations

from fastapi import APIRouter, Depends

from .. import web
from ..config import get_settings
from ..errors import AppError, FormError
from ..security import rate_limit
from ..services import forms, like_service, media_service, post_service
from ..web import Ctx

router = APIRouter()


async def _write_limit(ctx: Ctx) -> None:
    s = get_settings()
    if not await rate_limit.allow(f"write:{ctx.user.id}", s.rl_write, s.rl_write_window):
        raise AppError(429, "You are posting too quickly. Please wait a moment.")


@router.get("/posts/new")
async def new_post_form(ctx: Ctx = Depends(web.verified_ctx)):
    return web.render(ctx, "pages/post_form.html", post=None, media=[], errors={}, values={"visibility": "public"})


@router.post("/posts/new")
async def new_post(ctx: Ctx = Depends(web.verified_post_ctx)):
    await _write_limit(ctx)
    f = ctx.form
    try:
        pid = await post_service.create_post(ctx.user, f, media_service.real_uploads(f.getlist("files")), ctx.storage)
    except FormError as e:
        return web.render(ctx, "pages/post_form.html", e.status, post=None, media=[], errors=e.errors,
                          values={"body": forms.text(f, "body"), "visibility": forms.text(f, "visibility") or "public"})
    return web.redirect(f"/p/{pid}", "post_created")


def _render_post(ctx: Ctx, page, status: int = 200, errors=None, comment_values=None):
    post, media, comments, cmedia, liked, older, upto = page
    return web.render(ctx, "pages/post.html", status, post=post, media=media, comments=comments, cmedia=cmedia, liked=liked,
                      older_cursor=older, upto=upto, errors=errors or {}, comment_values=comment_values or {})


@router.get("/p/{public_id}")
async def view_post(public_id: str, upto: str | None = None, c: str | None = None, ctx: Ctx = Depends(web.get_ctx)):
    return _render_post(ctx, await post_service.get_post_page(ctx.user, public_id, upto=upto, focus=c))


@router.get("/p/{public_id}/edit")
async def edit_post_form(public_id: str, ctx: Ctx = Depends(web.user_ctx)):
    post, media = await post_service.get_post_for_edit(ctx.user, public_id)
    return web.render(ctx, "pages/post_form.html", post=post, media=media, errors={}, values={"body": post["body"], "visibility": post["visibility"]})


@router.post("/p/{public_id}/edit")
async def edit_post(public_id: str, ctx: Ctx = Depends(web.user_post_ctx)):
    f = ctx.form
    try:
        await post_service.edit_post(ctx.user, public_id, f, ctx.storage)
    except FormError as e:
        post, media = await post_service.get_post_for_edit(ctx.user, public_id)
        return web.render(ctx, "pages/post_form.html", e.status, post=post, media=media, errors=e.errors,
                          values={"body": forms.text(f, "body"), "visibility": forms.text(f, "visibility")})
    return web.redirect(f"/p/{public_id}", "post_updated")


@router.post("/p/{public_id}/delete")
async def delete_post(public_id: str, ctx: Ctx = Depends(web.user_post_ctx)):
    await post_service.delete_post(ctx.user, public_id, ctx.storage)
    return web.redirect(f"/u/{ctx.user.username}", "post_deleted")


@router.post("/p/{public_id}/comments")
async def add_comment(public_id: str, ctx: Ctx = Depends(web.verified_post_ctx)):
    await _write_limit(ctx)
    f = ctx.form
    try:
        pid, cid = await post_service.create_comment(ctx.user, public_id, f, media_service.real_uploads(f.getlist("files")), ctx.storage)
    except FormError as e:
        return _render_post(ctx, await post_service.get_post_page(ctx.user, public_id), e.status, e.errors,
                            {"body": forms.text(f, "body")})
    return web.redirect(f"/p/{pid}#c-{cid}")


@router.get("/c/{public_id}/edit")
async def edit_comment_form(public_id: str, ctx: Ctx = Depends(web.user_ctx)):
    c, media = await post_service.get_comment_for_edit(ctx.user, public_id)
    return web.render(ctx, "pages/comment_edit.html", c=c, media=media, errors={}, values={"body": c["body"]})


@router.post("/c/{public_id}/edit")
async def edit_comment(public_id: str, ctx: Ctx = Depends(web.user_post_ctx)):
    f = ctx.form
    try:
        post_pid = await post_service.edit_comment(ctx.user, public_id, f)
    except FormError as e:
        c, media = await post_service.get_comment_for_edit(ctx.user, public_id)
        return web.render(ctx, "pages/comment_edit.html", e.status, c=c, media=media, errors=e.errors, values={"body": forms.text(f, "body")})
    return web.redirect(f"/p/{post_pid}?c={public_id}#c-{public_id}")


@router.post("/c/{public_id}/delete")
async def delete_comment(public_id: str, ctx: Ctx = Depends(web.user_post_ctx)):
    post_pid = await post_service.delete_comment(ctx.user, public_id, ctx.storage)
    return web.redirect(f"/p/{post_pid}", "comment_deleted")


def _like_response(ctx: Ctx, kind: str, ident: str, count: int, liked: bool, post_pid: str):
    if web.is_htmx(ctx.request):
        return web.fragment("fragments/like_button.html", kind=kind, ident=ident, count=count, liked=liked, csrf_token=ctx.csrf_token)
    anchor = f"?c={ident}#c-{ident}" if kind == "c" else ""
    return web.redirect(f"/p/{post_pid}{anchor}")


@router.post("/p/{public_id}/like")
async def like_post(public_id: str, ctx: Ctx = Depends(web.verified_post_ctx)):
    count, liked, pid = await like_service.like_post(ctx.user, public_id, True)
    return _like_response(ctx, "p", public_id, count, liked, pid)


@router.post("/p/{public_id}/unlike")
async def unlike_post(public_id: str, ctx: Ctx = Depends(web.verified_post_ctx)):
    count, liked, pid = await like_service.like_post(ctx.user, public_id, False)
    return _like_response(ctx, "p", public_id, count, False, pid)


@router.post("/c/{public_id}/like")
async def like_comment(public_id: str, ctx: Ctx = Depends(web.verified_post_ctx)):
    count, liked, pid = await like_service.like_comment(ctx.user, public_id, True)
    return _like_response(ctx, "c", public_id, count, True, pid)


@router.post("/c/{public_id}/unlike")
async def unlike_comment(public_id: str, ctx: Ctx = Depends(web.verified_post_ctx)):
    count, liked, pid = await like_service.like_comment(ctx.user, public_id, False)
    return _like_response(ctx, "c", public_id, count, False, pid)
