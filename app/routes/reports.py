from __future__ import annotations

from fastapi import APIRouter, Depends

from .. import web
from ..config import get_settings
from ..errors import AppError, FormError, NotFound
from ..security import rate_limit
from ..services import forms, report_service
from ..web import Ctx

router = APIRouter()
KINDS = ("post", "comment", "user")


@router.get("/report/{kind}/{ident}")
async def report_form(kind: str, ident: str, ctx: Ctx = Depends(web.verified_ctx)):
    if kind not in KINDS:
        raise NotFound()
    target = await report_service.target_preview(ctx.user, kind, ident)
    return web.render(ctx, "pages/report.html", target=target, kind=kind, ident=ident, errors={}, values={}, categories=forms.REPORT_CATEGORIES)


@router.post("/report/{kind}/{ident}")
async def submit_report(kind: str, ident: str, ctx: Ctx = Depends(web.verified_post_ctx)):
    if kind not in KINDS:
        raise NotFound()
    s = get_settings()
    if not await rate_limit.allow(f"report:{ctx.user.id}", s.rl_report, s.rl_report_window):
        raise AppError(429, "You are submitting reports too quickly.")
    try:
        await report_service.submit(ctx.user, kind, ident, ctx.form)
    except FormError as e:
        target = await report_service.target_preview(ctx.user, kind, ident)
        return web.render(ctx, "pages/report.html", e.status, target=target, kind=kind, ident=ident, errors=e.errors,
                          values={"category": forms.text(ctx.form, "category"), "explanation": forms.text(ctx.form, "explanation")},
                          categories=forms.REPORT_CATEGORIES)
    return web.redirect("/", "reported")
