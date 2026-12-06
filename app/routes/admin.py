"""Admin console. Every route depends on admin_ctx / admin_post_ctx (role re-checked in PostgreSQL)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Path, Query

from .. import db, web
from ..errors import FormError, NotFound
from ..repositories import admin as admin_repo
from ..services import admin_service
from ..util import client_ip
from ..web import Ctx

router = APIRouter(prefix="/admin")
PAGE = admin_repo.PAGE


def _paged(rows, page):
    return rows[:PAGE], len(rows) > PAGE, page


@router.get("")
async def dashboard(ctx: Ctx = Depends(web.admin_ctx)):
    async with db.connection() as conn:
        stats = await admin_repo.stats(conn)
    return web.render(ctx, "pages/admin_dashboard.html", stats=stats)


@router.get("/users")
async def users(page: int = Query(0, ge=0, le=100_000), ctx: Ctx = Depends(web.admin_ctx)):
    page = max(page, 0)
    async with db.connection() as conn:
        rows, more, _ = _paged(await admin_repo.list_users(conn, page), page)
    return web.render(ctx, "pages/admin_users.html", rows=rows, more=more, page=page)


@router.get("/reports")
async def reports(status: str = "open", page: int = Query(0, ge=0, le=100_000), ctx: Ctx = Depends(web.admin_ctx)):
    page = max(page, 0)
    flt = status if status in ("open", "reviewing", "actioned", "dismissed") else None
    async with db.connection() as conn:
        rows, more, _ = _paged(await admin_repo.list_reports(conn, flt, page), page)
    return web.render(ctx, "pages/admin_reports.html", rows=rows, more=more, page=page, status_filter=flt or "all")


@router.get("/reports/{report_id}")
async def report_detail(report_id: int = Path(ge=1, le=2**63 - 1), ctx: Ctx = Depends(web.admin_ctx)):
    async with db.connection() as conn:
        r = await admin_repo.get_report(conn, report_id)
    if not r:
        raise NotFound("Report not found")
    return web.render(ctx, "pages/admin_report.html", r=r)


@router.post("/reports/{report_id}/resolve")
async def resolve_report(report_id: int = Path(ge=1, le=2**63 - 1), ctx: Ctx = Depends(web.admin_post_ctx)):
    await admin_service.resolve_report(ctx.user, report_id, ctx.form, client_ip(ctx.request))
    return web.redirect(f"/admin/reports/{report_id}", "done")


@router.post("/posts/{public_id}/remove")
async def remove_post(public_id: str, ctx: Ctx = Depends(web.admin_post_ctx)):
    await admin_service.remove_post(ctx.user, public_id, ctx.form, client_ip(ctx.request), ctx.storage)
    return web.redirect("/admin/reports", "done")


@router.post("/comments/{public_id}/remove")
async def remove_comment(public_id: str, ctx: Ctx = Depends(web.admin_post_ctx)):
    await admin_service.remove_comment(ctx.user, public_id, ctx.form, client_ip(ctx.request), ctx.storage)
    return web.redirect("/admin/reports", "done")


@router.post("/users/{user_id}/suspend")
async def suspend(user_id: int = Path(ge=1, le=2**63 - 1), ctx: Ctx = Depends(web.admin_post_ctx)):
    await admin_service.suspend_user(ctx.user, user_id, ctx.form, client_ip(ctx.request))
    return web.redirect("/admin/users", "done")


@router.post("/users/{user_id}/restore")
async def restore(user_id: int = Path(ge=1, le=2**63 - 1), ctx: Ctx = Depends(web.admin_post_ctx)):
    await admin_service.restore_user(ctx.user, user_id, ctx.form, client_ip(ctx.request))
    return web.redirect("/admin/users", "done")


@router.get("/audit")
async def audit(page: int = Query(0, ge=0, le=100_000), ctx: Ctx = Depends(web.admin_ctx)):
    page = max(page, 0)
    async with db.connection() as conn:
        rows, more, _ = _paged(await admin_repo.list_audit(conn, page), page)
    return web.render(ctx, "pages/admin_audit.html", rows=rows, more=more, page=page)
