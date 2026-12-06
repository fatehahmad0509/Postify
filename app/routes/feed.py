"""Homepage feed: randomized ordering snapshotted per feed session, paginated 20 at a time."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from .. import web
from ..config import get_settings
from ..errors import AppError, NotFound
from ..security import rate_limit
from ..services import feed_service
from ..util import client_ip
from ..web import Ctx

router = APIRouter()


@router.get("/")
async def home(ctx: Ctx = Depends(web.get_ctx)):
    s = get_settings()
    key = f"feedstart:{ctx.user.id if ctx.user else client_ip(ctx.request)}"
    if not await rate_limit.allow(key, 120, 600):
        raise AppError(429, "Too many feed refreshes. Please slow down.")
    feed_id, _total = await feed_service.start(ctx.user)
    rows, media, next_after = await feed_service.page(ctx.user, str(feed_id), 0)
    return web.render(ctx, "pages/home.html", posts=rows, media=media, feed_id=str(feed_id), next_after=next_after, page_size=s.feed_page_size)


@router.get("/feed")
async def feed_page(s: str = "", after: int = Query(0, ge=0, le=2**31 - 1), fragment: int = 0, ctx: Ctx = Depends(web.get_ctx)):
    try:
        rows, media, next_after = await feed_service.page(ctx.user, s, after)
    except NotFound:
        return web.redirect("/")  # expired or unknown feed session => start a new one
    if fragment or web.is_htmx(ctx.request):
        return web.fragment("fragments/feed_items.html", posts=rows, media=media, feed_id=s, next_after=next_after, csrf_token=ctx.csrf_token, user=ctx.user)
    return web.render(ctx, "pages/home.html", posts=rows, media=media, feed_id=s, next_after=next_after, continued=True)


@router.post("/feed/refresh")
async def refresh(ctx: Ctx = Depends(web.post_ctx)):
    return web.redirect("/")
