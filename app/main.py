"""Application factory: middleware, error handling, lifespan (startup validation)."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import PlainTextResponse, RedirectResponse, Response
from starlette.staticfiles import StaticFiles

from . import db, log_redact, redis_client
from .config import get_settings
from .errors import AppError, FormError, RedirectTo
from .services.email_service import build_sender
from .storage.local import build_storage
from .templating import env

log = logging.getLogger("postify")

ALLOWED_CT = ("application/x-www-form-urlencoded", "multipart/form-data")
CSP = ("default-src 'self'; img-src 'self'; media-src 'self'; style-src 'self'; script-src 'self'; "
       "frame-ancestors 'none'; form-action 'self'; base-uri 'none'; object-src 'none'")


async def _cleanup_loop() -> None:
    """Periodically purge expired feed sessions and stale token/session rows (bounded work, errors only logged)."""
    from .repositories import feed as feed_repo
    from .repositories import media as media_repo
    from .security import sessions
    while True:
        try:
            await asyncio.sleep(600)
            async with db.connection() as conn:
                n = await feed_repo.delete_expired(conn)
                await conn.execute("DELETE FROM email_verification_tokens WHERE expires_at < now() - interval '7 days'")
                await conn.execute("DELETE FROM password_reset_tokens WHERE expires_at < now() - interval '7 days'")
                await sessions.purge_stale_rows(conn, get_settings().session_absolute_max_seconds)
                await media_repo.purge_orphan_blobs(conn)
            if n:
                log.info("purged %d expired feed sessions", n)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            log.warning("cleanup task error: %s", type(exc).__name__)


@contextlib.asynccontextmanager
async def lifespan(app: FastAPI):
    s = get_settings()  # raises a clear validation error if configuration is missing/invalid
    await db.init_pool(s.database_url, s.db_pool_max)
    await redis_client.init_redis(s.redis_url)
    app.state.storage = build_storage(s.storage_backend, s.media_root)
    app.state.email_sender = build_sender(s)
    log.info("Postify started (environment=%s)", s.environment)
    cleanup = asyncio.create_task(_cleanup_loop())
    try:
        yield
    finally:
        cleanup.cancel()
        await asyncio.gather(cleanup, return_exceptions=True)
        await redis_client.close_redis()
        await db.close_pool()


def _error_page(status: int, message: str) -> Response:
    try:
        html = env.get_template("pages/error.html").render(user=None, csrf_token="", notice=None, status=status, message=message)
        return Response(html, status_code=status, media_type="text/html; charset=utf-8")
    except Exception:  # last-resort plain text
        return PlainTextResponse(f"{status} {message}", status_code=status)


def create_app() -> FastAPI:
    log_redact.install()  # verification/reset tokens must never reach the access log
    # No OpenAPI/Swagger: they are JSON. This app only speaks HTML, redirects and plain text.
    app = FastAPI(title="Postify", docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)

    @app.middleware("http")
    async def guard_and_headers(request: Request, call_next):
        settings = get_settings()
        if request.method not in ("GET", "HEAD", "POST"):
            return PlainTextResponse("Method Not Allowed", status_code=405, headers={"Allow": "GET, HEAD, POST"})
        # PostgreSQL text cannot hold NUL; a %00 in the path or query would otherwise reach a query and end as a 500.
        if "\x00" in request.url.path or b"%00" in request.scope.get("query_string", b""):
            return PlainTextResponse("Bad Request", status_code=400)
        if request.method == "POST":
            ctype = request.headers.get("content-type", "").lower()
            if not ctype.startswith(ALLOWED_CT):
                return PlainTextResponse("Unsupported Media Type: this application accepts form data only "
                                         "(application/x-www-form-urlencoded or multipart/form-data).", status_code=415)
            cl = request.headers.get("content-length")
            if cl is None:
                return PlainTextResponse("Length Required", status_code=411)
            # Only multipart may carry files; urlencoded bodies are parsed fully in memory, so they get the small cap.
            limit = settings.max_request_bytes if ctype.startswith("multipart/form-data") else settings.max_form_bytes
            if not cl.isdigit() or int(cl) > min(limit, settings.max_request_bytes):
                return PlainTextResponse("Payload Too Large", status_code=413)
        request_id = uuid.uuid4().hex[:12]
        request.state.request_id = request_id
        response = await call_next(request)
        h = response.headers
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = "DENY"
        h["Referrer-Policy"] = "same-origin"
        h["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        h["Cross-Origin-Opener-Policy"] = "same-origin"
        h["X-Request-ID"] = request_id
        if request.url.path.startswith("/media/"):
            h["Content-Security-Policy"] = "default-src 'none'; sandbox"
            h.setdefault("Cache-Control", "private, max-age=300")
        else:
            h["Content-Security-Policy"] = CSP
            if not request.url.path.startswith("/static/"):
                h["Cache-Control"] = "no-store"
        if settings.is_production:
            h["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response

    @app.exception_handler(AppError)
    async def _app_error(request: Request, exc: AppError):
        return _error_page(exc.status, exc.message)

    @app.exception_handler(FormError)
    async def _form_error(request: Request, exc: FormError):
        return _error_page(exc.status, "; ".join(exc.errors.values()))

    @app.exception_handler(RedirectTo)
    async def _redirect(request: Request, exc: RedirectTo):
        return RedirectResponse(exc.location, status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def _http(request: Request, exc: StarletteHTTPException):
        msg = {404: "Page not found", 405: "Method not allowed"}.get(exc.status_code, "Request failed")
        return _error_page(exc.status_code, msg)

    @app.exception_handler(RequestValidationError)
    async def _validation(request: Request, exc: RequestValidationError):
        return _error_page(422, "The request could not be processed.")

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception):
        rid = getattr(request.state, "request_id", "-")
        log.error("unhandled error request_id=%s type=%s", rid, type(exc).__name__, exc_info=True)
        return PlainTextResponse(f"Internal Server Error (request {rid})", status_code=500)

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")

    from .routes import admin, auth, feed, media, misc, posts, profiles, reports
    for module in (misc, auth, feed, profiles, posts, media, reports, admin):
        app.include_router(module.router)
    return app


app = create_app()
