from fastapi import APIRouter
from starlette.responses import PlainTextResponse

from .. import db, redis_client

router = APIRouter()


@router.get("/healthz")
@router.head("/healthz")
async def healthz():
    """Plain-text liveness/readiness probe: checks PostgreSQL and Redis."""
    try:
        async with db.connection() as conn:
            await conn.fetchval("SELECT 1")
        await redis_client.client().ping()
    except Exception:
        return PlainTextResponse("unavailable", status_code=503)
    return PlainTextResponse("ok")
