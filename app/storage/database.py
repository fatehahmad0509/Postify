"""Media bytes stored in PostgreSQL (table media_blobs). Metadata stays in `media`; blobs are only read by key after authorisation."""
from __future__ import annotations

import re
from typing import AsyncIterator

from starlette.requests import Request
from starlette.responses import Response, StreamingResponse

from .. import db
from .base import Storage
from .local import KEY_RE

_RANGE_RE = re.compile(r"bytes=(\d*)-(\d*)")
CHUNK = 1024 * 1024


def parse_range(header: str | None, size: int):
    """Single byte range. Returns None (no/ignored range), 'invalid' (416) or (start, end) inclusive."""
    if not header:
        return None
    m = _RANGE_RE.fullmatch(header.strip())
    if not m or (m.group(1) == "" and m.group(2) == ""):
        return None
    first, last = m.groups()
    if first == "":
        n = int(last)
        if n == 0:
            return "invalid"
        return max(size - n, 0), size - 1
    start = int(first)
    end = min(int(last), size - 1) if last else size - 1
    if start >= size or start > end:
        return "invalid"
    return start, end


class DatabaseStorage(Storage):
    @staticmethod
    def _check(key: str) -> None:
        if not KEY_RE.match(key):
            raise ValueError("invalid storage key")

    async def save(self, key: str, data: bytes) -> None:
        self._check(key)
        async with db.connection() as conn:
            await conn.execute("INSERT INTO media_blobs (media_key, data) VALUES ($1, $2) ON CONFLICT (media_key) DO NOTHING", key, data)

    async def delete(self, key: str) -> None:
        if not KEY_RE.match(key):
            return
        async with db.connection() as conn:
            await conn.execute("DELETE FROM media_blobs WHERE media_key = $1", key)

    async def exists(self, key: str) -> bool:
        if not KEY_RE.match(key):
            return False
        async with db.connection() as conn:
            return bool(await conn.fetchval("SELECT EXISTS (SELECT 1 FROM media_blobs WHERE media_key = $1)", key))

    async def response(self, key: str, mime: str, request: Request | None = None) -> Response | None:
        self._check(key)
        async with db.connection() as conn:
            size = await conn.fetchval("SELECT octet_length(data) FROM media_blobs WHERE media_key = $1", key)
        if size is None:
            return None
        rng = parse_range(request.headers.get("range") if request else None, size)
        headers = {"Accept-Ranges": "bytes"}
        if rng == "invalid":
            return Response(status_code=416, headers={**headers, "Content-Range": f"bytes */{size}"})
        if rng:
            start, end = rng
            status = 206
            headers["Content-Range"] = f"bytes {start}-{end}/{size}"
        else:
            start, end, status = 0, size - 1, 200
        headers["Content-Length"] = str(end - start + 1)
        return StreamingResponse(_stream(key, start, end), status_code=status, media_type=mime, headers=headers)


async def _stream(key: str, start: int, end: int) -> AsyncIterator[bytes]:
    """Yield bytes [start, end] in CHUNK-sized slices.

    Memory per request stays at one chunk instead of the whole file, and a pool connection is held only for one
    slice query, so slow readers cannot pin connections. STORAGE EXTERNAL (migration 0002) makes substring() read
    just the requested TOAST chunks.
    """
    pos = start
    while pos <= end:
        n = min(CHUNK, end - pos + 1)
        async with db.connection() as conn:
            part = await conn.fetchval(
                "SELECT substring(data FROM $2::int FOR $3::int) FROM media_blobs WHERE media_key = $1", key, pos + 1, n)
        if not part:  # blob deleted mid-stream: stop; the client sees a short body
            return
        yield bytes(part)
        pos += len(part)
