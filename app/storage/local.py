from __future__ import annotations

import asyncio
import os
import re
from pathlib import Path

from starlette.requests import Request
from starlette.responses import FileResponse, Response

from .base import Storage

KEY_RE = re.compile(r"^[0-9a-f]{32}\.(jpg|png|webp|gif|mp4|webm)$")


class LocalStorage(Storage):
    def __init__(self, root: str):
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        if not KEY_RE.match(key):  # strict allowlist => no separators, no dots segments, no traversal
            raise ValueError("invalid storage key")
        p = (self.root / key).resolve()
        if not p.is_relative_to(self.root):
            raise ValueError("path escapes storage root")
        return p

    async def save(self, key: str, data: bytes) -> None:
        path = self._path(key)

        def _write() -> None:
            tmp = path.with_suffix(path.suffix + ".tmp")
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            os.replace(tmp, path)

        await asyncio.to_thread(_write)

    async def delete(self, key: str) -> None:
        try:
            path = self._path(key)
        except ValueError:
            return
        await asyncio.to_thread(lambda: path.unlink(missing_ok=True))

    async def exists(self, key: str) -> bool:
        try:
            return await asyncio.to_thread(self._path(key).exists)
        except ValueError:
            return False

    async def response(self, key: str, mime: str, request: Request | None = None) -> Response | None:
        if not await self.exists(key):
            return None
        return FileResponse(self._path(key), media_type=mime)


def build_storage(backend: str, media_root: str) -> Storage:
    if backend == "database":
        from .database import DatabaseStorage
        return DatabaseStorage()
    return LocalStorage(media_root)
