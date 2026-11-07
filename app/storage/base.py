"""Storage abstraction. Implementations: database (bytea in PostgreSQL), local filesystem; object storage can be added later."""
from __future__ import annotations

from abc import ABC, abstractmethod

from starlette.requests import Request
from starlette.responses import Response


class Storage(ABC):
    @abstractmethod
    async def save(self, key: str, data: bytes) -> None: ...

    @abstractmethod
    async def delete(self, key: str) -> None: ...

    @abstractmethod
    async def exists(self, key: str) -> bool: ...

    @abstractmethod
    async def response(self, key: str, mime: str, request: Request | None = None) -> Response | None:
        """Build the HTTP response for a stored object (honouring Range for video), or None if it is missing.
        Authorisation must already have been checked by the caller."""
