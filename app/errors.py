"""Application exceptions."""
from __future__ import annotations


class AppError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


class NotFound(AppError):
    def __init__(self, message: str = "Not found"):
        super().__init__(404, message)


class Forbidden(AppError):
    def __init__(self, message: str = "You are not allowed to do that"):
        super().__init__(403, message)


class FormError(Exception):
    """Validation failure to be re-rendered on the form (HTTP 422 unless status given)."""

    def __init__(self, errors: dict[str, str], status: int = 422):
        super().__init__("; ".join(errors.values()))
        self.errors = errors
        self.status = status


class RedirectTo(Exception):
    def __init__(self, location: str):
        super().__init__(location)
        self.location = location
