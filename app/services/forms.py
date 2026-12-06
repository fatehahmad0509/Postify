"""Form-field helpers and validators."""
from __future__ import annotations

import re

from ..errors import FormError

USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,30}$")
EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,189}\.[^@\s.]{2,}$")
MAX_IDENTIFIER = 254  # longest valid email (usernames are at most 30): longer login/reset identifiers cannot match
VISIBILITIES = ("public", "members", "private")
REPORT_CATEGORIES = ("spam", "harassment", "hate", "sexual", "violence", "illegal", "other")


def text(form, name: str) -> str:
    v = form.get(name)
    return v.strip() if isinstance(v, str) else ""


def raw(form, name: str) -> str:
    v = form.get(name)
    return v if isinstance(v, str) else ""


def validate_username(username: str, errors: dict) -> None:
    if not USERNAME_RE.match(username):
        errors["username"] = "Username must be 3-30 characters: letters, digits or underscore."


def validate_email(email: str, errors: dict, field: str = "email") -> None:
    if len(email) > 254 or not EMAIL_RE.match(email):
        errors[field] = "Enter a valid email address."


def validate_password(password: str, confirm: str | None, errors: dict, field: str = "password", forbidden: tuple[str, ...] = ()) -> None:
    if len(password) < 10:
        errors[field] = "Password must be at least 10 characters."
    elif len(password) > 128:
        errors[field] = "Password must be at most 128 characters."
    elif any(f and f.lower() in password.lower() for f in forbidden if len(f) >= 3):
        errors[field] = "Password must not contain your username or email name."
    if confirm is not None and password != confirm and field not in errors:
        errors[field + "_confirm"] = "Passwords do not match."


def validate_visibility(v: str, errors: dict) -> None:
    if v not in VISIBILITIES:
        errors["visibility"] = "Invalid visibility."


def raise_if(errors: dict, status: int = 422) -> None:
    if errors:
        raise FormError(errors, status)
