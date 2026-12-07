from __future__ import annotations

import asyncpg

from .. import db
from ..config import get_settings
from ..errors import AppError, FormError
from ..repositories import profiles, tokens, users
from ..security import accounts, passwords, sessions
from ..util import hash_token, in_seconds, new_token
from . import forms


class AuthFailed(Exception):
    pass


class AccountSuspended(Exception):
    pass


async def register(username: str, email: str, password: str, confirm: str) -> tuple[int, str]:
    errors: dict[str, str] = {}
    forms.validate_username(username, errors)
    forms.validate_email(email, errors)
    forms.validate_password(password, confirm, errors, forbidden=(username, email.split("@")[0]))
    forms.raise_if(errors)
    pw_hash = await passwords.hash_password(password)
    token = new_token()
    try:
        async with db.transaction() as conn:
            u = await users.create(conn, username, email, pw_hash)
            await profiles.create(conn, u["id"], username)
            await tokens.create(conn, "verify", u["id"], hash_token(token), in_seconds(get_settings().verify_token_ttl_seconds))
    except asyncpg.UniqueViolationError:
        raise FormError({"username": "That username or email is already registered."}, 409)
    return u["id"], token


async def verify_email(token: str, current_user_id: int | None) -> tuple[int, bool, tuple[str, str] | None]:
    """Consume a verification token. Returns (user_id, same_user_logged_in, old_address_notice).
    old_address_notice is (old_email, username) when an email change completed: the previous address is told."""
    notice = None
    try:
        async with db.transaction() as conn:
            row = await tokens.consume(conn, "verify", hash_token(token))
            if not row:
                raise AppError(400, "This verification link is invalid or has expired.")
            if row["new_email"]:
                old = await users.get_by_id(conn, row["user_id"])
                await users.set_email_verified(conn, row["user_id"], str(row["new_email"]))
                if str(old["email"]).lower() != str(row["new_email"]).lower():
                    notice = (str(old["email"]), str(old["username"]))
                # Reset links mailed to the old address must not survive the move to the new one.
                await tokens.invalidate_user(conn, "reset", row["user_id"])
                await tokens.invalidate_email_changes(conn, row["user_id"])
            else:
                await users.mark_verified(conn, row["user_id"])
    except asyncpg.UniqueViolationError:
        raise AppError(409, "That email address is already in use by another account.")
    await accounts.invalidate(row["user_id"])
    return row["user_id"], current_user_id == row["user_id"], notice


async def peek_token(kind: str, token: str) -> bool:
    async with db.connection() as conn:
        return await tokens.peek(conn, kind, hash_token(token)) is not None


async def login(identifier: str, password: str, ip: str, user_agent: str) -> tuple[str, int]:
    async with db.connection() as conn:
        user = await users.get_by_login(conn, identifier) if identifier else None
    if not user:
        await passwords.burn_verify(password)
        raise AuthFailed()
    if not await passwords.verify_password(user["password_hash"], password):
        raise AuthFailed()
    if user["status"] != "active":
        raise AccountSuspended()
    if passwords.needs_rehash(user["password_hash"]):
        async with db.connection() as conn:
            await users.set_password(conn, user["id"], await passwords.hash_password(password))
    token = await sessions.create_session(user["id"], ip, user_agent)  # always a new ID => no fixation
    return token, user["id"]


async def request_password_reset(email: str) -> tuple[str, str, str] | None:
    """Returns (to, username, token) when an account exists; callers must respond identically either way."""
    async with db.transaction() as conn:
        user = await users.get_by_email(conn, email)
        if not user or user["status"] != "active":
            return None
        await tokens.invalidate_user(conn, "reset", user["id"])
        token = new_token()
        await tokens.create(conn, "reset", user["id"], hash_token(token), in_seconds(get_settings().reset_token_ttl_seconds))
    return str(user["email"]), str(user["username"]), token


async def reset_password(token: str, password: str, confirm: str) -> tuple[str, str]:
    errors: dict[str, str] = {}
    forms.validate_password(password, confirm, errors)
    forms.raise_if(errors)
    # Cheap token check first: an invalid token must not cost an Argon2 hash (it would occupy one of the few hashing
    # slots that logins share). The token is still consumed atomically below.
    async with db.connection() as conn:
        if not await tokens.peek(conn, "reset", hash_token(token)):
            raise AppError(400, "This reset link is invalid or has expired.")
    pw_hash = await passwords.hash_password(password)
    async with db.transaction() as conn:
        row = await tokens.consume(conn, "reset", hash_token(token))
        if not row:
            raise AppError(400, "This reset link is invalid or has expired.")
        await users.set_password(conn, row["user_id"], pw_hash)
        await tokens.invalidate_user(conn, "reset", row["user_id"])
        # A pending email change may have been started by whoever had the old password.
        await tokens.invalidate_email_changes(conn, row["user_id"])
        user = await users.get_by_id(conn, row["user_id"])
    await sessions.revoke_all_for_user(row["user_id"])
    await accounts.invalidate(row["user_id"])
    return str(user["email"]), str(user["username"])


async def change_password(user_id: int, current: str, new: str, confirm: str, ip: str, ua: str) -> tuple[str, str, str]:
    errors: dict[str, str] = {}
    async with db.connection() as conn:
        user = await users.get_credentials(conn, user_id)
    if not await passwords.verify_password(user["password_hash"], current):
        errors["current_password"] = "Current password is incorrect."
    forms.validate_password(new, confirm, errors, field="new_password", forbidden=(str(user["username"]),))
    forms.raise_if(errors)
    pw_hash = await passwords.hash_password(new)
    async with db.transaction() as conn:
        await users.set_password(conn, user_id, pw_hash)
        # Whoever knew the old password may have started an email change or a reset: cancel both.
        await tokens.invalidate_email_changes(conn, user_id)
        await tokens.invalidate_user(conn, "reset", user_id)
    await sessions.revoke_all_for_user(user_id)
    token = await sessions.create_session(user_id, ip, ua)  # rotated session for the current browser
    return token, str(user["email"]), str(user["username"])


async def request_email_change(user_id: int, password: str, new_email: str) -> tuple[str, str]:
    errors: dict[str, str] = {}
    async with db.connection() as conn:
        user = await users.get_credentials(conn, user_id)
    if not await passwords.verify_password(user["password_hash"], password):
        errors["email_password"] = "Password is incorrect."
    forms.validate_email(new_email, errors, "new_email")
    forms.raise_if(errors)
    async with db.transaction() as conn:
        if await users.get_by_email(conn, new_email):
            raise FormError({"new_email": "That email address is already registered."}, 409)
        await tokens.invalidate_user(conn, "verify", user_id)
        token = new_token()
        await tokens.create(conn, "verify", user_id, hash_token(token), in_seconds(get_settings().verify_token_ttl_seconds), new_email)
    return str(user["username"]), token


async def resend_verification(user_id: int) -> tuple[str, str, str] | None:
    async with db.transaction() as conn:
        user = await users.get_by_id(conn, user_id)
        if not user or user["email_verified_at"] is not None:
            return None
        await tokens.invalidate_user(conn, "verify", user_id)
        token = new_token()
        await tokens.create(conn, "verify", user_id, hash_token(token), in_seconds(get_settings().verify_token_ttl_seconds))
    return str(user["email"]), str(user["username"]), token
