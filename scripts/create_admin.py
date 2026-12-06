"""Create an administrator. The password is read from ADMIN_PASSWORD or an interactive prompt, never argv.

Creating a NEW admin needs only DATABASE_URL (environment or .env), so it can be run from your own computer against a
hosted database (use the provider's *external* connection string).

An existing account is never promoted silently: on a live site anyone may have registered the username or email
first. Promotion needs --promote-existing, the username AND email must belong to the same account, and REDIS_URL must
be set so that every existing session of that account (Redis is authoritative for sessions) can be revoked.

Usage:  python -m scripts.create_admin --username <name> --email you@example.com [--promote-existing]
"""
from __future__ import annotations

import argparse
import asyncio
import getpass
import os
import sys

import asyncpg
from dotenv import dotenv_values
from app.security import passwords
from app.services import forms


def _env(name: str) -> str | None:
    return os.environ.get(name) or dotenv_values(".env").get(name)


def _err(msg: str) -> None:
    print(msg, file=sys.stderr)


async def _revoke_redis(redis_url: str, user_id: int, hashes: set[str] | None) -> None:
    """Mirror of app.security.sessions.revoke_all_for_user plus the account cache, using its key layout.
    hashes=None only drops the cached account."""
    import redis.asyncio as redis

    r = redis.from_url(redis_url, decode_responses=True, socket_connect_timeout=10, socket_timeout=10)
    try:
        if hashes is None:
            await r.delete(f"acct:{user_id}")
            return
        hashes = hashes | set(await r.smembers(f"usess:{user_id}"))
        if hashes:
            await r.delete(*[f"sess:{h}" for h in hashes])
        await r.delete(f"usess:{user_id}", f"acct:{user_id}")
    finally:
        await r.aclose()


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--username", required=True)
    ap.add_argument("--email", required=True)
    ap.add_argument("--promote-existing", action="store_true",
                    help="promote an existing account whose username AND email both match (revokes all its sessions)")
    args = ap.parse_args()
    email = args.email.lower()
    password = os.environ.get("ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
    errors: dict[str, str] = {}
    forms.validate_username(args.username, errors)
    forms.validate_email(email, errors)
    forms.validate_password(password, None, errors)
    if errors:
        _err("Invalid input: " + "; ".join(errors.values()))
        return 2
    dsn = _env("DATABASE_URL")
    if not dsn:
        _err("DATABASE_URL is not set (environment or .env)")
        return 2
    redis_url = _env("REDIS_URL")
    if args.promote_existing and not redis_url:
        _err("--promote-existing needs REDIS_URL (environment or .env) to revoke the account's existing sessions.")
        return 2
    from app.dsn import is_pooler, normalise_dsn
    dsn = normalise_dsn(dsn)
    pw = await passwords.hash_password(password)
    conn = await asyncpg.connect(dsn, statement_cache_size=0 if is_pooler(dsn) else 100)
    try:
        async with conn.transaction():
            by_name = await conn.fetchrow("SELECT id, email::text AS email FROM users WHERE username = $1 FOR UPDATE", args.username)
            by_mail = await conn.fetchrow("SELECT id, username::text AS username FROM users WHERE email = $1 FOR UPDATE", email)
            if not by_name and not by_mail:
                uid = await conn.fetchval(
                    "INSERT INTO users (username, email, password_hash, role, email_verified_at) VALUES ($1,$2,$3,'admin',now()) RETURNING id",
                    args.username, email, pw)
                await conn.execute("INSERT INTO user_profiles (user_id, display_name) VALUES ($1,$2)", uid, args.username)
                print(f"Created admin id={uid}.")
                return 0
            if not args.promote_existing:
                if by_name:
                    _err(f"Refused: username '{args.username}' already belongs to user id={by_name['id']}.")
                if by_mail:
                    _err(f"Refused: email '{email}' is already registered to user id={by_mail['id']}.")
                _err("Someone else may have registered it first. Choose another username/email, or, only if you have "
                     "verified that this account is yours, re-run with --promote-existing.")
                return 3
            if not (by_name and by_mail and by_name["id"] == by_mail["id"]):
                _err("Refused: --promote-existing requires that the username and the email belong to the same account.")
                return 3
            uid = by_name["id"]
            # Step 1: take the account over WITHOUT promoting it. After this commit only the operator knows the
            # password, and no pending link or Postgres session row can hand the account back.
            await conn.execute("UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1", uid, pw)
            await conn.execute("UPDATE email_verification_tokens SET used_at=now() WHERE user_id=$1 AND used_at IS NULL", uid)
            await conn.execute("UPDATE password_reset_tokens SET used_at=now() WHERE user_id=$1 AND used_at IS NULL", uid)
            hashes = {r["session_hash"] for r in await conn.fetch(
                "UPDATE sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL RETURNING session_hash", uid)}
        # Step 2: kill the live sessions in Redis (authoritative). If this fails, stop BEFORE granting the role:
        # an old session must never be able to reach /admin.
        try:
            await _revoke_redis(redis_url, uid, hashes)
        except Exception as exc:
            _err(f"NOT promoted: revoking the sessions of user id={uid} in Redis FAILED ({type(exc).__name__}). "
                 "The password was replaced and pending links were revoked, but the role is unchanged. Fix REDIS_URL "
                 "(it must be reachable from this machine) and run the same command again, or create a new admin "
                 "account instead (no --promote-existing).")
            return 4
        # Step 3: grant the role last.
        async with conn.transaction():
            await conn.execute(
                "UPDATE users SET role='admin', status='active', email_verified_at=coalesce(email_verified_at, now()), "
                "updated_at=now() WHERE id=$1", uid)
    finally:
        await conn.close()
    try:
        await _revoke_redis(redis_url, uid, None)  # drop the cached account (role) so the change applies at once
    except Exception as exc:
        _err(f"Warning: could not clear the account cache ({type(exc).__name__}); the new role applies within 5 minutes.")
    print(f"Promoted existing user id={uid} to admin; password replaced, all sessions and pending links revoked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
