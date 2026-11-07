"""Create (or promote) an administrator. The password is read from ADMIN_PASSWORD or an interactive prompt, never argv.

Only DATABASE_URL is needed (environment or .env), so it can be run from your own computer against a hosted database
(use the provider's *external* connection string).

Usage:  python -m scripts.create_admin --username root --email root@example.com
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


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--username", required=True)
    ap.add_argument("--email", required=True)
    args = ap.parse_args()
    password = os.environ.get("ADMIN_PASSWORD") or getpass.getpass("Admin password: ")
    errors: dict[str, str] = {}
    forms.validate_username(args.username, errors)
    forms.validate_email(args.email.lower(), errors)
    forms.validate_password(password, None, errors)
    if errors:
        print("Invalid input: " + "; ".join(errors.values()), file=sys.stderr)
        return 2
    dsn = os.environ.get("DATABASE_URL") or dotenv_values(".env").get("DATABASE_URL")
    if not dsn:
        print("DATABASE_URL is not set (environment or .env)", file=sys.stderr)
        return 2
    from app.dsn import is_pooler, normalise_dsn
    dsn = normalise_dsn(dsn)
    conn = await asyncpg.connect(dsn, statement_cache_size=0 if is_pooler(dsn) else 100)
    try:
        async with conn.transaction():
            row = await conn.fetchrow("SELECT id FROM users WHERE username = $1 OR email = $2", args.username, args.email.lower())
            pw = await passwords.hash_password(password)
            if row:
                await conn.execute("UPDATE users SET role='admin', status='active', password_hash=$2, email_verified_at=COALESCE(email_verified_at, now()) WHERE id=$1", row["id"], pw)
                print(f"Promoted existing user id={row['id']} to admin.")
            else:
                uid = await conn.fetchval(
                    "INSERT INTO users (username, email, password_hash, role, email_verified_at) VALUES ($1,$2,$3,'admin',now()) RETURNING id",
                    args.username, args.email.lower(), pw)
                await conn.execute("INSERT INTO user_profiles (user_id, display_name) VALUES ($1,$2)", uid, args.username)
                print(f"Created admin id={uid}.")
    finally:
        await conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
