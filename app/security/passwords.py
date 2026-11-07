"""Argon2id password hashing (CPU-bound work runs in a thread)."""
from __future__ import annotations

import asyncio

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_ph = PasswordHasher()  # argon2id by default
_DUMMY_HASH = _ph.hash("postify-timing-equalisation")


def _verify(hash_: str, password: str) -> bool:
    try:
        return _ph.verify(hash_, password)
    except (VerificationError, InvalidHashError):
        return False


async def hash_password(password: str) -> str:
    return await asyncio.to_thread(_ph.hash, password)


async def verify_password(hash_: str, password: str) -> bool:
    return await asyncio.to_thread(_verify, hash_, password)


async def burn_verify(password: str) -> None:
    """Spend comparable time when the account does not exist (timing equalisation)."""
    await asyncio.to_thread(_verify, _DUMMY_HASH, password)


def needs_rehash(hash_: str) -> bool:
    return _ph.check_needs_rehash(hash_)
