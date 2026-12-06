"""Argon2id password hashing (CPU-bound work runs in a thread)."""
from __future__ import annotations

import asyncio

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

_ph = PasswordHasher()  # argon2id by default
_DUMMY_HASH = _ph.hash("postify-timing-equalisation")

# Every hash/verify allocates memory_cost (64 MiB by default). Unbounded, concurrent logins/registrations could take
# one 64 MiB block per worker thread and exhaust a small instance's memory, so at most this many run at once.
MAX_CONCURRENT_HASHES = 2
_slots: tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None = None


def _semaphore() -> asyncio.Semaphore:
    # One semaphore per running loop (a semaphore must not be shared across event loops, e.g. tests / asyncio.run).
    global _slots
    loop = asyncio.get_running_loop()
    if _slots is None or _slots[0] is not loop:
        _slots = (loop, asyncio.Semaphore(MAX_CONCURRENT_HASHES))
    return _slots[1]


async def _run(fn, *args):
    async with _semaphore():
        return await asyncio.to_thread(fn, *args)


def _verify(hash_: str, password: str) -> bool:
    try:
        return _ph.verify(hash_, password)
    except (VerificationError, InvalidHashError):
        return False


async def hash_password(password: str) -> str:
    return await _run(_ph.hash, password)


async def verify_password(hash_: str, password: str) -> bool:
    return await _run(_verify, hash_, password)


async def burn_verify(password: str) -> None:
    """Spend comparable time when the account does not exist (timing equalisation)."""
    await _run(_verify, _DUMMY_HASH, password)


def needs_rehash(hash_: str) -> bool:
    return _ph.check_needs_rehash(hash_)
