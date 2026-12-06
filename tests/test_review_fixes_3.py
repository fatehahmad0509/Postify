"""Regression tests for the third code-review round (see changes.md, section 8)."""
import asyncio
import io
import threading
import time

import pytest
from starlette.datastructures import UploadFile

from app.errors import AppError
from app.services import auth_service, media_service
from app.security import passwords, sessions
from app.util import hash_token

from .conftest import (TEST_DB, TEST_REDIS, png_bytes, register_login_unverified, register_verify_login,
                       user_id)

NEW = "a-totally-new-password"


# ---------- 8.1 an incomplete Redis session hash is rejected, not a 500 on every request ----------

async def test_incomplete_session_hash_is_treated_as_logged_out(anon, rds, tmp):
    await register_verify_login(anon, tmp, "alice")
    h = hash_token(anon.session_cookie)
    # What the "chk" HSET leaves behind when it races a revocation: the key is recreated with only that field.
    await rds.delete(f"sess:{h}")
    await rds.hset(f"sess:{h}", "chk", 0)
    assert (await anon.get("/login")).status_code == 200
    assert (await anon.get("/settings")).status_code == 303
    assert not await rds.exists(f"sess:{h}")


# ---------- 8.2 /reset-password: no Argon2 work for a bad token, and submissions are rate limited ----------

async def test_reset_password_checks_token_before_hashing(monkeypatch):
    from app import db as app_db

    async def no_hash(_password):
        raise AssertionError("hashed a password for an invalid reset token")

    monkeypatch.setattr(passwords, "hash_password", no_hash)
    await app_db.init_pool(TEST_DB, max_size=2)
    try:
        with pytest.raises(AppError) as exc:
            await auth_service.reset_password("not-a-real-token", NEW, NEW)
        assert exc.value.status == 400
    finally:
        await app_db.close_pool()


async def test_reset_password_post_is_rate_limited(anon):
    codes = []
    for _ in range(31):  # RL_LOGIN_IP default (30 per window)
        r = await anon.post("/reset-password", {"token": "bogus", "password": NEW, "password_confirm": NEW})
        codes.append(r.status_code)
    assert set(codes[:30]) == {400} and codes[30] == 429


# ---------- 8.3 image decoding: bounded concurrency, profile saves rate limited ----------

async def test_upload_processing_concurrency_is_bounded(monkeypatch):
    from app.config import get_settings
    for k, v in {"ENVIRONMENT": "test", "SECRET_KEY": "test-secret-key-0123456789-abcdefghijklmnop",
                 "DATABASE_URL": TEST_DB, "REDIS_URL": TEST_REDIS}.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    lock = threading.Lock()
    state = {"now": 0, "max": 0}

    def enter():
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])

    def leave():
        with lock:
            state["now"] -= 1

    def slow_process(data, ext, max_pixels):  # image decode (thread)
        enter()
        time.sleep(0.05)
        leave()
        return data

    class SlowStorage:  # image bytes held until saved
        async def save(self, key, data):
            enter()
            await asyncio.sleep(0.05)
            leave()

    monkeypatch.setattr(media_service, "_process_image", slow_process)
    uploads = [UploadFile(io.BytesIO(png_bytes()), filename="a.png") for _ in range(4)] + \
              [UploadFile(io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"\0" * 20), filename="v.png") for _ in range(4)]
    from app import redis_client  # the per-user upload byte budget (changes.md 9.2) is counted in Redis
    await redis_client.init_redis(TEST_REDIS)
    try:
        out = await asyncio.gather(*[media_service.process_and_store(u, SlowStorage(), owner_id=1) for u in uploads])
    finally:
        await redis_client.close_redis()
        get_settings.cache_clear()  # monkeypatch restores the environment after the test
    assert sorted(o.kind for o in out) == ["image"] * 8
    assert state["max"] <= media_service.MAX_CONCURRENT_UPLOADS


async def test_profile_update_is_rate_limited(anon):
    await register_login_unverified(anon, "bob")  # unverified accounts can upload avatars too
    codes = []
    for _ in range(21):  # RL_PROFILE default (20 per window)
        r = await anon.post("/settings/profile", {"display_name": "Bob", "bio": "", "username": "bob", "visibility": "public"},
                            token_from="/settings")
        codes.append(r.status_code)
    assert set(codes[:20]) == {303} and codes[20] == 429


# ---------- 8.4 session rows outlive every Redis copy of the session ----------

async def test_session_rows_are_kept_until_the_absolute_session_cap(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    uid = await user_id(db, "alice")
    async with db.acquire() as c:
        for name, age_days in (("age15", 15), ("age40", 40)):
            # expires_at mirrors the idle TTL (7 days): the old cleanup removed rows 14 days after creation, while the
            # Redis session (sliding idle TTL, 30-day absolute cap) could still be alive and need the revoked_at marker.
            await c.execute(
                "INSERT INTO sessions (user_id, session_hash, created_at, expires_at, revoked_at) "
                "VALUES ($1, $2, now() - make_interval(days => $3), now() - make_interval(days => $3 - 7), now())",
                uid, name, age_days)
        await sessions.purge_stale_rows(c, 30 * 24 * 3600)
        left = {r["session_hash"] for r in await c.fetch("SELECT session_hash FROM sessions WHERE user_id=$1", uid)}
    assert "age15" in left and "age40" not in left
