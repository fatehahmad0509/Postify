"""Regression tests for the fourth code-review round (see changes.md, section 9)."""
import io

import pytest
from starlette.datastructures import UploadFile

from app.errors import FormError
from app.services import media_service

from .conftest import PASSWORD, TEST_DB, TEST_REDIS, register_verify_login

HASHED_KEY_LEN = 64  # sha256 hex


async def _keys(rds, pattern):
    return [k async for k in rds.scan_iter(pattern, count=1000)]


# ---------- 9.1 client-supplied identifiers never become (large) Redis key names ----------

async def test_login_and_reset_identifier_keys_are_small(anon, rds):
    # Far longer than any identifier (MAX_IDENTIFIER = 254) but within the form limits (64 KiB per field, 256 KiB per
    # anonymous body, see test_review_fixes_5/6): the hashing still has to keep the key small.
    big = "a" * 60_000
    r = await anon.post("/login", {"identifier": big, "password": "x"})
    assert r.status_code == 401
    assert big not in r.text  # an over-long identifier is not echoed back either
    assert (await anon.post("/forgot-password", {"email": big + "@example.com"})).status_code == 303
    for prefix in ("rl:login-id:", "rl:reset-id:"):
        keys = await _keys(rds, prefix + "*")
        assert len(keys) == 1, prefix
        assert len(keys[0]) == len(prefix) + HASHED_KEY_LEN, prefix


async def test_identifiers_are_not_counted_once_the_ip_limit_is_exceeded(anon, rds):
    codes = [(await anon.post("/login", {"identifier": f"user{i}", "password": "x"})).status_code for i in range(33)]
    assert codes[:30] == [401] * 30 and codes[30:] == [429] * 3  # RL_LOGIN_IP default 30
    assert len(await _keys(rds, "rl:login-id:*")) == 30  # requests rejected by the IP limit created no key
    codes = [(await anon.post("/forgot-password", {"email": f"u{i}@example.com"})).status_code for i in range(12)]
    assert codes[:10] == [303] * 10 and codes[10:] == [429] * 2  # RL_RESET_IP default 10
    assert len(await _keys(rds, "rl:reset-id:*")) == 10


async def test_per_identifier_login_limit_still_applies(anon, make_site, tmp):
    await register_verify_login(anon, tmp, "alice")
    other = await make_site()
    # RL_LOGIN_IDENT=5 wrong passwords per (identifier, IP) in the test server; the successful login inside
    # register_verify_login is not counted (changes.md 16.1); key is case-insensitive
    codes = [(await other.post("/login", {"identifier": "Alice", "password": "wrong-password"})).status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]
    assert (await other.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 429


# ---------- 9.2 per-user upload byte budget ----------

class _CountingStorage:
    def __init__(self):
        self.saved: list[int] = []

    async def save(self, key, data):
        self.saved.append(len(data))

    async def delete(self, key):
        pass


@pytest.fixture
async def upload_env(monkeypatch):
    from app import redis_client
    from app.config import get_settings
    for k, v in {"ENVIRONMENT": "test", "SECRET_KEY": "test-secret-key-0123456789-abcdefghijklmnop",
                 "DATABASE_URL": TEST_DB, "REDIS_URL": TEST_REDIS, "MAX_IMAGE_BYTES": "300000",
                 "MAX_REQUEST_BYTES": "2000000", "RL_UPLOAD_BYTES": "600000"}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(media_service, "_process_image", lambda data, ext, max_pixels: data)
    get_settings.cache_clear()
    await redis_client.init_redis(TEST_REDIS)
    yield
    await redis_client.close_redis()
    get_settings.cache_clear()


def _video(n: int) -> UploadFile:  # n bytes with a PNG signature (image processing is stubbed in upload_env)
    return UploadFile(io.BytesIO(b"\x89PNG\r\n\x1a\n" + b"\0" * (n - 8)), filename="v.png")


async def test_upload_byte_budget_is_enforced_per_user(upload_env, rds):
    storage = _CountingStorage()
    await media_service.process_and_store(_video(250_000), storage, owner_id=7)
    await media_service.process_and_store(_video(250_000), storage, owner_id=7)
    with pytest.raises(FormError) as exc:  # 750 000 > RL_UPLOAD_BYTES (600 000)
        await media_service.process_and_store(_video(250_000), storage, owner_id=7)
    assert exc.value.status == 429
    assert storage.saved == [250_000, 250_000]  # the rejected file was never written
    await media_service.process_and_store(_video(250_000), storage, owner_id=8)  # other users are unaffected
    assert storage.saved[-1] == 250_000
    assert 0 < await rds.ttl("rl:upload-bytes:7") <= 24 * 3600


def test_upload_budget_must_fit_the_largest_file(monkeypatch):
    from app.config import Settings
    with pytest.raises(ValueError, match="RL_UPLOAD_BYTES"):
        Settings(secret_key="k" * 40, database_url=TEST_DB, redis_url=TEST_REDIS, environment="test",
                 max_image_bytes=1000, max_request_bytes=1000, rl_upload_bytes=999)
