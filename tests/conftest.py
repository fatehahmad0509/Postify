"""Test harness: real uvicorn server (subprocess) + real HTTP via httpx + direct asyncpg/Redis for state verification.
SMTP is never contacted: the server runs with EMAIL_BACKEND=file (outbox directory)."""
from __future__ import annotations

import io
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import asyncpg
import httpx
import pytest
import pytest_asyncio
import redis.asyncio as aioredis
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
TEST_DB = os.environ.get("TEST_DATABASE_URL", "postgresql://postify:postify_dev_pw@localhost:5432/postify_test")
TEST_REDIS = os.environ.get("TEST_REDIS_URL", "redis://localhost:6379/1")
PASSWORD = "correct-horse-battery"
BACKEND = os.environ.get("TEST_STORAGE_BACKEND", "database")  # run the suite with database and local

assert TEST_DB.rsplit("/", 1)[-1].endswith("_test"), "refusing to run tests against a non-test database"
assert TEST_REDIS.rsplit("/", 1)[-1] != "0", "refusing to use Redis db 0 for tests"


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="session")
def tmp_dirs():
    base = Path(tempfile.mkdtemp(prefix="postify-test-"))
    (base / "outbox").mkdir()
    (base / "media").mkdir()
    yield base
    shutil.rmtree(base, ignore_errors=True)


@pytest.fixture(scope="session")
def server(tmp_dirs):
    port = _free_port()
    env = {
        **os.environ,
        "ENVIRONMENT": "test", "DATABASE_URL": TEST_DB, "REDIS_URL": TEST_REDIS,
        "SECRET_KEY": "test-secret-key-0123456789-abcdefghijklmnop", "BASE_URL": f"http://127.0.0.1:{port}",
        "EMAIL_BACKEND": "file", "STORAGE_BACKEND": BACKEND, "EMAIL_OUTBOX_DIR": str(tmp_dirs / "outbox"), "MEDIA_ROOT": str(tmp_dirs / "media"),
        "MAX_IMAGE_BYTES": "300000", "MAX_REQUEST_BYTES": "2000000",
        "RL_LOGIN_IDENT": "5", "RL_LOGIN_IDENT_GLOBAL": "12", "RL_REPORT": "6", "RL_WRITE": "1000",
        # Lets tests act as different client IPs via X-Forwarded-For; without the header the TCP peer is used as before.
        "TRUSTED_PROXY_HOPS": "1",
    }
    env.pop("SMTP_PASSWORD", None)
    for cmd in (["downgrade", "base"], ["upgrade", "head"]):
        r = subprocess.run([sys.executable, "-m", "alembic", *cmd], cwd=ROOT, env=env, capture_output=True, text=True)
        assert r.returncode == 0, r.stderr
    log = open(tmp_dirs / "server.log", "w")
    proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port), "--log-level", "warning"],
                            cwd=ROOT, env=env, stdout=log, stderr=log)
    base_url = f"http://127.0.0.1:{port}"
    for _ in range(60):
        try:
            if httpx.get(base_url + "/healthz", timeout=1).status_code == 200:
                break
        except httpx.HTTPError:
            time.sleep(0.25)
    else:
        proc.kill()
        raise RuntimeError("server did not start:\n" + (tmp_dirs / "server.log").read_text())
    yield base_url
    proc.terminate()
    proc.wait(10)


@pytest_asyncio.fixture(scope="session")
async def db(server):
    pool = await asyncpg.create_pool(TEST_DB, min_size=1, max_size=4)
    yield pool
    await pool.close()


@pytest_asyncio.fixture(scope="session")
async def rds(server):
    r = aioredis.from_url(TEST_REDIS, decode_responses=True)
    yield r
    await r.aclose()


TABLES = ("media_blobs, feed_session_posts, feed_sessions, reports, likes, media, comments, posts, sessions, email_verification_tokens, "
          "password_reset_tokens, user_profiles, users")


@pytest_asyncio.fixture(autouse=True)
async def clean(db, rds, tmp_dirs, server):
    async with db.acquire() as c:
        await c.execute(f"TRUNCATE {TABLES} RESTART IDENTITY CASCADE")
        await c.execute("ALTER TABLE admin_audit_logs DISABLE TRIGGER audit_log_no_update")
        await c.execute("DELETE FROM admin_audit_logs")
        await c.execute("ALTER TABLE admin_audit_logs ENABLE TRIGGER audit_log_no_update")
    await rds.flushdb()
    for d in ("outbox", "media"):
        for f in (tmp_dirs / d).iterdir():
            f.unlink()
    yield


# ---------------- helpers ----------------
CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


class Site:
    """An httpx client acting as one browser (own cookie jar). Never follows redirects automatically."""

    def __init__(self, base_url: str):
        self.c = httpx.AsyncClient(base_url=base_url, follow_redirects=False, timeout=20)

    async def close(self):
        await self.c.aclose()

    async def token(self, path: str = "/login") -> str:
        r = await self.c.get(path)
        m = CSRF_RE.search(r.text)
        assert m, f"no csrf token on {path} ({r.status_code})"
        return m.group(1)

    async def get(self, path, **kw):
        return await self.c.get(path, **kw)

    async def post(self, path, data=None, files=None, token_from="/login", token=None, **kw):
        tok = token or await self.token(token_from)
        data = {**(data or {}), "csrf_token": tok}
        return await self.c.post(path, data=data, files=files, **kw)

    async def post_nocsrf(self, path, data=None, **kw):
        return await self.c.post(path, data=data or {}, **kw)

    @property
    def session_cookie(self):
        return self.c.cookies.get("postify_session")


@pytest_asyncio.fixture
async def anon(server):
    s = Site(server)
    yield s
    await s.close()


@pytest_asyncio.fixture
async def make_site(server):
    made = []

    async def _make():
        s = Site(server)
        made.append(s)
        return s

    yield _make
    for s in made:
        await s.close()


def read_outbox(tmp_dirs: Path, to: str | None = None):
    out = []
    for f in sorted((tmp_dirs / "outbox").iterdir()):
        txt = f.read_text()
        head, _, body = txt.partition("\n\n")
        meta = dict(line.split(": ", 1) for line in head.splitlines() if ": " in line)
        if to is None or meta.get("To") == to:
            out.append({"to": meta.get("To"), "subject": meta.get("Subject"), "text": body.split("\n\n----HTML----")[0], "html": txt.split("----HTML----")[-1]})
    return out


async def wait_email(tmp_dirs, to, n=1, timeout=5):
    end = time.time() + timeout
    while time.time() < end:
        m = read_outbox(tmp_dirs, to)
        if len(m) >= n:
            return m
        await asyncio_sleep(0.1)
    raise AssertionError(f"no email to {to}; outbox={read_outbox(tmp_dirs)}")


async def asyncio_sleep(t):
    import asyncio
    await asyncio.sleep(t)


def link_token(text: str) -> str:
    m = re.search(r"token=([A-Za-z0-9_\-]+)", text)
    assert m, text
    return m.group(1)


@pytest.fixture
def tmp(tmp_dirs):
    return tmp_dirs


async def register(site: Site, username="alice", email=None, password=PASSWORD):
    email = email or f"{username}@example.com"
    r = await site.post("/register", {"username": username, "email": email, "password": password, "password_confirm": password}, token_from="/register")
    return r


async def register_verify_login(site: Site, tmp_dirs, username="alice", password=PASSWORD):
    email = f"{username}@example.com"
    r = await register(site, username, email, password)
    assert r.status_code == 303, r.text
    msg = (await wait_email(tmp_dirs, email))[-1]
    tok = link_token(msg["text"])
    r = await site.post("/verify-email", {"token": tok}, token_from=f"/verify-email?token={tok}")
    assert r.status_code == 303, r.text
    r = await site.post("/login", {"identifier": username, "password": password})
    assert r.status_code == 303, r.text
    return email


async def register_login_unverified(site: Site, username="bob", password=PASSWORD):
    r = await register(site, username, password=password)
    assert r.status_code == 303
    r = await site.post("/login", {"identifier": username, "password": password})
    assert r.status_code == 303
    return f"{username}@example.com"


async def user_id(db, username):
    async with db.acquire() as c:
        return await c.fetchval("SELECT id FROM users WHERE username=$1", username)


async def make_admin(db, rds, username):
    uid = await user_id(db, username)
    async with db.acquire() as c:
        await c.execute("UPDATE users SET role='admin' WHERE id=$1", uid)
    await rds.delete(f"acct:{uid}")
    return uid


async def create_post(site: Site, body="hello world", visibility="public", files=None):
    r = await site.post("/posts/new", {"body": body, "visibility": visibility}, files=files, token_from="/")
    assert r.status_code == 303, r.text
    loc = r.headers["location"]
    return re.match(r"/p/([A-Za-z0-9_\-]{12})", loc).group(1)


def png_bytes(color=(200, 30, 30), size=(32, 32)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, color).save(buf, "PNG")
    return buf.getvalue()


def jpeg_bytes(size=(40, 30)) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", size, (10, 120, 200)).save(buf, "JPEG")
    return buf.getvalue()


MP4_BYTES = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isomiso2" + b"\x00\x00\x00\x08free" + b"\x00" * 64


async def stored_keys(db, tmp_dirs) -> set[str]:
    """Keys of all objects currently held by the storage backend under test."""
    if BACKEND == "database":
        async with db.acquire() as c:
            return {r["media_key"] for r in await c.fetch("SELECT media_key FROM media_blobs")}
    return {p.name for p in (tmp_dirs / "media").iterdir()}


async def stored_bytes(db, tmp_dirs, key) -> bytes | None:
    if BACKEND == "database":
        async with db.acquire() as c:
            v = await c.fetchval("SELECT data FROM media_blobs WHERE media_key=$1", key)
            return bytes(v) if v is not None else None
    p = tmp_dirs / "media" / key
    return p.read_bytes() if p.exists() else None
