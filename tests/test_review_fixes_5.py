"""Regression tests for the fifth code-review round (see changes.md, section 10)."""
import asyncio
import re

import pytest

from .conftest import TEST_DB, TEST_REDIS, create_post, png_bytes, register_login_unverified, register_verify_login, user_id


# ---------- 10.1 form bodies are bounded before they are parsed into memory ----------

async def test_anonymous_large_bodies_are_rejected_before_parsing(anon):
    # urlencoded: refused by the middleware (MAX_FORM_BYTES = 256 KiB), whatever the session
    r = await anon.c.post("/login", content=b"identifier=" + b"a" * 300_000, headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    # multipart without a session: under MAX_REQUEST_BYTES (2 MB in tests) but anonymous routes take no uploads.
    # Before the fix this body was parsed into memory and only then rejected for the missing CSRF token (403).
    files = [("f", ("a.bin", b"x" * 900_000, "application/octet-stream"))]
    r = await anon.c.post("/login", data={"identifier": "x"}, files=files)
    assert r.status_code == 413
    # a dead/forged session cookie is anonymous too
    anon.c.cookies.set("postify_session", "not-a-live-session", domain="127.0.0.1")
    assert (await anon.c.post("/login", files=files)).status_code == 413


async def test_small_anonymous_forms_still_work(anon):
    r = await anon.post("/login", {"identifier": "nobody", "password": "x"})
    assert r.status_code == 401
    r = await anon.post("/login", {"identifier": "nobody", "password": "x"},
                        files=[("unused", ("a.txt", b"tiny", "text/plain"))])  # small multipart is fine
    assert r.status_code == 401


async def test_logged_in_form_parser_limits(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    tok = await anon.token("/")
    # urlencoded bodies are capped for everyone
    r = await anon.c.post("/settings/email", content=b"csrf_token=" + tok.encode() + b"&x=" + b"a" * 300_000,
                          headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413
    # too many file parts: a clean 400, not a 500, and nothing is stored
    many = [("files", (f"{i}.png", png_bytes((i, i, i)), "image/png")) for i in range(11)]
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=many, token_from="/")
    assert r.status_code == 400
    # an oversized text field in a multipart form
    r = await anon.post("/posts/new", {"body": "a" * 200_000, "visibility": "public"},
                        files=[("files", ("a.png", png_bytes(), "image/png"))], token_from="/")
    assert r.status_code == 400
    # a few files over MAX_POST_MEDIA are within the parser limit, so the friendly message still shows
    five = [("files", (f"{i}.png", png_bytes((i, i, i)), "image/png")) for i in range(5)]
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=five, token_from="/")
    assert r.status_code == 422 and "At most 4" in r.text


async def test_logged_in_upload_larger_than_form_cap_is_accepted(anon, tmp, db):
    await register_verify_login(anon, tmp, "alice")
    # a ~290 KB PNG (noise does not compress): above MAX_FORM_BYTES, below MAX_IMAGE_BYTES (300000 in tests)
    import io
    import os

    from PIL import Image
    buf = io.BytesIO()
    Image.frombytes("RGB", (300, 300), os.urandom(300 * 300 * 3)).save(buf, "PNG")
    data = buf.getvalue()
    assert 256 * 1024 < len(data) < 300_000
    await create_post(anon, "noise", files=[("files", ("n.png", data, "image/png"))])
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM media") == 1


def test_form_cap_cannot_be_set_below_the_largest_field():
    from app.config import Settings
    with pytest.raises(ValueError):
        Settings(secret_key="k" * 40, database_url=TEST_DB, redis_url=TEST_REDIS, environment="test", max_form_bytes=1000)


# ---------- 10.2 live feed snapshots do not grow with traffic ----------

async def test_anonymous_feed_snapshots_are_pooled(anon, make_site, tmp, db):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    for i in range(3):
        await create_post(a, f"p{i}")
    for _ in range(25):  # FEED_ANON_POOL default 20
        assert (await anon.get("/")).status_code == 200
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM feed_sessions WHERE user_id IS NULL") == 20
        assert await c.fetchval("SELECT count(*) FROM feed_session_posts fsp JOIN feed_sessions fs ON fs.id = fsp.feed_session_id "
                                "WHERE fs.user_id IS NULL") == 20 * 3


async def test_anonymous_pool_holds_under_concurrency_and_reused_sessions_paginate(anon, make_site, tmp, db):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    made = [await create_post(a, f"p{i}") for i in range(25)]
    rs = await asyncio.gather(*[anon.get("/") for _ in range(30)])
    assert all(r.status_code == 200 for r in rs)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM feed_sessions WHERE user_id IS NULL") == 20
    # a reused snapshot still pages correctly: page 2 continues page 1 with no repeats
    r = await anon.get("/")
    page1 = re.findall(r'id="p-([A-Za-z0-9_-]{12})"', r.text)
    nxt = re.search(r'href="(/feed\?s=[^"]+)"', r.text).group(1).replace("&amp;", "&")
    page2 = re.findall(r'id="p-([A-Za-z0-9_-]{12})"', (await anon.get(nxt)).text)
    assert len(page1) == 20 and len(page2) == 5 and set(page1) | set(page2) == set(made)


async def test_logged_in_users_keep_only_their_newest_feed_sessions(anon, make_site, tmp, db):
    await register_verify_login(anon, tmp, "alice")
    await create_post(anon, "x")
    bob = await make_site()
    await register_login_unverified(bob, "bob")  # unverified accounts can browse the feed too
    for _ in range(8):  # FEED_SESSIONS_PER_USER default 5
        assert (await anon.get("/")).status_code == 200
        assert (await bob.get("/")).status_code == 200
    r = await anon.get("/")
    newest = re.search(r"/feed\?s=([0-9a-f-]+)", r.text)
    async with db.acquire() as c:
        for name in ("alice", "bob"):
            assert await c.fetchval("SELECT count(*) FROM feed_sessions WHERE user_id=$1", await user_id(db, name)) == 5
        anonymous = await c.fetchval("SELECT count(*) FROM feed_sessions WHERE user_id IS NULL")
    assert anonymous == 0  # logged-in visits never create or join anonymous snapshots
    if newest:  # the current session is one of the kept ones
        assert (await anon.get(f"/feed?s={newest.group(1)}&after=0")).status_code == 200


def test_anon_reuse_window_must_be_shorter_than_the_session_ttl():
    from app.config import Settings
    with pytest.raises(ValueError, match="FEED_ANON_REUSE_WINDOW"):
        Settings(secret_key="k" * 40, database_url=TEST_DB, redis_url=TEST_REDIS, environment="test",
                 feed_session_ttl_seconds=600, feed_anon_reuse_window=600)
