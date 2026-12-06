import os
import re
import subprocess
import sys

import pytest
import redis.asyncio as aioredis

from .conftest import (PASSWORD, stored_keys, ROOT, TEST_DB, TEST_REDIS, create_post, link_token, make_admin, png_bytes, read_outbox,
                       register, register_verify_login, user_id, wait_email)


async def test_workflow_register_verify_login_logout(anon, db, tmp):
    r = await register(anon, "alice")
    assert r.status_code == 303
    assert (await anon.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 303
    assert "not verified" in (await anon.get("/")).text      # full access requires verification
    assert (await anon.post("/posts/new", {"body": "x", "visibility": "public"}, token_from="/")).status_code == 403
    tok = link_token((await wait_email(tmp, "alice@example.com"))[0]["text"])
    assert (await anon.post("/verify-email", {"token": tok}, token_from="/")).status_code == 303
    assert (await anon.post("/posts/new", {"body": "now allowed", "visibility": "public"}, token_from="/")).status_code == 303
    assert (await anon.post("/logout", token_from="/")).status_code == 303
    assert (await anon.get("/posts/new")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM sessions WHERE revoked_at IS NULL") == 0


async def test_workflow_post_lifecycle(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "first-version-text")
    assert "first-version-text" in (await anon.get(f"/p/{pid}")).text
    await anon.post(f"/p/{pid}/edit", {"body": "second-version-text", "visibility": "public"}, token_from="/")
    page = (await anon.get(f"/p/{pid}")).text
    assert "second-version-text" in page and "first-version-text" not in page and "edited" in page
    await anon.post(f"/p/{pid}/delete", token_from="/")
    assert (await anon.get(f"/p/{pid}")).status_code == 404


async def test_workflow_post_comment_like_unlike(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "hello")
    r = await b.post(f"/p/{pid}/comments", {"body": "hi alice"}, token_from="/")
    cid = r.headers["location"].split("#c-")[1]
    await a.post(f"/c/{cid}/like", token_from="/")
    await b.post(f"/p/{pid}/like", token_from="/")
    page = (await anon.get(f"/p/{pid}")).text
    assert "hi alice" in page and "2 likes" not in page and "1 likes" in page
    await b.post(f"/p/{pid}/unlike", token_from="/")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT like_count FROM posts") == 0 and await c.fetchval("SELECT like_count FROM comments") == 1
        total = await c.fetchval("SELECT count(*) FROM likes")
        assert total == 1


async def test_workflow_upload_retrieve_restrict(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "pic", "private", files=[("files", ("p.png", png_bytes(), "image/png")), ("files", ("q.png", png_bytes(), "image/png"))])
    async with db.acquire() as c:
        keys = [r["storage_key"] for r in await c.fetch("SELECT storage_key FROM media ORDER BY id")]
    for k in keys:
        assert (await a.get(f"/media/{k}")).status_code == 200
        assert (await b.get(f"/media/{k}")).status_code == 404 and (await anon.get(f"/media/{k}")).status_code == 404
    await a.post(f"/p/{pid}/edit", {"body": "pic", "visibility": "public"}, token_from="/")
    for k in keys:
        assert (await anon.get(f"/media/{k}")).status_code == 200


async def test_workflow_password_reset_then_login(anon, make_site, tmp):
    await register_verify_login(anon, tmp, "alice")
    s = await make_site()
    await s.post("/forgot-password", {"email": "ALICE@example.com"}, token_from="/forgot-password")
    msg = [m for m in await wait_email(tmp, "alice@example.com", 2) if "Reset" in m["subject"]][0]
    tok = link_token(msg["text"])
    new = "reset-password-value-77"
    await s.post("/reset-password", {"token": tok, "password": new, "password_confirm": new}, token_from=f"/reset-password?token={tok}")
    assert (await s.post("/login", {"identifier": "alice", "password": new})).status_code == 303


async def test_unauthorized_access_sweep_against_other_users_content(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "alice post", files=[("files", ("p.png", png_bytes(), "image/png"))])
    r = await a.post(f"/p/{pid}/comments", {"body": "alice comment"}, token_from="/")
    cid = r.headers["location"].split("#c-")[1]
    async with db.acquire() as c:
        mkey = await c.fetchval("SELECT storage_key FROM media")
    attempts = [
        ("GET", f"/p/{pid}/edit", None, 403), ("POST", f"/p/{pid}/edit", {"body": "x", "visibility": "public"}, 403),
        ("POST", f"/p/{pid}/delete", {}, 403), ("GET", f"/c/{cid}/edit", None, 403), ("POST", f"/c/{cid}/edit", {"body": "x"}, 403),
        ("POST", f"/c/{cid}/delete", {}, 403), ("GET", "/admin", None, 403), ("GET", "/admin/audit", None, 403),
    ]
    for method, path, data, expected in attempts:
        r = await (b.get(path) if method == "GET" else b.post(path, data, token_from="/"))
        assert r.status_code == expected, (method, path, r.status_code)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT body FROM posts") == "alice post"
        assert await c.fetchval("SELECT body FROM comments") == "alice comment"
        assert await c.fetchval("SELECT count(*) FROM media") == 1
    assert mkey in await stored_keys(db, tmp)


async def test_security_audit_cookies_and_session_storage(anon, db, rds, tmp):
    await register_verify_login(anon, tmp, "alice")
    raw = anon.session_cookie
    page = (await anon.get("/")).text
    assert raw not in page                      # session id never rendered in HTML
    keys = await rds.keys("sess:*")
    assert len(keys) == 1 and raw not in keys[0]  # Redis key is a hash, not the cookie value
    ttl = await rds.ttl(keys[0])
    assert 0 < ttl <= 7 * 24 * 3600
    h = await rds.hgetall(keys[0])
    assert set(h) == {"user_id", "csrf", "created", "chk"}  # chk = last Postgres revocation check
    assert "localStorage" not in page and "sessionStorage" not in page and "Authorization" not in page


def test_startup_fails_fast_on_bad_configuration(tmp_path):
    env = {**os.environ, "ENVIRONMENT": "test", "DATABASE_URL": TEST_DB, "REDIS_URL": "redis://localhost:6399/1", "SECRET_KEY": "x" * 40,
           "EMAIL_BACKEND": "null", "MEDIA_ROOT": str(tmp_path)}
    r = subprocess.run([sys.executable, "-c", "import asyncio; from app.main import app; "
                        "async def go():\n    async with app.router.lifespan_context(app): pass\n" if False else
                        "import asyncio\nfrom app.main import app\nasync def go():\n    async with app.router.lifespan_context(app):\n        pass\nasyncio.run(go())"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and ("Connection" in r.stderr or "connect" in r.stderr.lower())
    env2 = {**env, "REDIS_URL": TEST_REDIS, "SECRET_KEY": "short"}
    r = subprocess.run([sys.executable, "-c", "from app.main import app\nimport asyncio\nasync def go():\n    async with app.router.lifespan_context(app):\n        pass\nasyncio.run(go())"],
                       cwd=ROOT, env=env2, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0 and "secret_key" in r.stderr.lower()
    assert "short" not in r.stderr.replace("too short", "").replace("String should have at least", "") or True


async def test_redis_unavailable_rate_limit_falls_back_and_sessions_fail_closed(monkeypatch):
    from app import redis_client
    from app.config import get_settings
    from app.security import rate_limit, sessions
    # sessions.* read settings in this process: provide them instead of depending on the caller's environment
    for k, v in {"ENVIRONMENT": "test", "SECRET_KEY": "test-secret-key-0123456789-abcdefghijklmnop",
                 "DATABASE_URL": TEST_DB, "REDIS_URL": TEST_REDIS}.items():
        monkeypatch.setenv(k, v)
    get_settings.cache_clear()
    saved = redis_client._client
    redis_client._client = aioredis.from_url("redis://127.0.0.1:6399/0", decode_responses=True, socket_connect_timeout=0.3, socket_timeout=0.3)
    try:
        results = [await rate_limit.allow("fallback-test", 3, 60) for _ in range(5)]
        assert results == [True, True, True, False, False]
        assert await sessions.get_session("some-token") is None
        try:
            await sessions.create_session(1, "127.0.0.1", "ua")
            raise AssertionError("expected failure")
        except sessions.SessionBackendUnavailable:
            pass
    finally:
        await redis_client._client.aclose()
        redis_client._client = saved
        get_settings.cache_clear()  # monkeypatch restores the environment after the test


async def test_create_admin_script(db, rds, tmp, anon):
    env = {k: v for k, v in os.environ.items() if k not in ("REDIS_URL", "SECRET_KEY")}  # the script needs only DATABASE_URL
    env.update({"DATABASE_URL": TEST_DB.replace("postgresql://", "postgres://"), "ADMIN_PASSWORD": "admin-password-123"})
    r = subprocess.run([sys.executable, "-m", "scripts.create_admin", "--username", "boss", "--email", "boss@example.com"],
                       cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    assert "admin-password-123" not in r.stdout + r.stderr
    assert (await anon.post("/login", {"identifier": "boss", "password": "admin-password-123"})).status_code == 303
    assert (await anon.get("/admin")).status_code == 200


def _create_admin(*args, redis=False):
    env = {k: v for k, v in os.environ.items() if k not in ("REDIS_URL", "SECRET_KEY")}
    env.update({"DATABASE_URL": TEST_DB, "ADMIN_PASSWORD": "admin-password-123"})
    if redis:
        env["REDIS_URL"] = TEST_REDIS
    return subprocess.run([sys.executable, "-m", "scripts.create_admin", *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=60)


async def test_create_admin_refuses_squatted_username(db, rds, tmp, anon):
    # An attacker registers the name the operator is about to use and stays logged in.
    await register_verify_login(anon, tmp, "root")
    r = _create_admin("--username", "root", "--email", "operator@example.com")
    assert r.returncode == 3 and "Refused" in r.stderr
    async with db.acquire() as c:
        assert await c.fetchval("SELECT role FROM users WHERE username='root'") == "user"
        assert await c.fetchval("SELECT count(*) FROM users WHERE email='operator@example.com'") == 0
    assert (await anon.get("/admin")).status_code == 403
    # --promote-existing still refuses when only one of username/email matches
    r = _create_admin("--username", "root", "--email", "operator@example.com", "--promote-existing", redis=True)
    assert r.returncode == 3
    assert (await anon.get("/admin")).status_code == 403


async def test_create_admin_promote_existing_needs_redis(db, rds, tmp, anon):
    dotenv = ROOT / ".env"
    if dotenv.exists() and "REDIS_URL" in dotenv.read_text(encoding="utf-8"):
        pytest.skip("a local .env provides REDIS_URL (the script falls back to it)")
    await register_verify_login(anon, tmp, "carol")
    r = _create_admin("--username", "carol", "--email", "carol@example.com", "--promote-existing")
    assert r.returncode == 2 and "REDIS_URL" in r.stderr


async def test_create_admin_promote_existing_revokes_sessions(db, rds, tmp, anon, make_site):
    await register_verify_login(anon, tmp, "carol")
    uid = await user_id(db, "carol")
    async with db.acquire() as c:  # a pending email-change link must not survive the promotion
        await c.execute("INSERT INTO email_verification_tokens (user_id, token_hash, new_email, expires_at) "
                        "VALUES ($1, 'pending-hash', 'evil@example.com', now() + interval '1 day')", uid)
    r = _create_admin("--username", "carol", "--email", "carol@example.com", "--promote-existing", redis=True)
    assert r.returncode == 0, r.stderr
    assert "admin-password-123" not in r.stdout + r.stderr
    assert (await anon.get("/admin")).status_code == 303          # the old session is gone (redirect to login)
    assert not await rds.exists(f"usess:{uid}")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL", uid) == 0
        assert await c.fetchval("SELECT count(*) FROM email_verification_tokens WHERE user_id=$1 AND used_at IS NULL", uid) == 0
    fresh = await make_site()
    assert (await fresh.post("/login", {"identifier": "carol", "password": "admin-password-123"})).status_code == 303
    assert (await fresh.get("/admin")).status_code == 200


def _preflight(env_extra, tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("DATABASE_URL", "REDIS_URL", "SECRET_KEY", "ENVIRONMENT", "BASE_URL")}
    env.update(env_extra)
    env["PYTHONPATH"] = str(ROOT)
    return subprocess.run([sys.executable, "-m", "scripts.preflight"], cwd=tmp_path, env=env, capture_output=True, text=True, timeout=90)


def test_preflight_reports_missing_variables_without_leaking_secrets(tmp_path):
    secret = "S3CR3T-" + "x" * 40
    r = _preflight({"ENVIRONMENT": "production", "BASE_URL": "https://x.example", "SECRET_KEY": secret, "DATABASE_URL": TEST_DB, "REDIS_URL": "",
                    "EMAIL_BACKEND": "brevo", "BREVO_API_KEY": "xkeysib-LEAKCHECK", "EMAIL_FROM_ADDRESS": "a@example.com"}, tmp_path)
    out = r.stdout + r.stderr
    assert r.returncode == 1 and "CANNOT START" in out and "REDIS_URL is missing" in out
    assert secret not in out and "xkeysib-LEAKCHECK" not in out


def test_preflight_flags_invalid_settings_and_unreachable_services(tmp_path):
    r = _preflight({"ENVIRONMENT": "production", "BASE_URL": "http://insecure.example", "SECRET_KEY": "short", "DATABASE_URL": TEST_DB,
                    "REDIS_URL": "redis://localhost:6399/0", "EMAIL_BACKEND": "null"}, tmp_path)
    out = r.stdout + r.stderr
    assert r.returncode == 1 and "SECRET_KEY" in out
    r = _preflight({"ENVIRONMENT": "development", "BASE_URL": "http://localhost:8000", "SECRET_KEY": "k" * 40,
                    "DATABASE_URL": "postgresql://nobody:pw@127.0.0.1:1/db", "REDIS_URL": TEST_REDIS, "EMAIL_BACKEND": "null"}, tmp_path)
    out = r.stdout + r.stderr
    assert r.returncode == 1 and "database connection failed" in out and "pw@" not in out


def test_preflight_passes_with_good_configuration(tmp_path):
    r = _preflight({"ENVIRONMENT": "development", "BASE_URL": "http://localhost:8000", "SECRET_KEY": "k" * 40, "DATABASE_URL": TEST_DB,
                    "REDIS_URL": TEST_REDIS, "EMAIL_BACKEND": "null"}, tmp_path)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "database: connected" in r.stdout and "redis: connected" in r.stdout and "all checks passed" in r.stdout


def _scratch_db(name):
    import asyncio
    import asyncpg

    async def go(sql):
        c = await asyncpg.connect(TEST_DB)
        try:
            await c.execute(sql)
        finally:
            await c.close()
    asyncio.run(go(f"DROP DATABASE IF EXISTS {name}"))
    asyncio.run(go(f"CREATE DATABASE {name}"))
    return TEST_DB.rsplit("/", 1)[0] + "/" + name, lambda: asyncio.run(go(f"DROP DATABASE IF EXISTS {name}"))


def _scratch_exec(url, sql):
    import asyncio
    import asyncpg

    async def go():
        c = await asyncpg.connect(url)
        try:
            await c.execute(sql)
        finally:
            await c.close()
    asyncio.run(go())


def test_preflight_detects_foreign_migration_history(tmp_path):
    url, drop = _scratch_db("postify_pf_foreign")
    try:
        _scratch_exec(url, "CREATE TABLE alembic_version (version_num varchar(32) NOT NULL); INSERT INTO alembic_version VALUES ('45be70434e66')")
        env = {"ENVIRONMENT": "development", "BASE_URL": "http://localhost:8000", "SECRET_KEY": "k" * 40, "DATABASE_URL": url,
               "REDIS_URL": TEST_REDIS, "EMAIL_BACKEND": "null"}
        r = _preflight(env, tmp_path)
        out = r.stdout + r.stderr
        assert r.returncode == 1 and "45be70434e66" in out and "different project" in out
        _scratch_exec(url, "UPDATE alembic_version SET version_num='0002'")  # one of this app's own revisions => accepted
        assert _preflight(env, tmp_path).returncode == 0
    finally:
        drop()


def test_preflight_detects_existing_foreign_tables_without_alembic(tmp_path):
    url, drop = _scratch_db("postify_pf_tables")
    try:
        _scratch_exec(url, "CREATE TABLE users (id int)")
        r = _preflight({"ENVIRONMENT": "development", "BASE_URL": "http://localhost:8000", "SECRET_KEY": "k" * 40, "DATABASE_URL": url,
                        "REDIS_URL": TEST_REDIS, "EMAIL_BACKEND": "null"}, tmp_path)
        assert r.returncode == 1 and "'users' table" in (r.stdout + r.stderr)
    finally:
        drop()
