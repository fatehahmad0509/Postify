"""Regression tests for the code-review fixes (see changes.md, section 6)."""
import os
import subprocess
import sys

import pytest
import redis.asyncio as aioredis
from pydantic import ValidationError

from app.config import Settings
from app.services import email_service
from app.util import hash_token

from .conftest import PASSWORD, ROOT, TEST_DB, TEST_REDIS, link_token, register_verify_login, user_id, wait_email

NEW = "a-totally-new-password"


async def _start_email_change(site, tmp, to="evil@example.com") -> str:
    r = await site.post("/settings/email", {"new_email": to, "email_password": PASSWORD}, token_from="/settings")
    assert r.status_code == 303, r.text
    return link_token((await wait_email(tmp, to))[-1]["text"])


async def _email(db, username):
    async with db.acquire() as c:
        return await c.fetchval("SELECT email::text FROM users WHERE username=$1", username)


# ---------- 1. password change / reset cancels pending email-change links ----------

async def test_password_change_cancels_pending_email_change(anon, make_site, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    attacker = await make_site()  # has the victim's password and a session
    assert (await attacker.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 303
    tok = await _start_email_change(attacker, tmp)
    r = await anon.post("/settings/password", {"current_password": PASSWORD, "new_password": NEW, "new_password_confirm": NEW},
                        token_from="/settings")
    assert r.status_code == 303
    r = await attacker.post("/verify-email", {"token": tok}, token_from="/login")
    assert r.status_code == 400
    assert await _email(db, "alice") == "alice@example.com"


async def test_password_reset_cancels_pending_email_change(anon, make_site, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    tok = await _start_email_change(anon, tmp)
    other = await make_site()
    await other.post("/forgot-password", {"email": "alice@example.com"}, token_from="/forgot-password")
    reset = link_token([m for m in await wait_email(tmp, "alice@example.com", 2) if "Reset" in m["subject"]][-1]["text"])
    r = await other.post("/reset-password", {"token": reset, "password": NEW, "password_confirm": NEW}, token_from=f"/reset-password?token={reset}")
    assert r.status_code == 303
    assert (await other.post("/verify-email", {"token": tok}, token_from="/login")).status_code == 400
    assert await _email(db, "alice") == "alice@example.com"


async def test_confirmed_email_change_cancels_reset_links_sent_to_old_address(anon, make_site, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    other = await make_site()
    await other.post("/forgot-password", {"email": "alice@example.com"}, token_from="/forgot-password")
    reset = link_token([m for m in await wait_email(tmp, "alice@example.com", 2) if "Reset" in m["subject"]][-1]["text"])
    tok = await _start_email_change(anon, tmp, "new@example.com")
    assert (await anon.post("/verify-email", {"token": tok}, token_from="/")).status_code == 303
    assert await _email(db, "alice") == "new@example.com"
    r = await other.post("/reset-password", {"token": reset, "password": NEW, "password_confirm": NEW}, token_from="/login")
    assert r.status_code == 400


async def test_password_change_keeps_first_time_verification_link(anon, db, tmp):
    # Only email *changes* are cancelled; an unverified user's own verification link keeps working.
    from .conftest import register
    await register(anon, "bob")
    vtok = link_token((await wait_email(tmp, "bob@example.com"))[-1]["text"])
    assert (await anon.post("/login", {"identifier": "bob", "password": PASSWORD})).status_code == 303
    r = await anon.post("/settings/password", {"current_password": PASSWORD, "new_password": NEW, "new_password_confirm": NEW},
                        token_from="/settings")
    assert r.status_code == 303
    assert (await anon.post("/verify-email", {"token": vtok}, token_from="/")).status_code == 303


# ---------- 2. a revocation that missed Redis is still enforced ----------

async def test_session_revoked_in_postgres_is_rejected_after_check_interval(anon, make_site, db, rds, tmp):
    await register_verify_login(anon, tmp, "alice")
    keep = await make_site()
    assert (await keep.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 303
    h_dead, h_keep = hash_token(anon.session_cookie), hash_token(keep.session_cookie)
    # State left behind by a revocation whose Redis delete failed: Postgres says revoked, Redis key still there.
    async with db.acquire() as c:
        await c.execute("UPDATE sessions SET revoked_at=now() WHERE session_hash=$1", h_dead)
    assert await rds.exists(f"sess:{h_dead}")
    for h in (h_dead, h_keep):
        await rds.hset(f"sess:{h}", "chk", 0)  # the periodic check is due
    assert (await anon.get("/settings")).status_code == 303   # rejected
    assert not await rds.exists(f"sess:{h_dead}")            # and cleaned out of Redis
    assert (await keep.get("/settings")).status_code == 200   # a live session passes the check
    assert int(await rds.hget(f"sess:{h_keep}", "chk")) > 0


async def test_revoke_all_marks_postgres_even_when_redis_is_down(anon, db, rds, tmp):
    from app import db as app_db
    from app import redis_client
    from app.security import sessions
    await register_verify_login(anon, tmp, "alice")
    uid = await user_id(db, "alice")
    await app_db.init_pool(TEST_DB, max_size=2)
    saved = redis_client._client
    redis_client._client = aioredis.from_url("redis://127.0.0.1:6399/0", decode_responses=True,
                                             socket_connect_timeout=0.3, socket_timeout=0.3)
    try:
        assert await sessions.revoke_all_for_user(uid) is False
    finally:
        await redis_client._client.aclose()
        redis_client._client = saved
        await app_db.close_pool()
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL", uid) == 0
    await rds.hset(f"sess:{hash_token(anon.session_cookie)}", "chk", 0)
    assert (await anon.get("/settings")).status_code == 303


# ---------- 5. create_admin --promote-existing never promotes when Redis fails ----------

def _create_admin(*args, redis_url):
    env = {k: v for k, v in os.environ.items() if k not in ("REDIS_URL", "SECRET_KEY")}
    env.update({"DATABASE_URL": TEST_DB, "ADMIN_PASSWORD": "admin-password-123", "REDIS_URL": redis_url})
    return subprocess.run([sys.executable, "-m", "scripts.create_admin", *args], cwd=ROOT, env=env,
                          capture_output=True, text=True, timeout=90)


async def test_promote_existing_redis_failure_does_not_grant_admin(anon, make_site, db, rds, tmp):
    await register_verify_login(anon, tmp, "carol")
    uid = await user_id(db, "carol")
    args = ("--username", "carol", "--email", "carol@example.com", "--promote-existing")
    r = _create_admin(*args, redis_url="redis://127.0.0.1:6399/0")
    assert r.returncode == 4 and "NOT promoted" in r.stderr, r.stderr
    async with db.acquire() as c:
        assert await c.fetchval("SELECT role FROM users WHERE id=$1", uid) == "user"
        assert await c.fetchval("SELECT count(*) FROM sessions WHERE user_id=$1 AND revoked_at IS NULL", uid) == 0
    assert (await anon.get("/admin")).status_code in (303, 403)   # the old session never reaches /admin
    await rds.hset(f"sess:{hash_token(anon.session_cookie)}", "chk", 0)
    assert (await anon.get("/settings")).status_code == 303       # and dies at its next revocation check
    r = _create_admin(*args, redis_url=TEST_REDIS)                 # re-run once Redis is reachable
    assert r.returncode == 0, r.stderr
    fresh = await make_site()
    assert (await fresh.post("/login", {"identifier": "carol", "password": "admin-password-123"})).status_code == 303
    assert (await fresh.get("/admin")).status_code == 200


# ---------- 4. SMTP From uses the configured sender address ----------

def _smtp(**kw):
    base = dict(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="k" * 40,
                smtp_host="smtp.sendgrid.net", smtp_password="pw")
    return Settings(**{**base, **kw})


async def test_smtp_from_prefers_email_from_address(monkeypatch):
    import aiosmtplib
    captured = {}

    async def fake_send(message, **kwargs):
        captured["m"], captured["k"] = message, kwargs

    monkeypatch.setattr(aiosmtplib, "send", fake_send)
    s = _smtp(smtp_username="apikey", email_from_address="noreply@postify.example")
    await email_service.SMTPSender(s).send(email_service.reset_email(s, "a@example.com", "alice", "T"))
    assert "<noreply@postify.example>" in captured["m"]["From"] and captured["k"]["username"] == "apikey"
    s = _smtp(smtp_username="me@gmail.com")  # unchanged fallback when no sender address is configured
    await email_service.SMTPSender(s).send(email_service.reset_email(s, "a@example.com", "alice", "T"))
    assert "<me@gmail.com>" in captured["m"]["From"]


def test_production_smtp_requires_an_address_for_from():
    prod = dict(environment="production", base_url="https://x.example")
    with pytest.raises(ValidationError, match="EMAIL_FROM_ADDRESS"):
        _smtp(smtp_username="apikey", **prod)
    assert _smtp(smtp_username="apikey", email_from_address="noreply@x.example", **prod).email_backend == "smtp"
    assert _smtp(smtp_username="me@gmail.com", **prod).email_backend == "smtp"


# ---------- 3. docker-compose outbox is a named volume ----------

def test_compose_outbox_is_not_a_host_bind_mount():
    text = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "- ./outbox:" not in text
    assert "- outbox:/app/outbox" in text and "\n  outbox:" in text.split("\nvolumes:")[-1]
