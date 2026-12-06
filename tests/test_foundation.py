import json
import os
import re
from pathlib import Path

import pytest
from pydantic import ValidationError

from .conftest import ROOT



@pytest.mark.parametrize("hops, xff, peer, expected", [
    (0, "203.0.113.9", "10.0.0.5", "10.0.0.5"),                       # default: header ignored entirely
    (1, "203.0.113.9", "10.0.0.5", "203.0.113.9"),                    # Render: one appended entry
    (1, "6.6.6.6, 203.0.113.9", "10.0.0.5", "203.0.113.9"),           # client-supplied left entry is ignored
    (2, "6.6.6.6, 203.0.113.9, 10.1.1.1", "10.0.0.5", "203.0.113.9"),
    (2, "203.0.113.9", "10.0.0.5", "10.0.0.5"),                       # fewer entries than hops: fall back to peer
    (1, "not-an-ip", "10.0.0.5", "10.0.0.5"),
    (1, None, "10.0.0.5", "10.0.0.5"),
])
def test_client_ip_only_trusts_configured_proxy_hops(monkeypatch, hops, xff, peer, expected):
    from types import SimpleNamespace

    from starlette.requests import Request

    import app.config
    from app.util import client_ip
    monkeypatch.setattr(app.config, "get_settings", lambda: SimpleNamespace(trusted_proxy_hops=hops))
    headers = [(b"x-forwarded-for", xff.encode())] if xff else []
    req = Request({"type": "http", "method": "GET", "path": "/", "headers": headers, "client": (peer, 1234)})
    assert client_ip(req) == expected


async def test_healthz_plain_text(anon):
    r = await anon.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"
    assert r.headers["content-type"].startswith("text/plain")


async def test_security_headers_present(anon):
    r = await anon.get("/")
    h = r.headers
    assert h["x-content-type-options"] == "nosniff"
    assert h["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in h["content-security-policy"]
    assert "script-src 'self'" in h["content-security-policy"] and "unsafe-inline" not in h["content-security-policy"]
    assert h["referrer-policy"] == "same-origin"
    assert h["cache-control"] == "no-store"
    assert "access-control-allow-origin" not in h  # no CORS


async def test_json_request_rejected_415(anon):
    r = await anon.c.post("/login", content=json.dumps({"identifier": "a", "password": "b"}), headers={"content-type": "application/json"})
    assert r.status_code == 415 and r.headers["content-type"].startswith("text/plain")


async def test_no_content_type_post_rejected(anon):
    r = await anon.c.post("/login", content=b"")
    assert r.status_code == 415


async def test_no_openapi_or_docs(anon):
    for p in ("/openapi.json", "/docs", "/redoc"):
        r = await anon.get(p)
        assert r.status_code == 404 and "json" not in r.headers["content-type"]


async def test_responses_are_never_json(anon):
    for p in ("/", "/login", "/register", "/nope", "/healthz", "/p/doesnotexist", "/u/ghost", "/admin"):
        r = await anon.get(p)
        assert "json" not in r.headers.get("content-type", ""), p


async def test_unknown_route_html_404(anon):
    r = await anon.get("/definitely-missing")
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/html")


async def test_method_not_allowed_plain_text(anon):
    r = await anon.c.put("/login", data={"a": "b"})
    assert r.status_code == 405 and r.headers["content-type"].startswith("text/plain")


async def test_oversized_request_413(anon):
    r = await anon.c.post("/login", content=b"a=" + b"x" * 2_100_000, headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


async def test_csrf_required_on_post(anon):
    r = await anon.post_nocsrf("/login", {"identifier": "x", "password": "y"})
    assert r.status_code == 403


async def test_csrf_rejects_forged_token(anon):
    await anon.token("/login")  # obtain cookie
    r = await anon.c.post("/login", data={"identifier": "x", "password": "y", "csrf_token": "forged.token"})
    assert r.status_code == 403


async def test_static_css_served(anon):
    r = await anon.get("/static/style.css")
    assert r.status_code == 200 and "text/css" in r.headers["content-type"]


async def test_migrations_created_all_tables(db):
    async with db.acquire() as c:
        names = {r["tablename"] for r in await c.fetch("SELECT tablename FROM pg_tables WHERE schemaname='public'")}
    expected = {"users", "user_profiles", "sessions", "email_verification_tokens", "password_reset_tokens", "posts", "media",
                "comments", "likes", "reports", "admin_audit_logs", "feed_sessions", "feed_session_posts", "alembic_version"}
    assert expected <= names


async def test_audit_log_is_append_only(db):
    async with db.acquire() as c:
        await c.execute("INSERT INTO admin_audit_logs (action, target_type, target_id) VALUES ('x','y','1')")
        with pytest.raises(Exception, match="append-only"):
            await c.execute("UPDATE admin_audit_logs SET action='z'")
        with pytest.raises(Exception, match="append-only"):
            await c.execute("DELETE FROM admin_audit_logs")


def test_settings_validation(monkeypatch):
    from app.config import Settings
    base = dict(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="x" * 40)
    Settings(**base)
    with pytest.raises(ValidationError):
        Settings(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="short")
    with pytest.raises(ValidationError):
        Settings(**base, environment="production", email_backend="smtp", base_url="https://x.example")  # no smtp creds
    with pytest.raises(ValidationError):
        Settings(**base, environment="production", email_backend="smtp", base_url="http://x.example", smtp_host="h", smtp_username="u", smtp_password="p")
    ok = Settings(**base, environment="production", email_backend="smtp", base_url="https://x.example", smtp_host="smtp.gmail.com",
                  smtp_username="support.postify@gmail.com", smtp_password="p")
    assert ok.secure_cookies and ok.session_cookie.startswith("__Host-")
    with pytest.raises(ValidationError):
        Settings(**base, environment="production", email_backend="file", base_url="https://x.example")


def test_no_string_built_sql():
    """Static check: SQL passed to asyncpg is never built with f-strings, % or + concatenation of variables."""
    bad = re.compile(r"""\.(execute|fetch|fetchrow|fetchval)\(\s*(f["']|["'][^"']*["']\s*%|[a-z_]+\s*\+)""")
    for f in list((ROOT / "app").rglob("*.py")):
        for i, line in enumerate(f.read_text().splitlines(), 1):
            assert not bad.search(line), f"{f}:{i}: {line}"


def test_no_json_in_application_code():
    """Application communication code must not use JSON bodies/responses."""
    for f in (ROOT / "app").rglob("*.py"):
        src = f.read_text()
        assert "JSONResponse" not in src and "ORJSONResponse" not in src, f
        assert "import json" not in src and "response.json" not in src, f
    assert "jwt" not in (ROOT / "requirements.txt").read_text().lower()


def test_env_not_committed():
    gi = (ROOT / ".gitignore").read_text().splitlines()
    assert ".env" in gi
    example = (ROOT / ".env.example").read_text()
    assert "SMTP_PASSWORD=" in example and not re.search(r"SMTP_PASSWORD=\S", example)


def test_postgres_scheme_is_normalised():
    from app.config import Settings
    s = Settings(database_url="postgres://u:p@h/db", redis_url="redis://h/0", secret_key="x" * 40)
    assert s.database_url == "postgresql://u:p@h/db"


def test_env_example_is_loadable_when_copied(tmp_path, monkeypatch):
    """Copying .env.example to .env and filling in SECRET_KEY must produce valid settings (no empty-value parse errors)."""
    from app.config import Settings
    text = (ROOT / ".env.example").read_text().replace("SECRET_KEY=\n", "SECRET_KEY=" + "k" * 40 + "\n")
    p = tmp_path / ".env"
    p.write_text(text)
    keys = ("ENVIRONMENT", "DATABASE_URL", "REDIS_URL", "SECRET_KEY", "COOKIE_SECURE", "EMAIL_BACKEND", "BASE_URL", "SMTP_PASSWORD", "BREVO_API_KEY", "EMAIL_FROM_ADDRESS")
    for k in keys:
        monkeypatch.delenv(k, raising=False)
    s = Settings(_env_file=str(p))
    assert s.environment == "development" and s.email_backend == "null" and s.storage_backend == "database" and s.smtp_password == ""
    assert s.cookie_secure is None and s.secure_cookies is False


def test_dsn_helpers_for_hosted_postgres():
    from app.dsn import is_pooler, normalise_dsn
    neon = "postgres://neondb_owner:p%40ss@ep-cool-123-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require&channel_binding=require"
    out = normalise_dsn(neon)
    assert out == "postgresql://neondb_owner:p%40ss@ep-cool-123-pooler.eu-central-1.aws.neon.tech/neondb?sslmode=require"
    assert is_pooler(out) and not is_pooler("postgresql://u:p@ep-cool-123.eu-central-1.aws.neon.tech/neondb?sslmode=require")
    assert normalise_dsn("postgresql://u:p@h/db") == "postgresql://u:p@h/db"
    from app.config import Settings
    assert "channel_binding" not in Settings(database_url=neon, redis_url="redis://h/0", secret_key="k" * 40).database_url
