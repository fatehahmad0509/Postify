"""SMTP is exercised ONLY through a mock of aiosmtplib.send: no real mail is ever sent."""
import logging

import aiosmtplib

from app.config import Settings
from app.services import email_service


def _settings(**kw):
    return Settings(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="k" * 40,
                    smtp_host="smtp.gmail.com", smtp_port=587, smtp_username="support.postify@gmail.com",
                    smtp_password="app-password-placeholder", smtp_use_tls=True, **kw)


async def test_smtp_sender_uses_starttls_gmail_settings_and_multipart(monkeypatch):
    captured = {}

    async def fake_send(message, **kwargs):
        captured["message"], captured["kwargs"] = message, kwargs

    monkeypatch.setattr(aiosmtplib, "send", fake_send)
    s = _settings()
    msg = email_service.verification_email(s, "new@example.com", "alice", "TOKEN123")
    await email_service.SMTPSender(s).send(msg)
    k = captured["kwargs"]
    assert (k["hostname"], k["port"], k["start_tls"], k["username"]) == ("smtp.gmail.com", 587, True, "support.postify@gmail.com")
    m = captured["message"]
    assert m["To"] == "new@example.com" and "support.postify@gmail.com" in m["From"]
    assert m.is_multipart() and {p.get_content_type() for p in m.iter_parts()} == {"text/plain", "text/html"}
    assert "TOKEN123" in m.get_body(("plain",)).get_content() and "TOKEN123" in m.get_body(("html",)).get_content()


async def test_email_failures_are_logged_without_secrets(monkeypatch, caplog):
    async def boom(message, **kwargs):
        raise aiosmtplib.SMTPAuthenticationError(535, "bad credentials app-password-placeholder")

    monkeypatch.setattr(aiosmtplib, "send", boom)
    s = _settings()
    with caplog.at_level(logging.DEBUG):
        await email_service.safe_send(email_service.SMTPSender(s), email_service.reset_email(s, "a@example.com", "alice", "T0K"))
    text = caplog.text
    assert "email delivery failed" in text and "app-password-placeholder" not in text and "T0K" not in text


def test_email_html_templates_escape_username():
    s = _settings()
    msg = email_service.reset_email(s, "a@example.com", "<script>x</script>", "T")
    assert "<script>x</script>" not in msg.html and "&lt;script&gt;" in msg.html


async def test_expired_feed_sessions_purged(db):
    from app.repositories import feed as feed_repo
    async with db.acquire() as c:
        await c.execute("INSERT INTO feed_sessions (audience, expires_at) VALUES ('public', now() - interval '1 hour'), ('public', now() + interval '1 hour')")
        assert await feed_repo.delete_expired(c) == 1
        assert await c.fetchval("SELECT count(*) FROM feed_sessions") == 1


# ---------------- Brevo (HTTPS API) ----------------
import httpx
import pytest
from pydantic import ValidationError


def _brevo_settings(**kw):
    return Settings(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="k" * 40, email_backend="brevo",
                    brevo_api_key="xkeysib-SECRET-KEY", email_from_address="noreply@example.com", email_from_name="Postify", **kw)


async def test_brevo_sender_posts_expected_request():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["headers"], seen["body"] = str(request.url), request.headers, request.content
        return httpx.Response(201, content=b"{}")

    s = _brevo_settings()
    msg = email_service.verification_email(s, "new@example.com", "alice", "TOKEN123")
    await email_service.BrevoSender(s, httpx.MockTransport(handler)).send(msg)
    assert seen["url"] == "https://api.brevo.com/v3/smtp/email"
    assert seen["headers"]["api-key"] == "xkeysib-SECRET-KEY" and seen["headers"]["content-type"] == "application/json"
    body = seen["body"].decode()
    for needle in ('"email":"noreply@example.com"', '"email":"new@example.com"', "TOKEN123", "htmlContent", "textContent", "Verify your Postify"):
        assert needle in body.replace(": ", ":").replace(", ", ","), needle


async def test_brevo_failure_logged_with_status_only(caplog):
    def handler(request):
        return httpx.Response(401, content=b'{"message":"Key not found xkeysib-SECRET-KEY","code":"unauthorized"}')

    s = _brevo_settings()
    with caplog.at_level(logging.DEBUG):
        await email_service.safe_send(email_service.BrevoSender(s, httpx.MockTransport(handler)), email_service.reset_email(s, "a@example.com", "alice", "T0K"))
    assert "HTTPStatusError (HTTP 401)" in caplog.text
    assert "xkeysib-SECRET-KEY" not in caplog.text and "T0K" not in caplog.text and "Key not found" not in caplog.text


def test_brevo_backend_selected_and_validated():
    s = _brevo_settings()
    assert isinstance(email_service.build_sender(s), email_service.BrevoSender)
    base = dict(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="k" * 40, base_url="https://x.example", environment="production")
    with pytest.raises(ValidationError):
        Settings(**base, email_backend="brevo", email_from_address="a@example.com")           # no API key
    with pytest.raises(ValidationError):
        Settings(**base, email_backend="brevo", brevo_api_key="k")                            # no sender
    ok = Settings(**base, email_backend="brevo", brevo_api_key="k", email_from_address="a@example.com")
    assert ok.email_backend == "brevo" and ok.secure_cookies


def test_legacy_smtp_from_name_alias():
    s = Settings(database_url="postgresql://u:p@h/db", redis_url="redis://h/0", secret_key="k" * 40, smtp_from_name="Legacy Name")
    assert s.email_from_name == "Legacy Name"


async def test_brevo_sender_over_a_real_local_http_socket():
    """No mocks: real HTTP request on the wire to a local stand-in for Brevo (never contacts the real service)."""
    import asyncio
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer

    got = {}

    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            got["path"], got["headers"] = self.path, dict(self.headers)
            got["body"] = self.rfile.read(int(self.headers["Content-Length"])).decode()
            self.send_response(201)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        s = _brevo_settings(brevo_api_url=f"http://127.0.0.1:{srv.server_port}/v3/smtp/email")
        msg = email_service.verification_email(s, "new@example.com", "alice", "TOKEN123")
        await email_service.BrevoSender(s).send(msg)
    finally:
        srv.shutdown()
    assert got["path"] == "/v3/smtp/email" and got["headers"]["api-key"] == "xkeysib-SECRET-KEY"
    assert got["headers"]["Content-Type"] == "application/json" and "TOKEN123" in got["body"] and "new@example.com" in got["body"]
