"""Email delivery (Gmail SMTP via STARTTLS) + HTML templates. Credentials only come from settings/env; never logged."""
from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from email.message import EmailMessage as MimeMessage
from pathlib import Path
from typing import Protocol

import aiosmtplib
import httpx

from ..config import Settings
from ..templating import env

log = logging.getLogger("postify.email")


@dataclass
class Email:
    to: str
    subject: str
    text: str
    html: str


class EmailSender(Protocol):
    async def send(self, msg: Email) -> None: ...


class SMTPSender:
    def __init__(self, s: Settings):
        self.s = s

    async def send(self, msg: Email) -> None:
        m = MimeMessage()
        # The SMTP login is often not an address (SendGrid "apikey", SES IAM keys): prefer the configured sender.
        m["From"] = f"{self.s.email_from_name} <{self.s.email_from_address or self.s.smtp_username}>"
        m["To"] = msg.to
        m["Subject"] = msg.subject
        m.set_content(msg.text)
        m.add_alternative(msg.html, subtype="html")
        await aiosmtplib.send(
            m, hostname=self.s.smtp_host, port=self.s.smtp_port, username=self.s.smtp_username,
            password=self.s.smtp_password, start_tls=self.s.smtp_use_tls, timeout=20,
        )


class BrevoSender:
    """HTTPS delivery through Brevo's transactional API (for hosts that block SMTP ports, e.g. Render's free tier).
    The JSON body is an outbound call to a third-party service (infrastructure), not user-facing application communication."""

    def __init__(self, s: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.s = s
        self.transport = transport

    async def send(self, msg: Email) -> None:
        payload = {
            "sender": {"name": self.s.email_from_name, "email": self.s.email_from_address},
            "to": [{"email": msg.to}],
            "subject": msg.subject,
            "htmlContent": msg.html,
            "textContent": msg.text,
        }
        headers = {"api-key": self.s.brevo_api_key, "accept": "application/json"}
        async with httpx.AsyncClient(timeout=20, transport=self.transport) as client:
            resp = await client.post(self.s.brevo_api_url, json=payload, headers=headers)
        resp.raise_for_status()  # response body is never parsed or logged


class NullSender:
    async def send(self, msg: Email) -> None:
        log.info("email suppressed (EMAIL_BACKEND=null)")


class FileSender:
    """Test/dev outbox: writes each email to a file. Never contacts a mail server."""

    def __init__(self, directory: str):
        self.dir = Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)
        self._n = 0

    async def send(self, msg: Email) -> None:
        self._n += 1
        path = self.dir / f"{time.time_ns()}-{self._n}.txt"
        path.write_text(f"To: {msg.to}\nSubject: {msg.subject}\n\n{msg.text}\n\n----HTML----\n{msg.html}\n", encoding="utf-8")


def build_sender(s: Settings) -> EmailSender:
    if s.email_backend == "smtp":
        return SMTPSender(s)
    if s.email_backend == "brevo":
        return BrevoSender(s)
    if s.email_backend == "file":
        return FileSender(s.email_outbox_dir)
    return NullSender()


async def safe_send(sender: EmailSender, msg: Email) -> None:
    """Background-safe: failures are logged without secrets and never break the request."""
    try:
        await sender.send(msg)
    except Exception as exc:
        status = getattr(getattr(exc, "response", None), "status_code", None)  # status code only: never bodies/secrets
        log.error("email delivery failed: %s%s", type(exc).__name__, f" (HTTP {status})" if status else "")


def verification_email(s: Settings, to: str, username: str, token: str, change: bool = False) -> Email:
    link = f"{s.base_url.rstrip('/')}/verify-email?token={token}"
    subject = "Confirm your new Postify email address" if change else "Verify your Postify email address"
    text = f"Hi {username},\n\nConfirm your email address by opening this link (valid for {s.verify_token_ttl_seconds // 3600} hours):\n{link}\n\nIf you did not request this, ignore this message.\n"
    html = env.get_template("email/verify.html").render(username=username, link=link, hours=s.verify_token_ttl_seconds // 3600, change=change)
    return Email(to, subject, text, html)


def reset_email(s: Settings, to: str, username: str, token: str) -> Email:
    link = f"{s.base_url.rstrip('/')}/reset-password?token={token}"
    text = f"Hi {username},\n\nReset your password with this link (valid for {s.reset_token_ttl_seconds // 60} minutes, single use):\n{link}\n\nIf you did not request this, ignore this message.\n"
    html = env.get_template("email/reset.html").render(username=username, link=link, minutes=s.reset_token_ttl_seconds // 60)
    return Email(to, "Reset your Postify password", text, html)


def email_changed_email(to: str, username: str) -> Email:
    """Sent to the PREVIOUS address once an email change is confirmed. The new address is deliberately not shown."""
    text = f"Hi {username},\n\nThe email address of your Postify account was just changed, so messages will no longer be sent to this address. If this was not you, contact us immediately.\n"
    html = env.get_template("email/email_changed.html").render(username=username)
    return Email(to, "Your Postify email address was changed", text, html)


def password_changed_email(to: str, username: str) -> Email:
    text = f"Hi {username},\n\nYour Postify password was just changed and all sessions were signed out. If this was not you, reset your password immediately.\n"
    html = env.get_template("email/password_changed.html").render(username=username)
    return Email(to, "Your Postify password was changed", text, html)
