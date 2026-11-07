"""CSRF helpers. Authenticated requests use a per-session secret; anonymous forms use a signed double-submit cookie."""
from __future__ import annotations

import hashlib
import hmac
import secrets


def _sig(raw: str, secret: str) -> str:
    return hmac.new(secret.encode(), raw.encode(), hashlib.sha256).hexdigest()


def new_anon_token(secret: str) -> str:
    raw = secrets.token_urlsafe(24)
    return f"{raw}.{_sig(raw, secret)}"


def valid_anon_token(token: str | None, secret: str) -> bool:
    if not token or "." not in token:
        return False
    raw, sig = token.rsplit(".", 1)
    return hmac.compare_digest(sig, _sig(raw, secret))


def tokens_match(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    return hmac.compare_digest(a.encode(), b.encode())
