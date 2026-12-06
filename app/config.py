"""Configuration loaded from environment / .env and validated at startup (fail fast)."""
from __future__ import annotations

import functools

from pydantic import AliasChoices, Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore", case_sensitive=False, env_ignore_empty=True)

    environment: str = Field("development", pattern="^(development|test|production)$")
    base_url: str = "http://localhost:8000"
    secret_key: str = Field(min_length=32)
    database_url: str = Field(min_length=10)
    redis_url: str = Field(min_length=8)
    db_pool_max: int = 10
    # Number of reverse proxies in front of the app that APPEND to X-Forwarded-For. 0 = ignore the header and use the
    # TCP peer address. The client IP is taken that many entries from the right, because everything to the left of
    # the entry written by your own proxy is client-controlled.
    trusted_proxy_hops: int = Field(0, ge=0, le=5)

    # sessions / cookies
    session_cookie_name: str = "postify_session"
    session_ttl_seconds: int = 7 * 24 * 3600
    session_absolute_max_seconds: int = 30 * 24 * 3600
    cookie_secure: bool | None = None
    anon_csrf_cookie_name: str = "postify_csrf"

    # tokens
    verify_token_ttl_seconds: int = 24 * 3600
    reset_token_ttl_seconds: int = 3600

    # email
    email_backend: str = Field("smtp", pattern="^(smtp|brevo|null|file)$")
    email_outbox_dir: str = "./outbox"
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_use_tls: bool = True
    email_from_name: str = Field("Postify", validation_alias=AliasChoices("email_from_name", "smtp_from_name"))
    email_from_address: str = ""  # sender address (must be verified at the provider); SMTP falls back to smtp_username
    brevo_api_key: str = ""
    brevo_api_url: str = "https://api.brevo.com/v3/smtp/email"

    # uploads
    storage_backend: str = Field("database", pattern="^(database|local)$")  # database = bytea in PostgreSQL
    media_root: str = "./media_store"  # only used when STORAGE_BACKEND=local
    max_image_bytes: int = 5 * 1024 * 1024
    max_request_bytes: int = 20 * 1024 * 1024
    # Body cap for urlencoded forms and for every POST without a logged-in session (no anonymous route accepts files).
    # The form parser holds such bodies in memory, so only multipart uploads of logged-in users get MAX_REQUEST_BYTES.
    max_form_bytes: int = Field(256 * 1024, ge=64 * 1024)
    max_post_media: int = 4
    max_image_pixels: int = 40_000_000

    # feed
    feed_page_size: int = 20
    feed_snapshot_cap: int = 1000
    feed_session_ttl_seconds: int = 2 * 3600
    # A feed start stores up to FEED_SNAPSHOT_CAP rows (~180 KiB at 1000 posts) for the whole TTL, so live snapshots are
    # bounded: each account keeps its newest FEED_SESSIONS_PER_USER, and anonymous visitors share a pool of at most
    # FEED_ANON_POOL new snapshots per FEED_ANON_REUSE_WINDOW (anonymous snapshots hold only public posts).
    feed_sessions_per_user: int = Field(5, ge=1)
    feed_anon_pool: int = Field(20, ge=1)
    feed_anon_reuse_window: int = Field(600, ge=60)

    # rate limits (count per window seconds)
    rl_login_ip: int = 30
    rl_login_ident: int = 5  # wrong passwords per (identifier, IP) per window
    rl_login_ident_global: int = 100  # wrong passwords per identifier from all IPs together per window
    rl_login_window: int = 900
    rl_register_ip: int = 10
    rl_register_window: int = 3600
    rl_reset_ip: int = 10
    rl_reset_ident: int = 3
    rl_reset_window: int = 3600
    rl_resend: int = 3
    rl_report: int = 10
    rl_report_window: int = 3600
    rl_write: int = 60  # posts/comments per user per window
    rl_write_window: int = 600
    rl_profile: int = 20  # profile saves (avatar uploads) per user per window; open to unverified accounts
    rl_profile_window: int = 600
    # Stored upload bytes per user per window (posts, comments, avatars). Without a byte budget, RL_WRITE x
    # MAX_REQUEST_BYTES lets one account store gigabytes per hour and fill the database (STORAGE_BACKEND=database) or disk.
    rl_upload_bytes: int = 250 * 1024 * 1024
    rl_upload_window: int = 24 * 3600

    @field_validator("database_url")
    @classmethod
    def _normalise_db_url(cls, v: str) -> str:
        # Hosted providers hand out postgres:// URLs and libpq-only options (e.g. Neon's channel_binding=require)
        from .dsn import normalise_dsn
        return normalise_dsn(v)

    @property
    def secure_cookies(self) -> bool:
        return self.cookie_secure if self.cookie_secure is not None else self.environment == "production"

    @property
    def is_production(self) -> bool:
        return self.environment == "production"

    @model_validator(mode="after")
    def _check(self) -> "Settings":
        if self.is_production:
            if self.secret_key.lower().startswith(("dev", "change")) or "change" in self.secret_key.lower():
                raise ValueError("SECRET_KEY looks like a placeholder")
            if not self.base_url.startswith("https://"):
                raise ValueError("BASE_URL must be https in production")
            if self.email_backend not in ("smtp", "brevo"):
                raise ValueError("EMAIL_BACKEND must be 'smtp' or 'brevo' in production")
            if not self.secure_cookies:
                raise ValueError("COOKIE_SECURE must not be disabled in production")
        if self.email_backend == "brevo":
            missing = [n for n in ("brevo_api_key", "email_from_address") if not getattr(self, n)]
            if missing and self.environment != "test":
                raise ValueError("Missing email settings: " + ", ".join(m.upper() for m in missing))
        if self.email_backend == "smtp":
            missing = [n for n in ("smtp_host", "smtp_username", "smtp_password") if not getattr(self, n)]
            if missing and self.is_production:
                raise ValueError("Missing SMTP settings: " + ", ".join(m.upper() for m in missing))
            if self.is_production and "@" not in (self.email_from_address or self.smtp_username):
                raise ValueError("EMAIL_FROM_ADDRESS must be set when SMTP_USERNAME is not an email address")
        if self.max_request_bytes < self.max_image_bytes:
            raise ValueError("MAX_REQUEST_BYTES must be >= the largest per-file limit")
        if self.rl_upload_bytes < self.max_image_bytes:
            raise ValueError("RL_UPLOAD_BYTES must be >= the largest per-file limit")
        if self.feed_anon_reuse_window >= self.feed_session_ttl_seconds:
            raise ValueError("FEED_ANON_REUSE_WINDOW must be shorter than FEED_SESSION_TTL_SECONDS")
        return self

    @property
    def session_cookie(self) -> str:
        # __Host- prefix requires Secure, Path=/ and no Domain; only valid when Secure is on.
        return ("__Host-" + self.session_cookie_name) if self.secure_cookies else self.session_cookie_name


@functools.lru_cache
def get_settings() -> Settings:
    return Settings()  # type: ignore[call-arg]
