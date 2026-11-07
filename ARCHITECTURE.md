# Postify backend architecture

## Stack
Python 3.12 · FastAPI (HTML/redirect/plain-text only; OpenAPI/Swagger/ReDoc disabled because they are JSON) · AsyncPG (all runtime SQL,
parameterised) · PostgreSQL 16 · Redis 7 · Pydantic Settings (config) · Alembic (migrations; raw DDL, run through psycopg2 – the only
non-AsyncPG DB driver, used for migrations exclusively) · Jinja2 (autoescape on) · argon2-cffi · aiosmtplib · Pillow + `filetype` (upload validation).
Tests: pytest, pytest-asyncio, HTTPX against a real uvicorn subprocess. No ORM. No JWT. No JSON for application communication.

## Layers
`routes/` (parse forms, call services, render/redirect; no SQL) → `services/` (business rules, authorization, transactions) →
`repositories/` (parameterised AsyncPG SQL only). Cross-cutting: `web.py` (request context, CSRF, auth dependencies, render helpers),
`security/` (passwords, csrf, sessions, rate limiting, account cache), `storage/` (media backends), `main.py` (middleware, error handling, lifespan).

```
app/  main.py config.py db.py redis_client.py web.py errors.py util.py templating.py
      security/{passwords,csrf,sessions,accounts,rate_limit}.py
      repositories/{users,profiles,tokens,posts,comments,media,likes,reports,audit,feed,admin}.py
      services/{auth,profile,post,like,report,admin,feed,media,email}_service.py forms.py visibility.py
      routes/{misc,auth,feed,profiles,posts,media,reports,admin}.py
      storage/{base,local,database}.py   templates/{pages,fragments,email}   static/style.css
migrations/versions/0001_initial.py   scripts/create_admin.py   tests/
```

## Request / response conventions
* Requests: `application/x-www-form-urlencoded` (forms) or `multipart/form-data` (uploads). A middleware rejects any other POST content type with `415 text/plain`, requires `Content-Length` (411) and enforces `MAX_REQUEST_BYTES` (413). Only GET/HEAD/POST exist (405 otherwise).
* Responses: HTML pages, HTML fragments (`/feed?fragment=1`, like buttons when `HX-Request` is present), 303 redirects (post/redirect/get), plain text (`/healthz`, middleware errors). Errors render `pages/error.html`; unexpected exceptions return plain text with a request id and are logged without bodies/secrets.
* Notices after redirects use `?notice=<key>` mapped to fixed server-side strings (never reflected text).

## Authentication & sessions
* Session id = `secrets.token_urlsafe(32)`; cookie value is the raw id, **Redis key and `sessions.session_hash` are SHA-256 of it** (a Redis/DB dump cannot be replayed).
* Redis hash `sess:<hash>` {user_id, csrf, created}, idle TTL `SESSION_TTL_SECONDS` (sliding), absolute cap `SESSION_ABSOLUTE_MAX_SECONDS`; `usess:<uid>` set enables revoke-all. PostgreSQL `sessions` mirrors creation/revocation for audit.
* Cookie: `HttpOnly`, `SameSite=Lax`, `Path=/`, `Max-Age`; `Secure` and the `__Host-` prefix in production.
* A new session id is minted on login, password change, password reset (all old sessions revoked), email verification by the logged-in user, and suspension (sessions revoked). Pre-login cookies are never promoted → no fixation. Logout revokes server-side and clears the cookie.
* CSRF: authenticated forms carry the per-session secret; anonymous forms (login, register, forgot/reset) use a signed double-submit cookie. Checked on every POST in `web.post_ctx` with constant-time comparison.
* Passwords: Argon2id, rehash-on-login when parameters change, timing equalisation for unknown users, generic login error, rate limits per IP and per identifier.
* Tokens (verify/reset): 256-bit random, stored as SHA-256, expiring, single use via atomic `UPDATE … WHERE used_at IS NULL AND expires_at > now() RETURNING`. GET of the verify link does not consume it (mail scanners); the confirm POST does.
* Account cache: `acct:<id>` (role/status/verified/display name, 300 s) invalidated on every change. **Admin routes never trust it**: role/status are re-read from PostgreSQL per request.

## Authorization model
`services/visibility.can_view`: effective visibility = most restrictive of item visibility and owner profile visibility (`public` < `members` < `private`); owner always sees own content; admin sees everything (moderation); suspended/removed content is hidden from everyone else. Not-visible ⇒ **404**. Mutations check ownership in the service **and** in SQL (`WHERE public_id=$1 AND author_id=$2`). No route accepts a user id for profile edits.

## Feed: randomized, stable pagination
`GET /` creates a `feed_sessions` row and snapshots a random ordering of eligible posts in one `INSERT … SELECT row_number() OVER (ORDER BY random())` into `feed_session_posts(feed_session_id, position, post_id)` (capped at `FEED_SNAPSHOT_CAP`=1000). A page is a keyset read `position > :after ORDER BY position LIMIT 20`, so pages are stable, never repeat, and concurrent requests read an immutable snapshot. Eligibility is re-checked at read time (posts that become private/removed/suspended vanish). Sessions expire after `FEED_SESSION_TTL_SECONDS` (2 h); expired/unknown/foreign ids redirect to `/`; a background task purges expired rows. `POST /feed/refresh` (or visiting `/`) starts a new ordering; starts are rate limited.
Trade-offs: (+) correct, simple, no per-request randomness, cheap pages; (−) up to 1000 small rows written per feed start (mitigated by cap, expiry, cleanup, rate limit), posts created after the snapshot appear only in the next session. Rejected alternative: seeded hash ordering without a snapshot (cheaper but unstable when posts change; the spec asks for a database-backed mechanism).

## Media
Metadata in `media`; bytes via the `Storage` interface (`save/delete/exists/response`), selected by `STORAGE_BACKEND`: **`database` (default)** keeps the bytes in `media_blobs.data` (`bytea`, migration 0002; a separate table so metadata/feed queries never load blobs; `STORAGE EXTERNAL` to skip pointless compression of already-compressed formats), **`local`** writes files under `MEDIA_ROOT`. Object storage can be added by implementing the same interface. Database backend notes: blobs are inserted before the metadata row (same as files), so a periodic sweeper deletes blobs without a `media` row after 1 hour; the media route authorises first and only then reads the bytes; HTTP `Range` requests (needed for video seeking, e.g. Safari) are answered with `substring()` so partial reads do not load the whole file; the cost is database growth, larger backups and a database read per media request. Validation: size caps per kind (and request cap), allowlist by **magic bytes** (`filetype`; browser MIME/extension ignored): JPEG/PNG/WebP/GIF/MP4/WebM; images are fully decoded by Pillow (decompression-bomb limit), EXIF stripped and re-encoded (GIFs kept as validated); random 128-bit hex names with extension from the detected type; strict key regex + resolved-path check (no traversal; keys are also constrained by a CHECK on `media_blobs`); media is served only through `/media/{key}` after the same visibility check as the parent post/comment/profile, with `nosniff` and `Content-Security-Policy: default-src 'none'; sandbox`. SVG/HTML/executables are rejected by construction. Stored objects are removed when posts/comments/avatars are deleted; objects written before a failed DB transaction are cleaned up.

## Email (Gmail SMTP)
`SMTPSender` → `aiosmtplib.send(hostname=SMTP_HOST, port=587, start_tls=SMTP_USE_TLS, username, password)`, multipart text + HTML (Jinja templates, autoescaped), sent as background tasks; failures logged by exception type only. Credentials come only from environment/.env (never logged, never in responses). `EMAIL_BACKEND` = `smtp` | `brevo` (HTTPS call to Brevo's transactional API with `BREVO_API_KEY` + `EMAIL_FROM_ADDRESS`; for hosts that block SMTP ports such as Render's free tier; the JSON body is an outbound third-party call, not user-facing communication) | `null` | `file` (tests: writes to an outbox directory, never contacts a server). Production requires `smtp` or `brevo`. Delivery failures are logged as exception type (+ HTTP status) only. Account emails: verification (also for email change), password reset, password-changed notice.

## Redis unavailability
Startup fails fast if Redis is unreachable. At runtime: sessions fail closed (treated as logged out; login returns 503), account cache falls back to PostgreSQL, rate limiting falls back to an in-process limiter (per-process counters).

## Security controls summary
Parameterised SQL (a test statically rejects string-built SQL) · Jinja2 autoescape + CSP without inline script/style + `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS (production) · CSRF on all POSTs · ownership/visibility checks everywhere (IDOR) · Argon2id + rate limits · upload validation as above · no CORS headers (same-origin HTML app) · open-redirect-safe `next` · generic errors with request ids · append-only audit log enforced by a database trigger.

## Database
Tables: users, user_profiles, sessions, email_verification_tokens, password_reset_tokens, posts, media, comments, likes, reports, admin_audit_logs, plus feed_sessions, feed_session_posts and media_blobs (media bytes when `STORAGE_BACKEND=database`). PK/FK, unique, check constraints and indexes are defined in `migrations/versions/0001_initial.py` and `0002_media_blobs.py`. Public identifiers for posts/comments are random 12-character ids (no enumeration). Like counters are denormalised and updated in the same transaction as the like row (`ON CONFLICT DO NOTHING RETURNING`). Reports keep a text snapshot of the reported content and use partial unique indexes to block duplicate open reports.

## Configuration
Environment / `.env` (never committed; `.env.example` has placeholders only). Validated at startup (`app/config.py`); production additionally requires https `BASE_URL`, non-placeholder `SECRET_KEY`, SMTP settings and `EMAIL_BACKEND=smtp`.
