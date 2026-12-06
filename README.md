# Postify

A server-rendered social blogging platform built with **FastAPI, PostgreSQL and Redis**. Users write posts with photos, comment, like, follow a randomized feed and report content; administrators moderate through an audited console.

The app speaks only HTML, redirects and plain text. It has no JSON API, no JWT and no ORM, and every query is hand-written, parameterised SQL. Security was the main design goal and went through several rounds of review: see [Security](#security).

## Features

- **Accounts:** registration with email verification, login by username or email, password reset, password change, email change (with a confirmation link to the new address and a notice to the old one).
- **Posts:** text plus up to 4 photos, with `public`, `members` (verified accounts only) or `private` visibility. Posts can be edited and deleted, and each has a shareable URL.
- **Comments and likes:** comments can carry a photo and are paginated by keyset. Likes are idempotent and their counters stay consistent under concurrent requests.
- **Randomized feed:** each visit takes a random snapshot of eligible posts, so "Load more" is stable and never repeats a post. Visibility is re-checked whenever a page is read.
- **Profiles:** display name, bio, avatar and profile-level visibility.
- **Moderation:** users report posts, comments or accounts. Admins delete content, suspend or restore users and resolve reports. Every admin action is written to an append-only audit log, which a database trigger enforces.

## Tech stack

| Layer | Choice |
|---|---|
| Web | Python 3.12, FastAPI, Jinja2 (autoescape on), Uvicorn |
| Data | PostgreSQL (AsyncPG at runtime, Alembic for migrations), Redis (sessions, rate limits, cache) |
| Security | Argon2id, server-side sessions, CSRF tokens, strict CSP |
| Media | Pillow + `filetype` (magic-byte validation and re-encoding); bytes stored in PostgreSQL or on disk |
| Email | SMTP or the Brevo HTTPS API |
| Tests | pytest + HTTPX against a real Uvicorn server, real PostgreSQL and Redis |
| Deploy | Docker / Docker Compose, Render blueprint (Neon PostgreSQL) |

## Architecture

```
routes/        parse forms, call services, render or redirect (no SQL)
  └─ services/       business rules, authorization, transactions
       └─ repositories/   parameterised AsyncPG SQL only
security/      passwords, sessions, CSRF, rate limiting, account cache
storage/       media backends (PostgreSQL bytea or local filesystem)
web.py         request context, CSRF enforcement, auth dependencies
main.py        middleware (security headers, body limits), error handling, lifespan
```

More detail: [ARCHITECTURE.md](ARCHITECTURE.md) covers the design and trade-offs, [ROUTES.md](ROUTES.md) lists every route with its auth level and responses, and [DEPLOY_RENDER.md](DEPLOY_RENDER.md) explains deployment.

## Security

- **Sessions:** opaque random IDs. Redis and PostgreSQL store only their SHA-256 hash. Sessions have an idle timeout and an absolute cap, are rotated on login, password change and verification, and are revoked on logout, password reset and suspension. Revocation still takes effect when Redis is unavailable.
- **CSRF:** every POST is checked. Logged-in forms use a per-session secret; anonymous forms use a signed double-submit cookie.
- **Passwords:** Argon2id, with timing equalisation for unknown accounts and a bounded number of concurrent hashes.
- **Rate limits:** per IP and per user, plus login limits that count only wrong passwords per identifier and IP, so a stranger cannot lock someone out by guessing from one address.
- **Authorization:** one visibility function decides who sees what. Hidden content returns 404, not 403. Ownership is checked in the service layer and again in the SQL `WHERE` clause.
- **Uploads:** JPEG and PNG only, detected by magic bytes. Every image is decoded and re-encoded, which strips EXIF data, and decompression bombs are rejected. Files have random names and are served only through an authorised route with `nosniff` and a sandboxing CSP.
- **Resource limits:** request bodies, form fields, parser buffers, concurrent image processing, per-user upload volume and live feed snapshots all have caps.
- **Other controls:** a strict Content Security Policy with no inline script or style, HSTS in production, open-redirect-safe `next` parameters, one-time tokens stored hashed and kept out of access logs, and generic error pages that show a request ID.

## Getting started

### With Docker (recommended)

```bash
cp .env.example .env
# set SECRET_KEY: python -c "import secrets; print(secrets.token_urlsafe(48))"
docker compose up --build
docker compose exec app python -m scripts.create_admin --username <name> --email you@example.com
```

The app runs at http://localhost:8000 with PostgreSQL 17 and Redis 7 alongside it. Migrations run on start. Emails are written to a volume instead of being sent, so verification links can be read with:

```bash
docker compose exec app sh -c 'cat /app/outbox/*'
```

`docker compose down -v` deletes all data.

### Without Docker

Requires PostgreSQL (with the `citext` extension) and Redis.

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env      # set DATABASE_URL, REDIS_URL, SECRET_KEY (at least 32 characters)
alembic upgrade head
python -m scripts.create_admin --username <name> --email you@example.com
uvicorn app.main:app --port 8000 --no-proxy-headers
```

### Configuration

All settings come from environment variables or `.env`, and they are validated at startup. The main ones:

| Variable | Purpose |
|---|---|
| `DATABASE_URL`, `REDIS_URL`, `SECRET_KEY` | Required |
| `ENVIRONMENT` | `development`, `test` or `production` (production enforces HTTPS, secure cookies and real email) |
| `EMAIL_BACKEND` | `smtp`, `brevo`, `file` (writes to an outbox) or `null` |
| `STORAGE_BACKEND` | `database` (default, bytes in PostgreSQL) or `local` (with `MEDIA_ROOT`) |
| `TRUSTED_PROXY_HOPS` | Number of reverse proxies in front of the app, so client IPs are read correctly (0 = none) |

See `app/config.py` for every option, including the rate limits.

## Tests

The suite starts a real Uvicorn server, migrates a dedicated test database and sends real HTTP requests. It never contacts a mail server.

```bash
export TEST_DATABASE_URL=postgresql://user:pw@localhost/postify_test   # database name must end in _test
export TEST_REDIS_URL=redis://localhost:6379/1
TEST_STORAGE_BACKEND=database pytest -q
TEST_STORAGE_BACKEND=local pytest -q
```

## Deployment

`render.yaml` deploys the app to Render with Redis (Key Value) and an external Neon PostgreSQL database. Email goes through Brevo because Render's free tier blocks SMTP. Step-by-step instructions are in [DEPLOY_RENDER.md](DEPLOY_RENDER.md).
