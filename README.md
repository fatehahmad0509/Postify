# Postify backend

Server-rendered social blogging backend (FastAPI + AsyncPG + PostgreSQL + Redis). HTML/redirect/plain-text only: no JSON, no JWT.

## Setup
```
python -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt
cp .env.example .env            # fill in values (never commit .env); keep your existing .env if you already have one
createdb postify && psql postify -c 'CREATE EXTENSION IF NOT EXISTS citext'
alembic upgrade head
python -m scripts.create_admin --username <unguessable> --email you@example.com   # password via prompt or ADMIN_PASSWORD; refuses taken names
uvicorn app.main:app --port 8000 --no-proxy-headers   # behind a proxy in production: set TRUSTED_PROXY_HOPS (see DEPLOY_RENDER.md)
```
Required variables: `DATABASE_URL`, `REDIS_URL`, `SECRET_KEY` (≥32 chars). For SMTP (Gmail): `SMTP_HOST=smtp.gmail.com SMTP_PORT=587 SMTP_USERNAME=support.postify@gmail.com SMTP_PASSWORD=<app password> SMTP_USE_TLS=true`.
Use `EMAIL_BACKEND=null` locally if you do not want mail sent. On hosts that block SMTP (e.g. Render free tier) use `EMAIL_BACKEND=brevo` with `BREVO_API_KEY` and `EMAIL_FROM_ADDRESS` (see DEPLOY_RENDER.md).
Uploads are stored in PostgreSQL by default (`STORAGE_BACKEND=database`); set `STORAGE_BACKEND=local` and `MEDIA_ROOT=/path` to use the filesystem instead.

## Docker (local)
```
cp .env.example .env            # set SECRET_KEY (python -c "import secrets; print(secrets.token_urlsafe(48))")
docker compose up --build       # app on http://localhost:8000, plus PostgreSQL 17 and Redis 7
docker compose exec app python -m scripts.create_admin --username <unguessable> --email you@example.com
```
Migrations run automatically on start. Emails are written to the `outbox` volume (`EMAIL_BACKEND=file`) so verification links can be opened locally: `docker compose exec app sh -c 'cat /app/outbox/*'`. PostgreSQL and Redis are not published to the host. `docker compose down -v` wipes the data volumes.

## Tests
Needs a PostgreSQL database whose name ends in `_test` (with the `citext` extension available) and Redis (db 1):
```
export TEST_DATABASE_URL=postgresql://user:pw@localhost/postify_test TEST_REDIS_URL=redis://localhost:6379/1
pytest -q
```
The suite starts a real uvicorn server, migrates the test database down/up, truncates tables between tests and never contacts SMTP.
Run it once per storage backend: `TEST_STORAGE_BACKEND=database pytest -q` and `TEST_STORAGE_BACKEND=local pytest -q`.

See ARCHITECTURE.md, ROUTES.md, TEST_REPORT.md, PROJECT_STATE.md, TASKS.md.
