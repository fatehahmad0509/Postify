# Postify backend

Server-rendered social blogging backend (FastAPI + AsyncPG + PostgreSQL + Redis). HTML/redirect/plain-text only: no JSON, no JWT.

## Setup
```
python -m venv .venv && . .venv/bin/activate && pip install -r requirements-dev.txt
cp .env.example .env            # fill in values (never commit .env); keep your existing .env if you already have one
createdb postify && psql postify -c 'CREATE EXTENSION IF NOT EXISTS citext'
alembic upgrade head
python -m scripts.create_admin --username root --email you@example.com   # password via prompt or ADMIN_PASSWORD
uvicorn app.main:app --port 8000 --proxy-headers   # behind a TLS-terminating proxy in production
```
Required variables: `DATABASE_URL`, `REDIS_URL`, `SECRET_KEY` (≥32 chars). For SMTP (Gmail): `SMTP_HOST=smtp.gmail.com SMTP_PORT=587 SMTP_USERNAME=support.postify@gmail.com SMTP_PASSWORD=<app password> SMTP_USE_TLS=true`.
Use `EMAIL_BACKEND=null` locally if you do not want mail sent. On hosts that block SMTP (e.g. Render free tier) use `EMAIL_BACKEND=brevo` with `BREVO_API_KEY` and `EMAIL_FROM_ADDRESS` (see DEPLOY_RENDER.md).
Uploads are stored in PostgreSQL by default (`STORAGE_BACKEND=database`); set `STORAGE_BACKEND=local` and `MEDIA_ROOT=/path` to use the filesystem instead.

## Tests
Needs a PostgreSQL database whose name ends in `_test` (with the `citext` extension available) and Redis (db 1):
```
export TEST_DATABASE_URL=postgresql://user:pw@localhost/postify_test TEST_REDIS_URL=redis://localhost:6379/1
pytest -q
```
The suite starts a real uvicorn server, migrates the test database down/up, truncates tables between tests and never contacts SMTP.
Run it once per storage backend: `TEST_STORAGE_BACKEND=database pytest -q` and `TEST_STORAGE_BACKEND=local pytest -q`.

See ARCHITECTURE.md, ROUTES.md, TEST_REPORT.md, PROJECT_STATE.md, TASKS.md.
