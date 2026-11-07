# Project state

**Phase:** 8 complete as far as possible in a chat sandbox — all phases 1–8 implemented; backend verification run.
**Implemented & verified (automated):** foundation, authentication, sessions, CSRF, profiles, feed + posts, media, comments, likes, reporting, administration, audit log, admin CLI.
**Last successful test run:** `pytest -q` → 134 passed with `STORAGE_BACKEND=database` (the `local` backend passed 129 before the email changes) (see TEST_REPORT.md).
**Email:** `smtp` (Gmail) or `brevo` (HTTPS API, chosen for Render's free tier which blocks SMTP). See DEPLOY_RENDER.md.
**Media storage:** PostgreSQL `bytea` by default (`STORAGE_BACKEND=database`), local disk optional. Changed at the owner's request (original spec said "no binaries in PostgreSQL"); chosen so uploads survive Render deploys without a persistent disk.
**In progress:** nothing.
**Blockers:** none for development. A real email test needs your Brevo account/API key and a verified sender (set as Render environment variables, never in chat).
**Known gaps:** listed at the end of TEST_REPORT.md (production-mode TLS behaviour, live Redis outage, admin pagination, load testing).
**Exact next action:** (1) copy the project into your repository, align `.env` variable names with `.env.example` (your real `.env` was never read here), run `alembic upgrade head` and `pytest -q` against your own PostgreSQL/Redis; (2) if you want it, authorize one real SMTP test (register a test address, confirm the verification mail arrives); (3) review production deployment (TLS proxy, `--proxy-headers`, `ENVIRONMENT=production`).
