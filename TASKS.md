# Tasks  (statuses: Not started / In progress / Implemented / Tested and verified / Failed / Blocked)

"Tested and verified" = automated tests exist, ran, and passed (see TEST_REPORT.md). Nothing is marked verified without that.

| # | Task | Status | Notes |
|---|---|---|---|
| 1 | Foundation: config validation, DB pool, Redis, app factory, middleware, error pages | Tested and verified | |
| 2 | Alembic migration (all 11 spec tables + feed tables) incl. up/down | Tested and verified | downgrade/upgrade run at every test session |
| 3 | Registration, Argon2id, email verification | Tested and verified | |
| 4 | Login (username/email), logout, sessions in Redis, rotation, fixation protection | Tested and verified | |
| 5 | CSRF on all POSTs | Tested and verified | |
| 6 | Rate limiting (login, register, reset, resend, reports, writes, feed starts) | Tested and verified | writes/feed limits not exercised at their thresholds |
| 7 | Password reset + change password + change email | Tested and verified | |
| 8 | Email service (Gmail SMTP or Brevo HTTPS API, HTML templates) | Implemented | both verified only against mocks / a local stand-in server; **no real email has ever been sent (needs your authorization + credentials)** |
| 9 | Profiles (view/edit/avatar/visibility) | Tested and verified | |
| 10 | Feed sessions + randomized pagination | Tested and verified | |
| 11 | Posts CRUD + share URLs + visibility | Tested and verified | |
| 12 | Media uploads + validation + authorised serving (storage: PostgreSQL `bytea` by default, or local disk) | Tested and verified | both backends; large-file/concurrency load not tested |
| 13 | Comments CRUD (+media) | Tested and verified | |
| 14 | Likes (posts/comments) | Tested and verified | |
| 15 | Reporting (posts/comments/accounts) | Tested and verified | |
| 16 | Admin: RBAC, users, reports, moderation, suspend/restore, stats, audit log | Tested and verified | pagination not tested |
| 17 | Admin bootstrap CLI (`scripts/create_admin.py`) | Tested and verified | |
| 18 | Redis outage handling | Implemented | unit-level tests only |
| 19 | Production-mode hardening (Secure/__Host- cookies, HSTS) | Implemented | config-level test only |
| 20 | Documentation (ARCHITECTURE, ROUTES, TEST_REPORT, PROJECT_STATE, TASKS, README) | Implemented | |
| 21 | Real email delivery test (Gmail SMTP or Brevo) | Blocked | waiting for explicit authorization + credentials |
| 22 | Deployment | Not started | out of scope until approved |
