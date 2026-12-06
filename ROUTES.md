# Route checklist

Conventions: all state-changing routes are **POST**, require a valid CSRF token (`csrf_token` form field), and accept only
`application/x-www-form-urlencoded` or `multipart/form-data` (anything else → `415 text/plain`). Responses are **HTML**,
**HTML fragments**, **303 redirects (PRG)** or **plain text**; never JSON. Validation failures re-render the form with `422` (or
`409/413/415` where more specific). Body caps: urlencoded and any POST without a live session ≤ `MAX_FORM_BYTES` (256 KiB, 413);
multipart from logged-in users ≤ `MAX_REQUEST_BYTES`; a form with > 20 fields, a field > 64 KiB or too many files → 400. Hidden or unauthorized content returns **404** (not 403) so existence is not disclosed; an
authenticated user acting on content they can see but do not own gets **403**.

Auth levels: `anon` = anyone · `user` = logged in · `verified` = logged in + email verified · `owner` = author of the item ·
`admin` = role re-checked in PostgreSQL on every request. Unauthenticated GET to a protected page → `303 /login?next=…`; unauthenticated POST → `401 HTML`.

Status columns: **Impl** = implemented. **Tested** = covered by passing automated tests that send real HTTP to a running uvicorn
(see TEST_REPORT.md for the exact tests and what is *not* covered).

| Method & path | Purpose | Request | Response | Auth | Impl | Tested |
|---|---|---|---|---|---|---|
| GET `/healthz` | Liveness (DB+Redis) | – | `text/plain` `ok` / 503 `unavailable` | anon | ✔ | ✔ |
| GET `/register` | Form | – | HTML | anon | ✔ | ✔ |
| POST `/register` | Create account | urlencoded: username, email, password, password_confirm, csrf_token | 303 `/check-email`; 422/409 HTML; 429 | anon | ✔ | ✔ |
| GET `/check-email` | Info page | – | HTML | anon | ✔ | ✔ |
| GET `/verify-email?token=` | Confirmation page (does **not** consume token) | – | HTML / 400 | anon | ✔ | ✔ |
| POST `/verify-email` | Consume token; rotates session if same user logged in; for an email change, notifies the previous address | urlencoded: token, csrf_token | 303 | anon | ✔ | ✔ |
| POST `/resend-verification` | New verification mail | urlencoded: csrf_token | 303; 429 | user | ✔ | ✔ |
| GET `/login` | Form | `?next=` | HTML | anon | ✔ | ✔ |
| POST `/login` | Log in by username or email | urlencoded: identifier, password, next, csrf_token | 303 + `Set-Cookie`; 401 generic; 403 suspended; 429; 503 | anon | ✔ | ✔ |
| POST `/logout` | Revoke session, clear cookie | urlencoded: csrf_token | 303 `/login` | any | ✔ | ✔ |
| GET/POST `/forgot-password` | Request reset (identical outcome whether or not account exists) | urlencoded: email | HTML / 303; 429 | anon | ✔ | ✔ |
| GET `/reset-password?token=` | Form | – | HTML / 400 | anon | ✔ | ✔ |
| POST `/reset-password` | Set new password; revokes all sessions | urlencoded: token, password, password_confirm | 303 `/login`; 422; 400; 429 (per IP) | anon | ✔ | ✔ |
| GET `/u/{username}` | Public profile + posts (`?page=`) | – | HTML / 404 | per profile visibility | ✔ | ✔ |
| GET `/settings` | Profile/password/email forms | – | HTML | user | ✔ | ✔ |
| POST `/settings/profile` | Edit display name, username, bio, visibility, avatar | multipart: username, display_name, bio, visibility, avatar(file), remove_avatar | 303; 422/409/413/415; 429 (per user: saves, upload byte budget) | user (own profile only; no id parameter exists) | ✔ | ✔ |
| POST `/settings/password` | Change password (rotates session, revokes others) | urlencoded: current_password, new_password, new_password_confirm | 303 + new cookie; 422 | user | ✔ | ✔ |
| POST `/settings/email` | Start email change (mail to new address) | urlencoded: new_email, email_password | 303; 422/409/429 | user | ✔ | ✔ |
| GET `/` | Homepage; starts a feed session (random snapshot; accounts keep their 5 newest, anonymous visitors share a bounded pool), page 1 | – | HTML | anon | ✔ | ✔ |
| GET `/feed?s=&after=[&fragment=1]` | Next 20 from the same ordering | – | HTML page, or HTML fragment (`fragment=1` / `HX-Request`); 303 `/` if session unknown/expired | anon | ✔ | ✔ |
| POST `/feed/refresh` | New ordering | urlencoded: csrf_token | 303 `/` | anon | ✔ | ✔ |
| GET `/posts/new` | Form | – | HTML | verified | ✔ | ✔ |
| POST `/posts/new` | Create post (text/images) | multipart: body, visibility, files[≤4] | 303 `/p/{id}`; 422/413/415; 429 (writes, upload byte budget) | verified | ✔ | ✔ |
| GET `/p/{public_id}` | Shareable post URL (+comments) | – | HTML / 404 | per visibility | ✔ | ✔ |
| GET/POST `/p/{id}/edit` | Edit text, visibility, remove media | urlencoded: body, visibility, remove_media[] | HTML / 303; 403 non-owner | owner | ✔ | ✔ |
| POST `/p/{id}/delete` | Delete post (+comments, likes, files) | urlencoded | 303 | owner | ✔ | ✔ |
| POST `/p/{id}/comments` | Add comment (≤1 attachment) | multipart: body, files | 303 `/p/{id}#c-{cid}`; 422/413/415; 429 (writes, upload byte budget) | verified (+can view post) | ✔ | ✔ |
| GET/POST `/c/{cid}/edit` | Edit comment | urlencoded: body | HTML / 303 | owner | ✔ | ✔ |
| POST `/c/{cid}/delete` | Delete comment | urlencoded | 303 | owner | ✔ | ✔ |
| POST `/p/{id}/like`, `/p/{id}/unlike`, `/c/{cid}/like`, `/c/{cid}/unlike` | Idempotent like/unlike; counters kept in the same transaction | urlencoded: csrf_token | 303, or HTML fragment (`HX-Request`) | verified (+can view target) | ✔ | ✔ |
| GET `/media/{key}` | Authorised file delivery (from PostgreSQL or disk); supports `Range` | optional `Range` header | file bytes 200 / 206 / 416 (validated content type, `nosniff`, restrictive CSP) / 404 | follows parent post/comment/profile visibility | ✔ | ✔ |
| GET/POST `/report/{post\|comment\|user}/{ident}` | Report content or account | urlencoded: category, explanation | HTML / 303; 409 duplicate; 400 self; 429 | verified | ✔ | ✔ |
| GET `/admin`, `/admin/users`, `/admin/reports[?status=]`, `/admin/reports/{id}`, `/admin/audit` | Stats, users, reports, audit log | – | HTML | admin | ✔ | ✔ (pagination `?page=` not covered) |
| POST `/admin/posts/{id}/remove`, `/admin/comments/{id}/remove` | Hard delete (a post takes its comments, media and likes with it; reports keep their text snapshot). Reason required | urlencoded: reason, [report_id] | 303; audit row written | admin | ✔ | ✔ |
| POST `/admin/users/{id}/suspend`, `/restore` | Suspend (revokes sessions) / restore | urlencoded: reason | 303; audit row written | admin | ✔ | ✔ |
| POST `/admin/reports/{id}/resolve` | Set report status | urlencoded: status, reason | 303; audit row | admin | ✔ | ✔ |
