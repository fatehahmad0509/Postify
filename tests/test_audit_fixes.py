"""Pre-release audit fixes: comment paging, 'members' = verified accounts, tokens kept out of the access log."""
import logging
import re

from app.log_redact import RedactTokens, redact

from .conftest import create_post, png_bytes, register_login_unverified, register_verify_login, user_id

PAGE = 50  # post_service.COMMENTS_PAGE


# --- comment paging -------------------------------------------------------------------------------------------------

async def _seed_comments(db, pid: str, author: str, n: int) -> list[str]:
    """Inserts n comments with strictly increasing created_at; returns their public ids oldest first."""
    ids = [f"cmt{i:09d}" for i in range(n)]
    async with db.acquire() as c:
        post_id = await c.fetchval("SELECT id FROM posts WHERE public_id=$1", pid)
        uid = await c.fetchval("SELECT id FROM users WHERE username=$1", author)
        await c.executemany(
            "INSERT INTO comments (public_id, post_id, author_id, body, created_at) "
            "VALUES ($1, $2, $3, $4, now() - make_interval(secs => $5))",
            [(cid, post_id, uid, f"body-{i:03d}", float(n - i)) for i, cid in enumerate(ids)])
    return ids


def _shown(html: str) -> list[str]:
    return re.findall(r'id="c-([A-Za-z0-9_-]{12})"', html)


async def test_newest_comments_shown_and_older_reachable(anon, make_site, db, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    pid = await create_post(a, "busy post")
    ids = await _seed_comments(db, pid, "alice", 230)

    first = await anon.get(f"/p/{pid}")
    assert first.status_code == 200
    assert _shown(first.text) == ids[-PAGE:]  # the newest page, oldest of them at the top
    assert "Show newest comments" not in first.text

    # Walk back through every older page: nothing is lost and nothing repeats.
    seen, html = _shown(first.text), first.text
    while (m := re.search(r'href="(/p/[^"]+\?upto=[^"#]+)#comments"', html)):
        r = await anon.get(m.group(1))
        assert r.status_code == 200 and "Show newest comments" in r.text
        html = r.text
        seen = _shown(html) + seen
    assert seen == ids


async def test_new_comment_visible_after_200(anon, make_site, db, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    pid = await create_post(a, "busy post")
    await _seed_comments(db, pid, "alice", 210)
    r = await a.post(f"/p/{pid}/comments", {"body": "the newest one"}, token_from="/")
    assert r.status_code == 303
    cid = r.headers["location"].split("#c-")[1]
    page = await a.get(r.headers["location"].split("#")[0])
    assert f'id="c-{cid}"' in page.text and "the newest one" in page.text


async def test_like_on_old_comment_returns_to_its_page(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "busy post")
    ids = await _seed_comments(db, pid, "alice", 120)
    old, recent = ids[3], ids[-2]
    r = await b.post(f"/c/{old}/like", token_from="/")
    assert r.status_code == 303 and r.headers["location"] == f"/p/{pid}?c={old}#c-{old}"
    page = await b.get(f"/p/{pid}?c={old}")
    assert f'id="c-{old}"' in page.text
    # A comment on the newest page keeps the normal (newest) view.
    page = await b.get(f"/p/{pid}?c={recent}")
    assert _shown(page.text) == ids[-PAGE:] and "Show newest comments" not in page.text


async def test_bad_or_foreign_cursor_falls_back_to_newest(anon, make_site, db, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    p1, p2 = await create_post(a, "one"), await create_post(a, "two")
    ids1 = await _seed_comments(db, p1, "alice", 60)
    for q in ("?upto=doesnotexist", "?upto=" + "x" * 500, f"?c={ids1[0]}", "?upto=a'b"):
        r = await anon.get(f"/p/{p2}{q}")
        assert r.status_code == 200 and "No comments yet." in r.text, q
    assert _shown((await anon.get(f"/p/{p1}?upto=nope")).text) == ids1[-PAGE:]


# --- 'members' means verified accounts ------------------------------------------------------------------------------

async def test_unverified_account_cannot_see_members_content(anon, make_site, db, tmp):
    a, v, u = await make_site(), await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(v, tmp, "victor")
    await register_login_unverified(u, "ursula")
    mem = await create_post(a, "members secret", "members", files=[("files", ("a.png", png_bytes(), "image/png"))])
    async with db.acquire() as c:
        key = await c.fetchval("SELECT storage_key FROM media")

    assert (await u.get(f"/p/{mem}")).status_code == 404
    assert (await u.get(f"/media/{key}")).status_code == 404
    assert "members secret" not in (await u.get("/u/alice")).text
    assert "members secret" not in (await u.get("/")).text
    assert (await v.get(f"/p/{mem}")).status_code == 200 and (await v.get(f"/media/{key}")).status_code == 200
    assert "members secret" in (await v.get("/u/alice")).text

    # A members-only profile is hidden from unverified accounts too.
    r = await a.post("/settings/profile", {"username": "alice", "display_name": "Alice", "bio": "", "visibility": "members"},
                     token_from="/settings")
    assert r.status_code == 303
    assert (await u.get("/u/alice")).status_code == 404 and (await v.get("/u/alice")).status_code == 200


async def test_unverified_author_still_sees_own_members_post(anon, make_site, db, rds, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    pid = await create_post(a, "mine", "members")
    uid = await user_id(db, "alice")
    async with db.acquire() as c:
        await c.execute("UPDATE users SET email_verified_at=NULL WHERE id=$1", uid)
    await rds.delete(f"acct:{uid}")  # account cache, so the change is seen immediately
    assert (await a.get(f"/p/{pid}")).status_code == 200


# --- tokens never reach the access log ------------------------------------------------------------------------------

def test_redact_drops_token_query_strings():
    assert redact("/reset-password?token=abc") == "/reset-password?[redacted]"
    assert redact("/verify-email?token=abc&x=1") == "/verify-email?[redacted]"
    assert redact("/verify-email?%74oken=abc") == "/verify-email?[redacted]"
    assert redact("/reset-password/?anything") == "/reset-password/?[redacted]"
    assert redact("/elsewhere?TOKEN=abc") == "/elsewhere?[redacted]"
    assert redact("/?after=20&feed=x") == "/?after=20&feed=x"
    assert redact("/reset-password") == "/reset-password"


def test_access_log_filter_rewrites_uvicorn_record():
    rec = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, '%s - "%s %s HTTP/%s" %d',
                            ("1.2.3.4:5", "GET", "/reset-password?token=SECRET", "1.1", 200), None)
    assert RedactTokens().filter(rec) is True
    assert "SECRET" not in rec.getMessage() and "/reset-password?[redacted]" in rec.getMessage()


def test_filter_installed_on_app_import():
    import app.main  # noqa: F401
    assert any(isinstance(f, RedactTokens) for f in logging.getLogger("uvicorn.access").filters)


# --- NUL bytes are rejected with 400, never reach PostgreSQL (was a 500) --------------------------------------------

async def test_nul_bytes_in_path_query_and_form_are_400(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    pid = await create_post(a, "x")
    for path in ("/p/%00", "/u/%00", "/c/%00/edit", "/p/%00/edit", "/report/post/%00", f"/p/{pid}?upto=%00", "/login?next=%00"):
        for site in (anon, a):
            assert (await site.get(path)).status_code == 400, path
    assert (await anon.post("/login", {"identifier": "al\x00ice", "password": "x" * 12}, token_from="/login")).status_code == 400
    assert (await anon.post("/forgot-password", {"email": "a\x00@b.com"}, token_from="/forgot-password")).status_code == 400
    assert (await a.post("/posts/new", {"body": "a\x00b", "visibility": "public"}, token_from="/")).status_code == 400
    assert (await a.post(f"/p/{pid}/comments", {"body": "a\x00b"}, token_from="/")).status_code == 400
    assert (await anon.get(f"/p/{pid}")).status_code == 200  # the post itself is untouched
