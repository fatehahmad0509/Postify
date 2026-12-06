import asyncio

import pytest

from .conftest import (PASSWORD, create_post, make_admin, register_login_unverified, register_verify_login, user_id)


@pytest.fixture
async def world(make_site, db, rds, tmp):
    """alice (author), bob (reporter), root (admin), carol (other user)"""
    s = {}
    for n in ("alice", "bob", "root", "carol"):
        s[n] = await make_site()
        await register_verify_login(s[n], tmp, n)
    await make_admin(db, rds, "root")
    s["pid"] = await create_post(s["alice"], "offensive content")
    r = await s["bob"].post(f"/p/{s['pid']}/comments", {"body": "bad comment"}, token_from="/")
    s["cid"] = r.headers["location"].split("#c-")[1]
    return s


async def test_report_post_comment_account(world, db):
    w = world
    r = await w["bob"].get(f"/report/post/{w['pid']}")
    assert r.status_code == 200 and "offensive content" in r.text
    r = await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam", "explanation": "looks like spam"}, token_from="/")
    assert r.status_code == 303 and "notice=reported" in r.headers["location"]
    r = await w["alice"].post(f"/report/comment/{w['cid']}", {"category": "harassment", "explanation": ""}, token_from="/")
    assert r.status_code == 303
    r = await w["bob"].post("/report/user/alice", {"category": "other", "explanation": "x" * 10}, token_from="/")
    assert r.status_code == 303
    async with db.acquire() as c:
        rows = await c.fetch("SELECT * FROM reports ORDER BY id")
    assert [x["target_type"] for x in rows] == ["post", "comment", "user"]
    assert all(x["status"] == "open" and x["created_at"] for x in rows)
    assert rows[0]["category"] == "spam" and rows[0]["explanation"] == "looks like spam" and rows[0]["target_excerpt"] == "offensive content"
    assert rows[0]["reporter_id"] == await user_id(db, "bob")


async def test_report_validation_duplicates_self_and_auth(world, make_site, db):
    w = world
    r = await w["bob"].post(f"/report/post/{w['pid']}", {"category": "nonsense"}, token_from="/")
    assert r.status_code == 422
    r = await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam", "explanation": "x" * 1001}, token_from="/")
    assert r.status_code == 422
    assert (await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")).status_code == 303
    assert (await w["bob"].post(f"/report/post/{w['pid']}", {"category": "hate"}, token_from="/")).status_code == 409  # duplicate while open
    assert (await w["alice"].post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")).status_code == 400  # own content
    assert (await w["alice"].post("/report/user/alice", {"category": "spam"}, token_from="/")).status_code == 400
    assert (await w["bob"].post("/report/user/ghost", {"category": "spam"}, token_from="/")).status_code == 404
    assert (await w["bob"].post("/report/thing/x", {"category": "spam"}, token_from="/")).status_code == 404
    anon = await make_site()
    assert (await anon.post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/login")).status_code == 401
    assert (await anon.get(f"/report/post/{w['pid']}")).status_code == 303
    u = await make_site()
    await register_login_unverified(u, "dave")
    assert (await u.post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")).status_code == 403
    priv = await create_post(w["alice"], "private", "private")
    assert (await w["bob"].post(f"/report/post/{priv}", {"category": "spam"}, token_from="/")).status_code == 404  # cannot probe hidden content
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM reports") == 1


async def test_report_rate_limited(world):
    w = world
    pids = [await create_post(w["alice"], f"p{i}") for i in range(8)]
    codes = [(await w["bob"].post(f"/report/post/{p}", {"category": "spam"}, token_from="/")).status_code for p in pids]
    assert codes[:6] == [303] * 6 and codes[6:] == [429, 429]


async def test_admin_rbac_every_route(world, make_site):
    w = world
    anon = await make_site()
    gets = ["/admin", "/admin/users", "/admin/reports", "/admin/reports/1", "/admin/audit"]
    for p in gets:
        assert (await anon.get(p)).status_code == 303, p                 # anonymous => login
        assert (await w["bob"].get(p)).status_code == 403, p             # non-admin => forbidden
    posts = [("/admin/posts/%s/remove" % w["pid"], {"reason": "x"}), ("/admin/comments/%s/remove" % w["cid"], {"reason": "x"}),
             ("/admin/users/1/suspend", {"reason": "x"}), ("/admin/users/1/restore", {}), ("/admin/reports/1/resolve", {"status": "dismissed"})]
    for path, data in posts:
        assert (await anon.post(path, data, token_from="/login")).status_code == 401, path
        assert (await w["bob"].post(path, data, token_from="/")).status_code == 403, path
        assert (await w["root"].post_nocsrf(path, {**data, "x": "y"})).status_code == 403, path  # CSRF enforced for admins too


async def test_admin_role_not_taken_from_stale_cache(world, db, rds):
    w = world
    assert (await w["root"].get("/admin")).status_code == 200  # caches acct as admin
    async with db.acquire() as c:
        await c.execute("UPDATE users SET role='user' WHERE username='root'")  # demoted, cache NOT invalidated
    assert (await w["root"].get("/admin")).status_code == 403  # role re-read from PostgreSQL


async def test_admin_dashboard_stats_users_reports_pages(world):
    w = world
    await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")
    r = await w["root"].get("/admin")
    assert r.status_code == 200 and "open reports" in r.text
    assert "users" in r.text
    u = await w["root"].get("/admin/users")
    assert "alice@example.com" in u.text and "bob" in u.text
    rp = await w["root"].get("/admin/reports")
    assert "#1" in rp.text and "spam" in rp.text
    assert (await w["root"].get("/admin/reports?status=dismissed")).status_code == 200
    d = await w["root"].get("/admin/reports/1")
    assert d.status_code == 200 and "offensive content" in d.text
    assert (await w["root"].get("/admin/reports/999")).status_code == 404


async def test_report_to_moderation_workflow_removes_post_and_audits(world, db):
    w = world
    await w["bob"].post(f"/report/post/{w['pid']}", {"category": "hate", "explanation": "bad"}, token_from="/")
    r = await w["root"].post(f"/admin/posts/{w['pid']}/remove", {"reason": "violates rules", "report_id": "1"}, token_from="/")
    assert r.status_code == 303
    async with db.acquire() as c:
        p = await c.fetchrow("SELECT * FROM posts WHERE public_id=$1", w["pid"])
        rep = await c.fetchrow("SELECT * FROM reports WHERE id=1")
        audit = await c.fetch("SELECT * FROM admin_audit_logs")
    assert p is None  # deleted for real
    assert rep["status"] == "actioned" and rep["post_id"] is None and rep["target_excerpt"] == "offensive content"
    assert rep["status"] == "actioned" and rep["reviewed_by"] == await user_id(db, "root") and rep["reviewed_at"]
    assert len(audit) == 1 and audit[0]["action"] == "post.remove" and audit[0]["target_id"] == w["pid"] and "violates rules" in audit[0]["details"]
    anon_view = await w["carol"].get(f"/p/{w['pid']}")
    assert anon_view.status_code == 404 and (await w["alice"].get(f"/p/{w['pid']}")).status_code == 404
    assert (await w["root"].get(f"/p/{w['pid']}")).status_code == 404  # gone for admins too
    assert (await w["root"].get("/admin/reports/1")).status_code == 200  # report page still works without the post
    from .conftest import Site  # feed no longer lists it
    assert w["pid"] not in (await w["carol"].get("/")).text
    page = await w["root"].get("/admin/audit")
    assert "post.remove" in page.text and "violates rules" in page.text


async def test_admin_remove_comment_and_requires_reason(world, db):
    w = world
    assert (await w["root"].post(f"/admin/comments/{w['cid']}/remove", {"reason": ""}, token_from="/")).status_code == 422
    assert (await w["root"].post(f"/admin/comments/{w['cid']}/remove", {"reason": "abuse"}, token_from="/")).status_code == 303
    assert w["cid"] not in (await w["carol"].get(f"/p/{w['pid']}")).text
    assert (await w["root"].post("/admin/comments/aaaaaaaaaaaa/remove", {"reason": "x"}, token_from="/")).status_code == 404
    assert (await w["root"].post("/admin/posts/aaaaaaaaaaaa/remove", {"reason": "x"}, token_from="/")).status_code == 404
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM comments WHERE public_id=$1", w["cid"]) == 0  # deleted for real
        assert await c.fetchval("SELECT count(*) FROM admin_audit_logs") == 1


async def test_suspend_restore_user_and_effects(world, db, make_site):
    w = world
    aid = await user_id(db, "alice")
    assert (await w["root"].post(f"/admin/users/{aid}/suspend", {"reason": ""}, token_from="/")).status_code == 422
    r = await w["root"].post(f"/admin/users/{aid}/suspend", {"reason": "spam ring"}, token_from="/")
    assert r.status_code == 303
    assert (await w["alice"].get("/settings")).status_code == 303          # session dead
    assert (await w["bob"].get(f"/p/{w['pid']}")).status_code == 404       # content hidden
    assert (await w["bob"].get("/u/alice")).status_code == 404
    assert w["pid"] not in (await w["bob"].get("/")).text
    s = await make_site()
    assert (await s.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 403
    r = await w["root"].post(f"/admin/users/{aid}/restore", {"reason": "appeal"}, token_from="/")
    assert r.status_code == 303
    assert (await s.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 303
    assert (await w["bob"].get(f"/p/{w['pid']}")).status_code == 200
    async with db.acquire() as c:
        acts = [r["action"] for r in await c.fetch("SELECT action FROM admin_audit_logs ORDER BY id")]
    assert acts == ["user.suspend", "user.restore"]


async def test_admin_cannot_suspend_self_or_other_admins_or_unknown(world, db):
    w = world
    rid = await user_id(db, "root")
    assert (await w["root"].post(f"/admin/users/{rid}/suspend", {"reason": "x"}, token_from="/")).status_code == 400
    async with db.acquire() as c:
        await c.execute("UPDATE users SET role='admin' WHERE username='carol'")
    cid = await user_id(db, "carol")
    assert (await w["root"].post(f"/admin/users/{cid}/suspend", {"reason": "x"}, token_from="/")).status_code == 400
    assert (await w["root"].post("/admin/users/99999/suspend", {"reason": "x"}, token_from="/")).status_code == 404


async def test_resolve_report_statuses(world, db):
    w = world
    await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")
    assert (await w["root"].post("/admin/reports/1/resolve", {"status": "bogus"}, token_from="/")).status_code == 422
    assert (await w["root"].post("/admin/reports/1/resolve", {"status": "reviewing", "reason": "looking"}, token_from="/")).status_code == 303
    assert (await w["root"].post("/admin/reports/1/resolve", {"status": "dismissed", "reason": "fine"}, token_from="/")).status_code == 303
    assert (await w["root"].post("/admin/reports/999/resolve", {"status": "dismissed"}, token_from="/")).status_code == 404
    async with db.acquire() as c:
        r = await c.fetchrow("SELECT * FROM reports WHERE id=1")
        assert r["status"] == "dismissed" and r["resolution_note"] == "fine"
        assert await c.fetchval("SELECT count(*) FROM admin_audit_logs") == 2
    # once dismissed the same user may report again
    assert (await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")).status_code == 303


async def test_admin_users_listing_hides_nothing_sensitive(world):
    page = (await world["root"].get("/admin/users")).text
    assert "argon2" not in page and "password" not in page.lower().replace("<th>", "")


async def test_report_content_snapshot_survives_deletion(world, db):
    w = world
    await w["bob"].post(f"/report/post/{w['pid']}", {"category": "spam"}, token_from="/")
    await w["alice"].post(f"/p/{w['pid']}/delete", token_from="/")
    async with db.acquire() as c:
        r = await c.fetchrow("SELECT * FROM reports")
    assert r["post_id"] is None and r["target_excerpt"] == "offensive content"
    assert (await w["root"].get("/admin/reports/1")).status_code == 200


async def test_admin_delete_removes_post_tree_and_stored_media(world, db, tmp):
    from .conftest import png_bytes, stored_keys
    w = world
    r = await w["alice"].post("/posts/new", {"body": "with image", "visibility": "public"},
                              files=[("files", ("a.png", png_bytes(), "image/png"))], token_from="/")
    pid = r.headers["location"].split("/p/")[1].split("?")[0]
    await w["bob"].post(f"/p/{pid}/like", {}, token_from="/")
    async with db.acquire() as c:
        key = await c.fetchval("SELECT m.storage_key FROM media m JOIN posts p ON p.id = m.post_id WHERE p.public_id=$1", pid)
    assert key in await stored_keys(db, tmp)
    assert (await w["root"].post(f"/admin/posts/{pid}/remove", {"reason": "spam"}, token_from="/")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM posts WHERE public_id=$1", pid) == 0
        assert await c.fetchval("SELECT count(*) FROM media WHERE storage_key=$1", key) == 0
    assert key not in await stored_keys(db, tmp)  # bytes removed from storage, not left for the sweeper


async def test_admin_delete_comment_removes_stored_media_and_keeps_report(world, db, tmp):
    from .conftest import png_bytes, stored_keys
    w = world
    r = await w["bob"].post(f"/p/{w['pid']}/comments", {"body": "pic"},
                            files=[("files", ("a.png", png_bytes(), "image/png"))], token_from="/")
    cid = r.headers["location"].split("#c-")[1]
    await w["alice"].post(f"/report/comment/{cid}", {"category": "spam", "explanation": ""}, token_from="/")
    async with db.acquire() as c:
        key = await c.fetchval("SELECT m.storage_key FROM media m JOIN comments k ON k.id = m.comment_id WHERE k.public_id=$1", cid)
    assert key in await stored_keys(db, tmp)
    assert (await w["root"].post(f"/admin/comments/{cid}/remove", {"reason": "spam"}, token_from="/")).status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM comments WHERE public_id=$1", cid) == 0
        rep = await c.fetchrow("SELECT status, comment_id, target_excerpt FROM reports")
    assert rep["status"] == "actioned" and rep["comment_id"] is None and rep["target_excerpt"] == "pic"
    assert key not in await stored_keys(db, tmp)
