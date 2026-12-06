import asyncio
import re

from .conftest import create_post, register_login_unverified, register_verify_login


async def _comment(site, pid, body="nice post"):
    r = await site.post(f"/p/{pid}/comments", {"body": body}, token_from="/")
    assert r.status_code == 303, r.text
    m = re.search(r"#c-([A-Za-z0-9_-]{12})", r.headers["location"])
    return m.group(1)


async def test_comment_crud(anon, make_site, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "post")
    cid = await _comment(anon, pid, "first <b>comment</b>")
    page = await anon.get(f"/p/{pid}")
    assert "first &lt;b&gt;comment&lt;/b&gt;" in page.text and f'id="c-{cid}"' in page.text
    assert (await anon.get(f"/c/{cid}/edit")).status_code == 200
    r = await anon.post(f"/c/{cid}/edit", {"body": "edited"}, token_from="/")
    assert r.status_code == 303 and r.headers["location"] == f"/p/{pid}?c={cid}#c-{cid}"
    async with db.acquire() as c:
        row = await c.fetchrow("SELECT * FROM comments WHERE public_id=$1", cid)
    assert row["body"] == "edited" and row["edited_at"] is not None
    r = await anon.post(f"/c/{cid}/delete", token_from="/")
    assert r.status_code == 303 and "notice=comment_deleted" in r.headers["location"]
    assert cid not in (await anon.get(f"/p/{pid}")).text


async def test_comment_validation(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "post")
    assert (await anon.post(f"/p/{pid}/comments", {"body": "  "}, token_from="/")).status_code == 422
    assert (await anon.post(f"/p/{pid}/comments", {"body": "x" * 2001}, token_from="/")).status_code == 422
    cid = await _comment(anon, pid)
    assert (await anon.post(f"/c/{cid}/edit", {"body": ""}, token_from="/")).status_code == 422


async def test_comment_authorization(anon, make_site, db, tmp):
    a, b, u = await make_site(), await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    await register_login_unverified(u, "carol")
    pid = await create_post(a, "post")
    cid = await _comment(a, pid, "alice says")
    assert (await anon.post(f"/p/{pid}/comments", {"body": "x"}, token_from="/login")).status_code == 401
    assert (await u.post(f"/p/{pid}/comments", {"body": "x"}, token_from="/")).status_code == 403  # unverified
    assert (await b.get(f"/c/{cid}/edit")).status_code == 403
    assert (await b.post(f"/c/{cid}/edit", {"body": "hacked"}, token_from="/")).status_code == 403
    assert (await b.post(f"/c/{cid}/delete", token_from="/")).status_code == 403
    assert (await anon.post(f"/c/{cid}/delete", token_from="/login")).status_code == 401
    assert (await a.post_nocsrf(f"/c/{cid}/delete", {"x": "y"})).status_code == 403
    async with db.acquire() as c:
        assert await c.fetchval("SELECT body FROM comments WHERE public_id=$1", cid) == "alice says"
    # post author cannot delete someone else's comment either
    cid_b = await _comment(b, pid, "bob says")
    assert (await a.post(f"/c/{cid_b}/delete", token_from="/")).status_code == 403


async def test_comment_on_hidden_post_denied(anon, make_site, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    priv = await create_post(a, "secret", "private")
    r = await b.post(f"/p/{priv}/comments", {"body": "sneaky"}, token_from="/")
    assert r.status_code == 404
    assert (await b.post("/p/aaaaaaaaaaaa/comments", {"body": "x"}, token_from="/")).status_code == 404


async def test_deleting_post_deletes_comments_and_likes(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "post")
    cid = await _comment(anon, pid)
    await anon.post(f"/p/{pid}/like", token_from="/")
    await anon.post(f"/c/{cid}/like", token_from="/")
    await anon.post(f"/p/{pid}/delete", token_from="/")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM comments") == 0 and await c.fetchval("SELECT count(*) FROM likes") == 0


async def test_like_unlike_post_counts_consistent(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "post")
    r = await b.post(f"/p/{pid}/like", token_from="/")
    assert r.status_code == 303 and r.headers["location"] == f"/p/{pid}"
    r = await b.post(f"/p/{pid}/like", token_from="/")  # duplicate => idempotent
    assert r.status_code == 303
    r = await a.post(f"/p/{pid}/like", token_from="/")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT like_count FROM posts WHERE public_id=$1", pid) == 2
        assert await c.fetchval("SELECT count(*) FROM likes") == 2
    assert "Unlike (2)" in (await b.get(f"/p/{pid}")).text
    await b.post(f"/p/{pid}/unlike", token_from="/")
    await b.post(f"/p/{pid}/unlike", token_from="/")  # duplicate unlike => no negative count
    async with db.acquire() as c:
        assert await c.fetchval("SELECT like_count FROM posts WHERE public_id=$1", pid) == 1
        assert await c.fetchval("SELECT count(*) FROM likes") == 1


async def test_like_htmx_returns_fragment(anon, make_site, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "post")
    r = await anon.post(f"/p/{pid}/like", token_from="/", headers={"HX-Request": "true"})
    assert r.status_code == 200 and "<html" not in r.text and "Unlike (1)" in r.text and r.headers["content-type"].startswith("text/html")


async def test_comment_likes(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "post")
    cid = await _comment(a, pid)
    r = await b.post(f"/c/{cid}/like", token_from="/")
    assert r.status_code == 303 and r.headers["location"] == f"/p/{pid}?c={cid}#c-{cid}"
    await b.post(f"/c/{cid}/like", token_from="/")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT like_count FROM comments WHERE public_id=$1", cid) == 1
    await b.post(f"/c/{cid}/unlike", token_from="/")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT like_count FROM comments WHERE public_id=$1", cid) == 0


async def test_like_authorization(anon, make_site, db, tmp):
    a, b, u = await make_site(), await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    await register_login_unverified(u, "carol")
    pid = await create_post(a, "post")
    priv = await create_post(a, "priv", "private")
    assert (await anon.post(f"/p/{pid}/like", token_from="/login")).status_code == 401
    assert (await u.post(f"/p/{pid}/like", token_from="/")).status_code == 403
    assert (await b.post(f"/p/{priv}/like", token_from="/")).status_code == 404  # cannot like what you cannot see
    assert (await b.post_nocsrf(f"/p/{pid}/like", {"x": "y"})).status_code == 403
    assert (await b.post("/p/aaaaaaaaaaaa/like", token_from="/")).status_code == 404
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM likes") == 0


async def test_concurrent_likes_no_duplicates_and_consistent_count(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "post")
    tok = await b.token("/")
    rs = await asyncio.gather(*[b.c.post(f"/p/{pid}/like", data={"csrf_token": tok}) for _ in range(12)])
    assert all(r.status_code == 303 for r in rs)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM likes") == 1
        assert await c.fetchval("SELECT like_count FROM posts WHERE public_id=$1", pid) == 1
    rs = await asyncio.gather(*[b.c.post(f"/p/{pid}/unlike", data={"csrf_token": tok}) for _ in range(12)])
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM likes") == 0 and await c.fetchval("SELECT like_count FROM posts WHERE public_id=$1", pid) == 0


async def test_db_constraints_block_duplicate_and_invalid_likes(db, anon, tmp):
    import asyncpg
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "post")
    async with db.acquire() as c:
        post_id = await c.fetchval("SELECT id FROM posts WHERE public_id=$1", pid)
        await c.execute("INSERT INTO likes (user_id, post_id) VALUES (1,$1)", post_id)
        for sql in ("INSERT INTO likes (user_id, post_id) VALUES (1,%d)" % post_id, "INSERT INTO likes (user_id) VALUES (1)",
                    "UPDATE posts SET like_count = -1"):
            try:
                await c.execute(sql)
            except (asyncpg.UniqueViolationError, asyncpg.CheckViolationError):
                continue
            raise AssertionError("constraint did not fire: " + sql)
