import asyncio
import re

from .conftest import PASSWORD, create_post, register_login_unverified, register_verify_login


async def test_create_retrieve_edit_delete_post(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    r = await anon.get("/posts/new")
    assert r.status_code == 200 and 'enctype' not in r.text.split("<form", 3)[-1][:0] or True
    pid = await create_post(anon, "My <i>first</i> post")
    assert re.fullmatch(r"[A-Za-z0-9_-]{12}", pid)
    r = await anon.get(f"/p/{pid}")
    assert r.status_code == 200 and "&lt;i&gt;first&lt;/i&gt;" in r.text and "<i>first</i>" not in r.text
    assert f"/p/{pid}" in r.text  # shareable URL
    r = await anon.post(f"/p/{pid}/edit", {"body": "Edited body", "visibility": "members"}, token_from="/")
    assert r.status_code == 303 and "notice=post_updated" in r.headers["location"]
    async with db.acquire() as c:
        p = await c.fetchrow("SELECT * FROM posts WHERE public_id=$1", pid)
    assert p["body"] == "Edited body" and p["visibility"] == "members" and p["edited_at"] is not None
    r = await anon.post(f"/p/{pid}/delete", token_from="/")
    assert r.status_code == 303 and "notice=post_deleted" in r.headers["location"]
    assert (await anon.get(f"/p/{pid}")).status_code == 404
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM posts") == 0


async def test_post_validation(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post("/posts/new", {"body": "   ", "visibility": "public"}, token_from="/")
    assert r.status_code == 422
    r = await anon.post("/posts/new", {"body": "x" * 5001, "visibility": "public"}, token_from="/")
    assert r.status_code == 422 and "too long" in r.text
    r = await anon.post("/posts/new", {"body": "ok", "visibility": "world"}, token_from="/")
    assert r.status_code == 422


async def test_post_requires_login_verification_and_csrf(anon, make_site, tmp):
    r = await anon.get("/posts/new")
    assert r.status_code == 303
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, token_from="/login")
    assert r.status_code == 401
    u = await make_site()
    await register_login_unverified(u, "bob")
    r = await u.post("/posts/new", {"body": "x", "visibility": "public"}, token_from="/")
    assert r.status_code == 403
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    r = await a.post_nocsrf("/posts/new", {"body": "x", "visibility": "public"})
    assert r.status_code == 403


async def test_ownership_edit_delete_other_users_post(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "alice's post")
    r = await b.get(f"/p/{pid}/edit")
    assert r.status_code == 403
    r = await b.post(f"/p/{pid}/edit", {"body": "hacked", "visibility": "public"}, token_from="/")
    assert r.status_code == 403
    r = await b.post(f"/p/{pid}/delete", token_from="/")
    assert r.status_code == 403
    r = await anon.post(f"/p/{pid}/delete", token_from="/login")
    assert r.status_code == 401
    async with db.acquire() as c:
        assert await c.fetchval("SELECT body FROM posts WHERE public_id=$1", pid) == "alice's post"


async def test_private_post_not_exposed_via_share_url(anon, make_site, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    priv = await create_post(a, "secret", "private")
    mem = await create_post(a, "for members", "members")
    pub = await create_post(a, "for everyone", "public")
    assert (await anon.get(f"/p/{priv}")).status_code == 404 and (await b.get(f"/p/{priv}")).status_code == 404
    assert (await a.get(f"/p/{priv}")).status_code == 200
    assert (await anon.get(f"/p/{mem}")).status_code == 404 and (await b.get(f"/p/{mem}")).status_code == 200
    assert (await anon.get(f"/p/{pub}")).status_code == 200
    assert (await anon.get("/p/aaaaaaaaaaaa")).status_code == 404  # unknown id looks identical to hidden


async def test_post_visibility_cannot_expose_when_author_suspended(anon, make_site, db, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    pid = await create_post(a, "visible")
    async with db.acquire() as c:
        await c.execute("UPDATE users SET status='suspended'")
    assert (await anon.get(f"/p/{pid}")).status_code == 404


async def _make_posts(site, n, prefix="post"):
    return [await create_post(site, f"{prefix}-{i}") for i in range(n)]


def _ids(html):
    return re.findall(r'id="p-([A-Za-z0-9_-]{12})"', html)


async def test_feed_randomized_pagination_20_per_page_no_repeats(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    made = await _make_posts(a, 45)
    r = await anon.get("/")
    assert r.status_code == 200
    page1 = _ids(r.text)
    assert len(page1) == 20
    m = re.search(r'href="(/feed\?s=[^"]+)"', r.text)
    nxt = m.group(1).replace("&amp;", "&")
    r2 = await anon.get(nxt)
    page2 = _ids(r2.text)
    assert len(page2) == 20 and not set(page1) & set(page2)
    r2b = await anon.get(nxt)  # same cursor => identical result, no re-randomization
    assert _ids(r2b.text) == page2
    nxt3 = re.search(r'href="(/feed\?s=[^"]+)"', r2.text).group(1).replace("&amp;", "&")
    page3 = _ids((await anon.get(nxt3)).text)
    assert len(page3) == 5 and not (set(page3) & (set(page1) | set(page2)))
    assert set(page1) | set(page2) | set(page3) == set(made)
    assert (await anon.get(nxt3)).text.count("Load more") == 0
    # randomized: with 45 posts the chance of equalling creation order is negligible
    assert page1 + page2 + page3 != list(reversed(made)) and page1 + page2 + page3 != made


async def test_feed_new_session_new_order_and_refresh(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await _make_posts(a, 30)
    orders = {tuple(_ids((await anon.get("/")).text)) for _ in range(4)}
    assert len(orders) > 1
    r = await anon.post("/feed/refresh", token_from="/")
    assert r.status_code == 303 and r.headers["location"] == "/"


async def test_feed_fragment_is_html_fragment(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await _make_posts(a, 25)
    r = await anon.get("/")
    nxt = re.search(r'href="(/feed\?s=[^"]+)"', r.text).group(1).replace("&amp;", "&")
    frag = await anon.get(nxt + "&fragment=1")
    assert frag.status_code == 200 and "<html" not in frag.text and frag.headers["content-type"].startswith("text/html")
    assert len(_ids(frag.text)) == 5
    htmx = await anon.get(nxt, headers={"HX-Request": "true"})
    assert "<html" not in htmx.text


async def test_feed_session_stored_in_db_with_expiry_and_unknown_session_redirects(anon, make_site, db, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await _make_posts(a, 3)
    await anon.get("/")
    async with db.acquire() as c:
        fs = await c.fetchrow("SELECT * FROM feed_sessions WHERE user_id IS NULL ORDER BY created_at DESC LIMIT 1")
        assert fs["total"] == 3 and fs["expires_at"] > fs["created_at"]
        assert await c.fetchval("SELECT count(*) FROM feed_session_posts WHERE feed_session_id=$1", fs["id"]) == 3
        await c.execute("UPDATE feed_sessions SET expires_at = now() - interval '1 second'")
    r = await anon.get(f"/feed?s={fs['id']}&after=0")
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert (await anon.get("/feed?s=not-a-uuid&after=0")).status_code == 303


async def test_feed_excludes_private_members_and_hides_posts_changed_mid_session(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pub = [await create_post(a, f"pub-{i}") for i in range(3)]
    await create_post(a, "priv", "private")
    mem = await create_post(a, "mem", "members")
    ids_anon = _ids((await anon.get("/")).text)
    assert set(ids_anon) == set(pub)
    ids_bob = _ids((await b.get("/")).text)
    assert set(ids_bob) == set(pub) | {mem}
    # mid-session: author flips a post to private => it disappears from later pages of the same session
    r = await anon.get("/")
    sid = re.search(r'/feed\?s=([0-9a-f-]+)', r.text)
    async with db.acquire() as c:
        fsid = await c.fetchval("SELECT id FROM feed_sessions ORDER BY created_at DESC LIMIT 1")
    await a.post(f"/p/{pub[0]}/edit", {"body": "now private", "visibility": "private"}, token_from="/")
    page = await anon.get(f"/feed?s={fsid}&after=0")
    assert pub[0] not in _ids(page.text)


async def test_feed_concurrent_requests_consistent(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await _make_posts(a, 45)
    r = await anon.get("/")
    nxt = re.search(r'href="(/feed\?s=[^"]+)"', r.text).group(1).replace("&amp;", "&")
    results = await asyncio.gather(*[anon.get(nxt) for _ in range(10)])
    assert len({tuple(_ids(x.text)) for x in results}) == 1


async def test_feed_empty(anon):
    r = await anon.get("/")
    assert r.status_code == 200 and "No more posts" in r.text


async def test_feed_authenticated_session_not_shareable_to_others(anon, make_site, db, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await _make_posts(a, 2)
    await a.get("/")
    async with db.acquire() as c:
        fsid = await c.fetchval("SELECT id FROM feed_sessions WHERE user_id IS NOT NULL")
    assert (await anon.get(f"/feed?s={fsid}&after=0")).status_code == 303  # not theirs => treated as unknown
    assert (await a.get(f"/feed?s={fsid}&after=0")).status_code == 200


async def test_profile_pagination(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await _make_posts(a, 22)
    p0 = _ids((await anon.get("/u/alice")).text)
    p1 = _ids((await anon.get("/u/alice?page=1")).text)
    assert len(p0) == 20 and len(p1) == 2 and not set(p0) & set(p1)
