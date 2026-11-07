from .conftest import PASSWORD, stored_keys, create_post, jpeg_bytes, png_bytes, register_login_unverified, register_verify_login, user_id


async def test_public_profile_visible_to_anonymous(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    await create_post(a, "public post by alice")
    await create_post(a, "members only post", "members")
    await create_post(a, "private post", "private")
    r = await anon.get("/u/alice")
    assert r.status_code == 200 and "public post by alice" in r.text
    assert "members only post" not in r.text and "private post" not in r.text
    assert "joined" in r.text  # account creation timestamp
    me = await a.get("/u/alice")
    assert "private post" in me.text and "members only post" in me.text  # owner sees all


async def test_profile_lookup_case_insensitive_and_missing(anon, make_site, tmp):
    a = await make_site()
    await register_verify_login(a, tmp, "alice")
    assert (await anon.get("/u/ALICE")).status_code == 200
    assert (await anon.get("/u/ghost")).status_code == 404


async def test_profile_visibility_levels(anon, make_site, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    pid = await create_post(a, "hello")
    r = await a.post("/settings/profile", {"username": "alice", "display_name": "Alice", "bio": "hi", "visibility": "members"}, token_from="/settings")
    assert r.status_code == 303
    assert (await anon.get("/u/alice")).status_code == 404
    assert (await b.get("/u/alice")).status_code == 200
    assert (await anon.get(f"/p/{pid}")).status_code == 404  # profile gate also covers shared URLs
    assert (await b.get(f"/p/{pid}")).status_code == 200
    r = await a.post("/settings/profile", {"username": "alice", "display_name": "Alice", "bio": "hi", "visibility": "private"}, token_from="/settings")
    assert (await b.get("/u/alice")).status_code == 404 and (await b.get(f"/p/{pid}")).status_code == 404
    assert (await a.get("/u/alice")).status_code == 200


async def test_edit_own_profile_persists(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post("/settings/profile", {"username": "alice", "display_name": "Alice <b>W</b>", "bio": "Hello & welcome", "visibility": "public"}, token_from="/settings")
    assert r.status_code == 303 and "notice=profile_saved" in r.headers["location"]
    async with db.acquire() as c:
        p = await c.fetchrow("SELECT * FROM user_profiles WHERE user_id=(SELECT id FROM users WHERE username='alice')")
    assert p["display_name"] == "Alice <b>W</b>" and p["bio"] == "Hello & welcome"
    page = (await anon.get("/u/alice")).text
    assert "<b>W</b>" not in page and "&lt;b&gt;W&lt;/b&gt;" in page  # XSS-safe


async def test_profile_validation(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    base = {"username": "alice", "display_name": "A", "bio": "", "visibility": "public"}
    for patch, msg in [({"display_name": ""}, "Display name"), ({"display_name": "x" * 51}, "Display name"), ({"bio": "x" * 501}, "Bio"),
                       ({"visibility": "everyone"}, "Invalid visibility"), ({"username": "no spaces"}, "Username")]:
        r = await anon.post("/settings/profile", {**base, **patch}, token_from="/settings")
        assert r.status_code == 422 and msg in r.text, (patch, r.status_code)


async def test_username_conflict_and_change(anon, make_site, tmp):
    b = await make_site()
    await register_verify_login(b, tmp, "bob")
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post("/settings/profile", {"username": "Bob", "display_name": "A", "bio": "", "visibility": "public"}, token_from="/settings")
    assert r.status_code == 409
    r = await anon.post("/settings/profile", {"username": "alice2", "display_name": "A", "bio": "", "visibility": "public"}, token_from="/settings")
    assert r.status_code == 303 and (await anon.get("/u/alice2")).status_code == 200 and (await anon.get("/u/alice")).status_code == 404


async def test_settings_requires_login_and_csrf(anon, tmp):
    r = await anon.get("/settings")
    assert r.status_code == 303 and r.headers["location"].startswith("/login?next=")
    r = await anon.post("/settings/profile", {"username": "x", "display_name": "x"}, token_from="/login")
    assert r.status_code == 401
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post_nocsrf("/settings/profile", {"username": "x", "display_name": "x"})
    assert r.status_code == 403


async def test_cannot_modify_other_users_profile(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    # the API has no user-id parameter: a smuggled one must be ignored
    r = await b.post("/settings/profile", {"username": "bob", "display_name": "Bobby", "bio": "", "visibility": "public", "user_id": str(await user_id(db, "alice"))}, token_from="/settings")
    assert r.status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT display_name FROM user_profiles WHERE user_id=(SELECT id FROM users WHERE username='alice')") == "alice"
        assert await c.fetchval("SELECT display_name FROM user_profiles WHERE user_id=(SELECT id FROM users WHERE username='bob')") == "Bobby"


async def test_avatar_upload_replace_remove_and_access(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    f = {"avatar": ("me.png", png_bytes(size=(64, 64)), "image/png")}
    r = await a.post("/settings/profile", {"username": "alice", "display_name": "A", "bio": "", "visibility": "public"}, files=f, token_from="/settings")
    assert r.status_code == 303
    async with db.acquire() as c:
        m = await c.fetchrow("SELECT m.* FROM media m JOIN user_profiles p ON p.avatar_media_id=m.id")
    assert m and m["kind"] == "image" and m["storage_key"].endswith(".png") and m["storage_key"] != "me.png"
    assert m["storage_key"] in await stored_keys(db, tmp)
    r = await anon.get(f"/media/{m['storage_key']}")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png" and r.headers["x-content-type-options"] == "nosniff"
    # replace
    r = await a.post("/settings/profile", {"username": "alice", "display_name": "A", "bio": "", "visibility": "public"}, files={"avatar": ("x.jpg", jpeg_bytes(), "image/jpeg")}, token_from="/settings")
    assert r.status_code == 303 and m["storage_key"] not in await stored_keys(db, tmp)
    # private profile hides the avatar from others
    await a.post("/settings/profile", {"username": "alice", "display_name": "A", "bio": "", "visibility": "private"}, token_from="/settings")
    async with db.acquire() as c:
        key = await c.fetchval("SELECT storage_key FROM media")
    assert (await anon.get(f"/media/{key}")).status_code == 404 and (await a.get(f"/media/{key}")).status_code == 200
    # remove
    await a.post("/settings/profile", {"username": "alice", "display_name": "A", "bio": "", "visibility": "public", "remove_avatar": "1"}, token_from="/settings")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM media") == 0
    assert await stored_keys(db, tmp) == set()


async def test_avatar_rejects_non_image_and_video(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    base = {"username": "alice", "display_name": "A", "bio": "", "visibility": "public"}
    r = await anon.post("/settings/profile", base, files={"avatar": ("a.png", b"MZ\x90\x00 this is an exe", "image/png")}, token_from="/settings")
    assert r.status_code == 415
    from .conftest import MP4_BYTES
    r = await anon.post("/settings/profile", base, files={"avatar": ("a.mp4", MP4_BYTES, "video/mp4")}, token_from="/settings")
    assert r.status_code == 415
