import asyncio
import re

from .conftest import (PASSWORD, link_token, make_admin, read_outbox, register, register_login_unverified,
                       register_verify_login, user_id, wait_email)


async def test_register_page_has_form_and_csrf(anon):
    r = await anon.get("/register")
    assert r.status_code == 200 and 'name="csrf_token"' in r.text and "text/html" in r.headers["content-type"]
    assert "postify_csrf" in r.headers.get("set-cookie", "") and "HttpOnly" in r.headers["set-cookie"]


async def test_register_success_creates_user_argon2id_and_sends_email(anon, db, tmp):
    r = await register(anon, "alice")
    assert r.status_code == 303 and r.headers["location"] == "/check-email"
    async with db.acquire() as c:
        u = await c.fetchrow("SELECT * FROM users WHERE username='alice'")
        assert u["password_hash"].startswith("$argon2id$") and PASSWORD not in u["password_hash"]
        assert u["email_verified_at"] is None and u["role"] == "user" and u["status"] == "active"
        assert await c.fetchval("SELECT display_name FROM user_profiles WHERE user_id=$1", u["id"]) == "alice"
        tok = await c.fetchrow("SELECT * FROM email_verification_tokens WHERE user_id=$1", u["id"])
        assert tok["used_at"] is None and len(tok["token_hash"]) == 64
    msgs = await wait_email(tmp, "alice@example.com")
    assert msgs[0]["subject"].startswith("Verify") and "/verify-email?token=" in msgs[0]["text"]
    assert "<a href=" in msgs[0]["html"]
    raw = link_token(msgs[0]["text"])
    assert raw != tok["token_hash"]  # DB stores only a hash
    r = await anon.get("/check-email")
    assert r.status_code == 200


async def test_register_validation_errors(anon, db):
    cases = [
        ({"username": "a", "email": "a@example.com", "password": PASSWORD, "password_confirm": PASSWORD}, "Username"),
        ({"username": "bad name!", "email": "a@example.com", "password": PASSWORD, "password_confirm": PASSWORD}, "Username"),
        ({"username": "alice", "email": "not-an-email", "password": PASSWORD, "password_confirm": PASSWORD}, "valid email"),
        ({"username": "alice", "email": "a@example.com", "password": "short", "password_confirm": "short"}, "at least 10"),
        ({"username": "alice", "email": "a@example.com", "password": PASSWORD, "password_confirm": PASSWORD + "x"}, "do not match"),
        ({"username": "alice", "email": "a@example.com", "password": "xxalicexxxxx", "password_confirm": "xxalicexxxxx"}, "must not contain"),
    ]
    for data, msg in cases:
        r = await anon.post("/register", data, token_from="/register")
        assert r.status_code == 422, (data, r.text)
        assert msg in r.text
        assert PASSWORD not in r.text
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM users") == 0


async def test_register_html_escapes_input(anon):
    r = await anon.post("/register", {"username": "<script>alert(1)</script>", "email": "x@example.com", "password": PASSWORD, "password_confirm": PASSWORD}, token_from="/register")
    assert r.status_code == 422 and "<script>alert(1)</script>" not in r.text and "&lt;script&gt;" in r.text


async def test_register_duplicates_case_insensitive(anon, db):
    assert (await register(anon, "alice")).status_code == 303
    r = await register(anon, "ALICE", "other@example.com")
    assert r.status_code == 409
    r = await register(anon, "alice2", "Alice@Example.com")
    assert r.status_code == 409
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM users") == 1


async def test_verify_email_flow_single_use(anon, db, tmp):
    await register(anon, "alice")
    tok = link_token((await wait_email(tmp, "alice@example.com"))[0]["text"])
    r = await anon.get(f"/verify-email?token={tok}")
    assert r.status_code == 200 and tok in r.text
    async with db.acquire() as c:  # GET must not consume
        assert await c.fetchval("SELECT email_verified_at FROM users WHERE username='alice'") is None
    r = await anon.post("/verify-email", {"token": tok}, token_from=f"/verify-email?token={tok}")
    assert r.status_code == 303 and "notice=verified" in r.headers["location"]
    async with db.acquire() as c:
        assert await c.fetchval("SELECT email_verified_at FROM users WHERE username='alice'") is not None
        assert await c.fetchval("SELECT used_at FROM email_verification_tokens") is not None
    r = await anon.post("/verify-email", {"token": tok}, token_from="/login")
    assert r.status_code == 400
    assert (await anon.get(f"/verify-email?token={tok}")).status_code == 400


async def test_verify_email_invalid_and_expired_token(anon, db, tmp):
    r = await anon.post("/verify-email", {"token": "nonsense"}, token_from="/login")
    assert r.status_code == 400
    await register(anon, "alice")
    tok = link_token((await wait_email(tmp, "alice@example.com"))[0]["text"])
    async with db.acquire() as c:
        await c.execute("UPDATE email_verification_tokens SET expires_at = now() - interval '1 minute'")
    assert (await anon.post("/verify-email", {"token": tok}, token_from="/login")).status_code == 400
    assert (await anon.get(f"/verify-email?token={tok}")).status_code == 400


async def test_login_by_username_and_email_sets_secure_cookie(anon, db, make_site):
    await register(anon, "alice")
    for ident in ("alice", "ALICE", "alice@example.com"):
        s = await make_site()
        r = await s.post("/login", {"identifier": ident, "password": PASSWORD})
        assert r.status_code == 303 and r.headers["location"] == "/"
        sc = r.headers["set-cookie"]
        assert "postify_session=" in sc and "HttpOnly" in sc and "Path=/" in sc and "SameSite=lax" in sc and "Max-Age=" in sc
        tokval = s.session_cookie
        assert len(tokval) >= 40
        async with db.acquire() as c:
            assert await c.fetchval("SELECT count(*) FROM sessions WHERE revoked_at IS NULL") >= 1
            assert await c.fetchval("SELECT count(*) FROM sessions WHERE session_hash=$1", tokval) == 0  # raw token not stored
        page = await s.get("/")
        assert "Log out" in page.text and "@alice" in page.text


async def test_login_generic_errors_and_no_user_enumeration(anon):
    await register(anon, "alice")
    r1 = await anon.post("/login", {"identifier": "alice", "password": "wrong-password-1"})
    r2 = await anon.post("/login", {"identifier": "ghost", "password": "wrong-password-1"})
    assert r1.status_code == r2.status_code == 401
    strip = lambda t: re.sub(r'name="csrf_token" value="[^"]+"', "", t)
    msg = "Invalid username/email or password."
    assert msg in r1.text and msg in r2.text
    assert strip(r1.text).replace("alice", "X") == strip(r2.text).replace("ghost", "X")
    assert "session" not in r1.headers.get("set-cookie", "")


async def test_login_rate_limit_per_identifier(anon):
    await register(anon, "alice")
    codes = []
    for _ in range(7):
        r = await anon.post("/login", {"identifier": "alice", "password": "wrong-password-1"})
        codes.append(r.status_code)
    assert codes[:5] == [401] * 5 and codes[5:] == [429, 429]
    r = await anon.post("/login", {"identifier": "alice", "password": PASSWORD})  # even correct pw blocked while limited
    assert r.status_code == 429


async def test_login_open_redirect_blocked(anon, make_site):
    await register(anon, "alice")
    s = await make_site()
    r = await s.post("/login", {"identifier": "alice", "password": PASSWORD, "next": "https://evil.example/"})
    assert r.headers["location"] == "/"
    s = await make_site()
    r = await s.post("/login", {"identifier": "alice", "password": PASSWORD, "next": "//evil.example"})
    assert r.headers["location"] == "/"
    s = await make_site()
    r = await s.post("/login", {"identifier": "alice", "password": PASSWORD, "next": "/settings"})
    assert r.headers["location"] == "/settings"


async def test_session_fixation_new_id_on_login(anon):
    await register(anon, "alice")
    anon.c.cookies.set("postify_session", "attacker-chosen-session-id-0123456789", domain="127.0.0.1")
    r = await anon.post("/login", {"identifier": "alice", "password": PASSWORD})
    assert r.status_code == 303
    assert anon.session_cookie != "attacker-chosen-session-id-0123456789"
    other = await anon.get("/")
    assert "Log out" in other.text


async def test_forged_session_cookie_is_anonymous(anon):
    anon.c.cookies.set("postify_session", "A" * 43, domain="127.0.0.1")
    r = await anon.get("/settings")
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


async def test_logout_revokes_server_side_session(anon, db, rds, make_site):
    await register(anon, "alice")
    await anon.post("/login", {"identifier": "alice", "password": PASSWORD})
    old = anon.session_cookie
    stolen = await make_site()
    stolen.c.cookies.set("postify_session", old, domain="127.0.0.1")
    assert "Log out" in (await stolen.get("/")).text
    tok = await anon.token("/")
    r = await anon.c.post("/logout", data={"csrf_token": tok})
    assert r.status_code == 303 and "notice=logged_out" in r.headers["location"]
    assert "postify_session=\"\"" in r.headers["set-cookie"] or "Max-Age=0" in r.headers["set-cookie"]
    r = await stolen.get("/settings")  # replayed cookie no longer valid
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM sessions WHERE revoked_at IS NULL") == 0
    assert not await rds.keys("sess:*")


async def test_logout_requires_csrf(anon):
    await register(anon, "alice")
    await anon.post("/login", {"identifier": "alice", "password": PASSWORD})
    r = await anon.post_nocsrf("/logout", {"x": "y"})
    assert r.status_code == 403
    assert "Log out" in (await anon.get("/")).text


async def test_authenticated_post_with_anon_csrf_token_rejected(anon):
    await register(anon, "alice")
    anon_tok = await anon.token("/login")
    await anon.post("/login", {"identifier": "alice", "password": PASSWORD}, token=anon_tok)
    r = await anon.c.post("/logout", data={"csrf_token": anon_tok})
    assert r.status_code == 403  # session csrf differs from the old anonymous token


async def test_unverified_user_limited(anon):
    await register_login_unverified(anon, "bob")
    page = await anon.get("/")
    assert "not verified" in page.text
    assert (await anon.get("/posts/new")).status_code == 403


async def test_resend_verification_and_rate_limit(anon, tmp):
    await register_login_unverified(anon, "bob")
    await wait_email(tmp, "bob@example.com", 1)
    r = await anon.post("/resend-verification", token_from="/")
    assert r.status_code == 303
    msgs = await wait_email(tmp, "bob@example.com", 2)
    old, new = link_token(msgs[0]["text"]), link_token(msgs[1]["text"])
    assert (await anon.post("/verify-email", {"token": old}, token_from="/")).status_code == 400  # superseded
    for _ in range(2):
        await anon.post("/resend-verification", token_from="/")
    assert (await anon.post("/resend-verification", token_from="/")).status_code == 429
    r = await anon.post("/verify-email", {"token": new}, token_from="/")
    assert r.status_code in (303, 400)


async def test_verify_while_logged_in_rotates_session(anon, tmp):
    await register_login_unverified(anon, "bob")
    before = anon.session_cookie
    tok = link_token((await wait_email(tmp, "bob@example.com"))[0]["text"])
    r = await anon.post("/verify-email", {"token": tok}, token_from="/")
    assert r.status_code == 303 and r.headers["location"].startswith("/?")
    assert anon.session_cookie != before
    assert "not verified" not in (await anon.get("/")).text


async def test_password_reset_full_flow(anon, db, tmp, make_site):
    await register_verify_login(anon, tmp_dirs=tmp, username="alice")
    victim_browser = anon
    attacker = await make_site()
    r = await attacker.post("/forgot-password", {"email": "alice@example.com"}, token_from="/forgot-password")
    assert r.status_code == 303 and "notice=reset_sent" in r.headers["location"]
    msgs = [m for m in await wait_email(tmp, "alice@example.com", 2) if "Reset" in m["subject"]]
    tok = link_token(msgs[0]["text"])
    assert (await attacker.get(f"/reset-password?token={tok}")).status_code == 200
    new = "brand-new-password-42"
    r = await attacker.post("/reset-password", {"token": tok, "password": "short", "password_confirm": "short"}, token_from=f"/reset-password?token={tok}")
    assert r.status_code == 422  # bad password does not burn the token
    r = await attacker.post("/reset-password", {"token": tok, "password": new, "password_confirm": new}, token_from=f"/reset-password?token={tok}")
    assert r.status_code == 303 and "notice=password_reset" in r.headers["location"]
    r = await attacker.post("/reset-password", {"token": tok, "password": new + "x", "password_confirm": new + "x"}, token_from="/login")
    assert r.status_code == 400  # single use
    assert (await victim_browser.get("/settings")).status_code == 303  # existing sessions revoked
    r = await attacker.post("/login", {"identifier": "alice", "password": PASSWORD})
    assert r.status_code == 401
    r = await attacker.post("/login", {"identifier": "alice", "password": new})
    assert r.status_code == 303
    msgs = await wait_email(tmp, "alice@example.com", 3)
    assert any("changed" in m["subject"] for m in msgs)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM password_reset_tokens WHERE used_at IS NULL") == 0


async def test_password_reset_does_not_enumerate_and_sends_nothing_for_unknown(anon, tmp):
    r1 = await anon.post("/forgot-password", {"email": "ghost@example.com"}, token_from="/forgot-password")
    await register(anon, "alice")
    r2 = await anon.post("/forgot-password", {"email": "alice@example.com"}, token_from="/forgot-password")
    assert r1.status_code == r2.status_code == 303 and r1.headers["location"] == r2.headers["location"]
    await asyncio.sleep(0.5)
    assert read_outbox(tmp, "ghost@example.com") == []


async def test_password_reset_token_expiry(anon, db, tmp):
    await register(anon, "alice")
    await anon.post("/forgot-password", {"email": "alice@example.com"}, token_from="/forgot-password")
    msgs = [m for m in await wait_email(tmp, "alice@example.com", 2) if "Reset" in m["subject"]]
    tok = link_token(msgs[0]["text"])
    async with db.acquire() as c:
        await c.execute("UPDATE password_reset_tokens SET expires_at = now() - interval '1 second'")
    assert (await anon.get(f"/reset-password?token={tok}")).status_code == 400
    r = await anon.post("/reset-password", {"token": tok, "password": "another-good-pass", "password_confirm": "another-good-pass"}, token_from="/login")
    assert r.status_code == 400


async def test_forgot_password_rate_limited(anon):
    codes = [(await anon.post("/forgot-password", {"email": "x@example.com"}, token_from="/forgot-password")).status_code for _ in range(5)]
    assert codes[:3] == [303] * 3 and codes[3:] == [429, 429]


async def test_change_password_rotates_and_revokes_others(anon, make_site, tmp):
    await register_verify_login(anon, tmp, "alice")
    other = await make_site()
    await other.post("/login", {"identifier": "alice", "password": PASSWORD})
    assert "Log out" in (await other.get("/")).text
    before = anon.session_cookie
    new = "a-totally-new-password"
    r = await anon.post("/settings/password", {"current_password": "wrong", "new_password": new, "new_password_confirm": new}, token_from="/settings")
    assert r.status_code == 422 and "incorrect" in r.text
    r = await anon.post("/settings/password", {"current_password": PASSWORD, "new_password": new, "new_password_confirm": new}, token_from="/settings")
    assert r.status_code == 303 and "notice=password_changed" in r.headers["location"]
    assert anon.session_cookie != before and "Log out" in (await anon.get("/")).text
    assert (await other.get("/settings")).status_code == 303
    s = await make_site()
    assert (await s.post("/login", {"identifier": "alice", "password": PASSWORD})).status_code == 401
    assert (await s.post("/login", {"identifier": "alice", "password": new})).status_code == 303


async def test_change_email_flow(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post("/settings/email", {"new_email": "new@example.com", "email_password": "nope"}, token_from="/settings")
    assert r.status_code == 422
    r = await anon.post("/settings/email", {"new_email": "new@example.com", "email_password": PASSWORD}, token_from="/settings")
    assert r.status_code == 303 and "notice=email_pending" in r.headers["location"]
    async with db.acquire() as c:
        assert await c.fetchval("SELECT email FROM users WHERE username='alice'") == "alice@example.com"  # unchanged until confirmed
    tok = link_token((await wait_email(tmp, "new@example.com"))[0]["text"])
    before = [m for m in read_outbox(tmp, "alice@example.com") if "email address was changed" in m["subject"]]
    assert before == []  # requesting a change does not notify the old address; completing it does
    r = await anon.post("/verify-email", {"token": tok}, token_from="/")
    assert r.status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT email FROM users WHERE username='alice'") == "new@example.com"
    # The previous address is told, without revealing the new one.
    end = asyncio.get_running_loop().time() + 5
    while not (notes := [m for m in read_outbox(tmp, "alice@example.com") if "email address was changed" in m["subject"]]):
        assert asyncio.get_running_loop().time() < end, read_outbox(tmp)
        await asyncio.sleep(0.1)
    assert len(notes) == 1 and "alice" in notes[0]["text"]
    assert "new@example.com" not in notes[0]["text"] and "new@example.com" not in notes[0]["html"]
    assert not [m for m in read_outbox(tmp, "new@example.com") if "email address was changed" in m["subject"]]


async def test_first_verification_does_not_send_change_notice(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    await asyncio.sleep(0.3)
    assert not [m for m in read_outbox(tmp) if "email address was changed" in (m["subject"] or "")]


async def test_change_email_to_taken_address_rejected(anon, make_site, tmp):
    other = await make_site()
    await register(other, "carol")
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post("/settings/email", {"new_email": "carol@example.com", "email_password": PASSWORD}, token_from="/settings")
    assert r.status_code == 409


async def test_suspended_user_cannot_login_and_session_dies(anon, db, rds, make_site, tmp):
    await register_verify_login(anon, tmp, "alice")
    admin = await make_site()
    await register_verify_login(admin, tmp, "root")
    await make_admin(db, rds, "root")
    uid = await user_id(db, "alice")
    r = await admin.post("/admin/users/%d/suspend" % uid, {"reason": "abuse"}, token_from="/")
    assert r.status_code == 303
    assert (await anon.get("/settings")).status_code == 303  # existing session revoked
    s = await make_site()
    r = await s.post("/login", {"identifier": "alice", "password": PASSWORD})
    assert r.status_code == 403 and "suspended" in r.text
    assert "session" not in r.headers.get("set-cookie", "")


async def test_account_cache_invalidated_on_username_change(anon, rds, tmp):
    await register_verify_login(anon, tmp, "alice")
    await anon.get("/")
    keys = await rds.keys("acct:*")
    assert len(keys) == 1
    r = await anon.post("/settings/profile", {"username": "alice_new", "display_name": "Alice", "bio": "", "visibility": "public"}, token_from="/settings")
    assert r.status_code == 303
    assert "@alice_new" in (await anon.get("/")).text
