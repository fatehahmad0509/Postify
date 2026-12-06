"""Regression tests for the post-audit fixes (see changes.md, section 15)."""
from .conftest import PASSWORD, register_verify_login


# ---------- 15.1 session cookie lifetime follows the absolute cap, not the idle TTL ----------

async def test_session_cookie_lives_for_absolute_cap(anon, tmp):
    from app.config import get_settings
    await register_verify_login(anon, tmp, "alice")
    r = await anon.post("/login", {"identifier": "alice", "password": PASSWORD, "next": "/"}, token_from="/login")
    assert f"Max-Age={get_settings().session_absolute_max_seconds}" in r.headers["set-cookie"]


# ---------- 15.2 out-of-range numeric inputs are a 422, not an overflow 500 ----------

async def test_out_of_range_numbers_are_rejected(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    assert (await anon.get("/feed?s=00000000-0000-0000-0000-000000000000&after=3000000000")).status_code == 422
    assert (await anon.get("/feed?s=00000000-0000-0000-0000-000000000000&after=-1")).status_code == 422
    assert (await anon.get("/u/alice?page=99999999999999999999")).status_code == 422
    assert (await anon.get("/u/alice?page=0")).status_code == 200
