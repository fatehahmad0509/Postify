"""Regression tests for the sixth review round (see changes.md, section 11)."""
import os

from starlette.formparsers import MultiPartParser
from starlette.requests import Request

from .conftest import create_post, register_login_unverified, register_verify_login


# ---------- 11.1 SEC-005: per-request parser memory of logged-in multipart bodies is bounded ----------

async def test_file_parts_spill_to_disk_beyond_the_small_spool():
    from app import web
    assert MultiPartParser.spool_max_size == web.FORM_SPOOL_BYTES == 64 * 1024
    b = "BND"
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n".encode()
            + b"A" * 500_000 + f"\r\n--{b}--\r\n".encode())
    sent = False

    async def receive():
        nonlocal sent
        if sent:
            return {"type": "http.request", "body": b"", "more_body": False}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    req = Request({"type": "http", "method": "POST", "headers": [
        (b"content-type", f"multipart/form-data; boundary={b}".encode()), (b"content-length", str(len(body)).encode())]},
        receive)
    form = await req.form(max_files=web.FORM_MIN_FILES, max_fields=web.FORM_MAX_FIELDS, max_part_size=web.FORM_MAX_PART_BYTES)
    try:
        upload = form["f"]
        assert upload.file._rolled  # on disk, not a 500 KB in-memory buffer (the old 1 MB spool kept it in RAM)
        assert await upload.read() == b"A" * 500_000
    finally:
        await form.close()


async def test_form_field_limits(anon, tmp, db):
    await register_verify_login(anon, tmp, "alice")
    extra = {f"x{i}": "1" for i in range(17)}  # + body, visibility, csrf_token = 20 fields: allowed
    assert (await anon.post("/posts/new", {"body": "ok", "visibility": "public", **extra}, token_from="/")).status_code == 303
    extra["x17"] = "1"  # 21 fields
    assert (await anon.post("/posts/new", {"body": "no", "visibility": "public", **extra}, token_from="/")).status_code == 400
    # a field over 64 KiB, urlencoded and multipart
    assert (await anon.post("/posts/new", {"body": "a" * 70_000, "visibility": "public"}, token_from="/")).status_code == 400
    assert (await anon.post("/posts/new", {"body": "a" * 70_000, "visibility": "public"},
                            files=[("files", ("a.bin", b"x", "application/octet-stream"))], token_from="/")).status_code == 400
    # the longest valid post still fits: 5000 four-byte characters are 60,000 bytes urlencoded
    longest = "\U0001F600" * 5000
    await create_post(anon, longest)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM posts WHERE body = $1", longest) == 1


async def test_unverified_account_still_gets_parse_limits(anon):
    # The multipart allowance is reached with any live session; the parser caps apply to unverified accounts too.
    await register_login_unverified(anon, "bob")
    many = {f"x{i}": "1" for i in range(25)}
    assert (await anon.post("/logout", many, files=[("f", ("a.bin", b"x", "application/octet-stream"))],
                            token_from="/")).status_code == 400
