import io

from PIL import Image

from .conftest import BACKEND, stored_bytes, stored_keys, create_post, jpeg_bytes, png_bytes, register_verify_login


PNG_SIG = b"\x89PNG\r\n\x1a\n"


def _upload(fmt: str, **kw) -> bytes:
    out = io.BytesIO()
    frames = [Image.new("RGB", (8, 8), c) for c in ("red", "green")]
    frames[0].save(out, format=fmt, **kw) if not kw.get("save_all") else frames[0].save(out, format=fmt, append_images=frames[1:], **kw)
    return out.getvalue()


def served_png() -> bytes:
    """What the server stores for png_bytes(): every upload is re-encoded (deterministically)."""
    from app.services.media_service import _process_image
    return _process_image(png_bytes(), "png", 40_000_000)


async def test_post_with_image_uploads(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    files = [("files", ("pic.png", png_bytes(), "image/png")), ("files", ("pic2.jpg", jpeg_bytes(), "image/jpeg"))]
    pid = await create_post(anon, "with media", files=files)
    async with db.acquire() as c:
        rows = await c.fetch("SELECT * FROM media ORDER BY position")
    assert [r["kind"] for r in rows] == ["image", "image"] and [r["mime_type"] for r in rows] == ["image/png", "image/jpeg"]
    for r in rows:
        assert r["storage_key"] not in ("pic.png", "pic2.jpg") and len(r["storage_key"].split(".")[0]) == 32
        assert r["storage_key"] in await stored_keys(db, tmp)
        assert r["owner_id"] == 1
    page = await anon.get(f"/p/{pid}")
    assert "<img" in page.text and "<video" not in page.text
    img = await anon.get(f"/media/{rows[0]['storage_key']}")
    assert img.status_code == 200 and img.headers["content-type"] == "image/png"
    assert img.headers["content-security-policy"].startswith("default-src 'none'")
    assert Image.open(io.BytesIO(img.content)).size == (32, 32)


async def test_blobs_live_in_separate_table_not_in_media_metadata(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    await create_post(anon, "x", files=[("files", ("p.png", png_bytes(), "image/png"))])
    async with db.acquire() as c:
        cols = await c.fetch("SELECT column_name, data_type FROM information_schema.columns WHERE table_name='media'")
        blobs = await c.fetchval("SELECT count(*) FROM media_blobs")
    assert not any(col["data_type"] == "bytea" for col in cols)  # metadata table never carries bytes
    assert blobs == (1 if BACKEND == "database" else 0)


async def test_content_validated_not_browser_mime(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    evil = [
        ("shell.png", b"#!/bin/sh\nrm -rf /\n", "image/png"),
        ("evil.jpg", b"MZ\x90\x00\x03\x00\x00\x00" + b"\x00" * 100, "image/jpeg"),
        ("page.html", b"<html><script>alert(1)</script></html>", "image/png"),
        ("vector.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', "image/svg+xml"),
        ("trick.png", b"<?php system($_GET['c']); ?>", "image/png"),
        ("elf.mp4", b"\x7fELF\x02\x01\x01" + b"\x00" * 100, "video/mp4"),
    ]
    for name, data, mime in evil:
        r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=[("files", (name, data, mime))], token_from="/")
        assert r.status_code == 415, (name, r.status_code)
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM media") == 0 and await c.fetchval("SELECT count(*) FROM posts") == 0
    assert await stored_keys(db, tmp) == set()


async def test_truncated_or_corrupt_image_rejected(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    data = png_bytes()
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=[("files", ("a.png", data[:60], "image/png"))], token_from="/")
    assert r.status_code == 415


async def test_real_image_with_wrong_extension_is_stored_by_true_type(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    await create_post(anon, "x", files=[("files", ("photo.exe", jpeg_bytes(), "application/x-msdownload"))])
    async with db.acquire() as c:
        m = await c.fetchrow("SELECT * FROM media")
    assert m["mime_type"] == "image/jpeg" and m["storage_key"].endswith(".jpg") and "exe" not in m["storage_key"]


async def test_filename_sanitised_in_db(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    await create_post(anon, "x", files=[("files", ("../../etc/pass<wd>.png", png_bytes(), "image/png"))])
    async with db.acquire() as c:
        name = await c.fetchval("SELECT original_filename FROM media")
    assert "/" not in name and "<" not in name and ".." not in name.replace("...", "")


async def test_size_limits(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    huge = PNG_SIG + b"\x00" * 310_000  # PNG signature padded past MAX_IMAGE_BYTES
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=[("files", ("a.png", huge, "image/png"))], token_from="/")
    assert r.status_code == 413
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=[("files", ("a.png", PNG_SIG + b"\x00" * 3_000_000, "image/png"))], token_from="/")
    assert r.status_code == 413  # request-level cap
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM posts") == 0
    assert await stored_keys(db, tmp) == set()


async def test_too_many_files(anon, tmp, db):
    await register_verify_login(anon, tmp, "alice")
    files = [("files", (f"{i}.png", png_bytes((i, i, i)), "image/png")) for i in range(5)]
    r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=files, token_from="/")
    assert r.status_code == 422 and "At most 4" in r.text
    assert await stored_keys(db, tmp) == set()


async def test_media_only_post_allowed(anon, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "", files=[("files", ("a.png", png_bytes(), "image/png"))])
    assert (await anon.get(f"/p/{pid}")).status_code == 200


async def test_image_metadata_stripped_and_reencoded(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    buf = io.BytesIO()
    im = Image.new("RGB", (20, 20), (1, 2, 3))
    exif = Image.Exif()
    exif[0x010E] = "SECRET-DESCRIPTION"
    im.save(buf, "JPEG", exif=exif)
    assert b"SECRET-DESCRIPTION" in buf.getvalue()
    await create_post(anon, "x", files=[("files", ("a.jpg", buf.getvalue(), "image/jpeg"))])
    async with db.acquire() as c:
        key = await c.fetchval("SELECT storage_key FROM media")
    assert b"SECRET-DESCRIPTION" not in await stored_bytes(db, tmp, key)


async def test_media_access_control_matches_post_visibility(anon, make_site, db, tmp):
    a, b = await make_site(), await make_site()
    await register_verify_login(a, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    f = lambda: [("files", ("a.png", png_bytes(), "image/png"))]
    pub = await create_post(a, "pub", files=f())
    mem = await create_post(a, "mem", "members", files=f())
    priv = await create_post(a, "priv", "private", files=f())
    async with db.acquire() as c:
        keys = {r["public_id"]: r["storage_key"] for r in await c.fetch("SELECT p.public_id, m.storage_key FROM media m JOIN posts p ON p.id=m.post_id")}
    assert (await anon.get(f"/media/{keys[pub]}")).status_code == 200
    assert (await anon.get(f"/media/{keys[mem]}")).status_code == 404 and (await b.get(f"/media/{keys[mem]}")).status_code == 200
    assert (await anon.get(f"/media/{keys[priv]}")).status_code == 404 and (await b.get(f"/media/{keys[priv]}")).status_code == 404
    assert (await a.get(f"/media/{keys[priv]}")).status_code == 200


async def test_media_path_traversal_and_unknown_keys(anon):
    for k in ("..%2f..%2fetc%2fpasswd", "....//....//etc/passwd", "%2e%2e%2fsecret", "a" * 32 + ".png", "x.png", "../app/config.py", "0" * 32 + ".php"):
        r = await anon.get(f"/media/{k}")
        assert r.status_code == 404, k
    assert (await anon.get("/media/%00")).status_code == 400  # NUL is rejected before routing


async def test_edit_post_remove_media_and_delete_removes_files(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "m", files=[("files", ("a.png", png_bytes(), "image/png")), ("files", ("b.jpg", jpeg_bytes(), "image/jpeg"))])
    async with db.acquire() as c:
        rows = await c.fetch("SELECT * FROM media ORDER BY id")
    r = await anon.post(f"/p/{pid}/edit", {"body": "m", "visibility": "public", "remove_media": str(rows[0]["id"])}, token_from="/")
    assert r.status_code == 303
    assert rows[0]["storage_key"] not in await stored_keys(db, tmp) and rows[1]["storage_key"] in await stored_keys(db, tmp)
    await anon.post(f"/p/{pid}/delete", token_from="/")
    assert await stored_keys(db, tmp) == set()
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM media") == 0


async def test_cannot_remove_media_of_another_post_via_edit(anon, make_site, db, tmp):
    b = await make_site()
    await register_verify_login(anon, tmp, "alice")
    await register_verify_login(b, tmp, "bob")
    p_alice = await create_post(anon, "a", files=[("files", ("a.png", png_bytes(), "image/png"))])
    p_bob = await create_post(b, "b")
    async with db.acquire() as c:
        mid = await c.fetchval("SELECT id FROM media")
    r = await b.post(f"/p/{p_bob}/edit", {"body": "b", "visibility": "public", "remove_media": str(mid)}, token_from="/")
    assert r.status_code == 303
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM media") == 1  # alice's media untouched


async def test_comment_media_and_deletion(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    pid = await create_post(anon, "post")
    r = await anon.post(f"/p/{pid}/comments", {"body": "pic"}, files=[("files", ("a.png", png_bytes(), "image/png"))], token_from="/")
    assert r.status_code == 303
    async with db.acquire() as c:
        m = await c.fetchrow("SELECT * FROM media")
        cid = await c.fetchval("SELECT public_id FROM comments")
    assert m["comment_id"] is not None and m["storage_key"] in await stored_keys(db, tmp)
    assert (await anon.get(f"/media/{m['storage_key']}")).status_code == 200
    r = await anon.post(f"/c/{cid}/delete", token_from="/")
    assert r.status_code == 303 and list((tmp / "media").iterdir()) == []
    r = await anon.post(f"/p/{pid}/comments", {"body": "two"}, files=[("files", ("a.png", png_bytes(), "image/png")), ("files", ("b.png", png_bytes(), "image/png"))], token_from="/")
    assert r.status_code == 422


async def test_media_range_requests(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    await create_post(anon, "clip", files=[("files", ("v.png", png_bytes(), "image/png"))])
    async with db.acquire() as c:
        key = await c.fetchval("SELECT storage_key FROM media")
    full = await anon.get(f"/media/{key}")
    assert full.status_code == 200 and full.content == served_png() and full.headers.get("accept-ranges") == "bytes"
    part = await anon.get(f"/media/{key}", headers={"Range": "bytes=4-11"})
    assert part.status_code == 206 and part.content == served_png()[4:12]
    assert part.headers["content-range"] == f"bytes 4-11/{len(served_png())}"
    tail = await anon.get(f"/media/{key}", headers={"Range": "bytes=-8"})
    assert tail.status_code == 206 and tail.content == served_png()[-8:]
    bad = await anon.get(f"/media/{key}", headers={"Range": f"bytes={len(served_png()) + 10}-"})
    assert bad.status_code == 416
    assert full.headers["content-length"] == str(len(served_png())) and part.headers["content-length"] == "8"


async def test_database_storage_streams_in_chunks(monkeypatch):
    """Bytes are yielded slice by slice (never the whole blob at once) and the slices reassemble exactly."""
    import contextlib

    from app.storage import database as dbs
    blob = bytes(range(256)) * 41  # 10496 bytes
    queries = []

    class FakeConn:
        async def fetchval(self, sql, key, start, n):
            queries.append(n)
            return blob[start - 1:start - 1 + n]

    @contextlib.asynccontextmanager
    async def fake_connection():
        yield FakeConn()

    monkeypatch.setattr(dbs, "CHUNK", 1000)
    monkeypatch.setattr(dbs.db, "connection", fake_connection)
    parts = [p async for p in dbs._stream("k", 0, len(blob) - 1)]
    assert b"".join(parts) == blob and max(map(len, parts)) == 1000 and len(parts) == 11
    parts = [p async for p in dbs._stream("k", 1500, 3499)]
    assert b"".join(parts) == blob[1500:3500] and queries[-2:] == [1000, 1000]


async def test_media_bytes_roundtrip_exact(anon, db, tmp):
    await register_verify_login(anon, tmp, "alice")
    await create_post(anon, "clip", files=[("files", ("v.png", png_bytes(), "image/png"))])
    async with db.acquire() as c:
        key = await c.fetchval("SELECT storage_key FROM media")
    assert await stored_bytes(db, tmp, key) == served_png()


async def test_orphan_blob_sweeper(db, tmp):
    from app.repositories import media as media_repo
    async with db.acquire() as c:
        old, fresh = "a" * 32 + ".png", "b" * 32 + ".png"
        await c.execute("INSERT INTO media_blobs (media_key, data, created_at) VALUES ($1, 'x', now() - interval '2 hours'), ($2, 'x', now())", old, fresh)
        assert await media_repo.purge_orphan_blobs(c) == 1
        assert await c.fetchval("SELECT array_agg(media_key) FROM media_blobs") == [fresh]


async def test_db_blob_key_constraint(db):
    import asyncpg
    async with db.acquire() as c:
        for bad in ("../x.png", "short.png", "a" * 32 + ".php"):
            try:
                await c.execute("INSERT INTO media_blobs (media_key, data) VALUES ($1, 'x')", bad)
            except asyncpg.CheckViolationError:
                continue
            raise AssertionError(bad)


async def test_only_photos_are_accepted(anon, db, tmp):
    """Only JPEG and PNG photos: GIF, WebP and animated PNG are refused (415) and nothing is stored."""
    await register_verify_login(anon, tmp, "alice")
    for name, data, mime in [("a.gif", _upload("GIF"), "image/gif"), ("a.webp", _upload("WEBP"), "image/webp"),
                             ("anim.png", _upload("PNG", save_all=True, duration=100), "image/png")]:
        r = await anon.post("/posts/new", {"body": "x", "visibility": "public"}, files=[("files", (name, data, mime))], token_from="/")
        assert r.status_code == 415, name
    r = await anon.post("/settings/profile", {"display_name": "A", "bio": "", "username": "alice", "visibility": "public"},
                        files=[("avatar", ("a.gif", _upload("GIF"), "image/gif"))], token_from="/settings")
    assert r.status_code == 415
    async with db.acquire() as c:
        assert await c.fetchval("SELECT count(*) FROM posts") == 0 and await c.fetchval("SELECT count(*) FROM media") == 0
    assert await stored_keys(db, tmp) == set()
