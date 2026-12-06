"""Upload validation (magic bytes, never browser MIME), image re-encoding, and storage."""
from __future__ import annotations

import asyncio
import io
import logging
import re
import secrets
from dataclasses import dataclass

import filetype
from PIL import Image, ImageOps, UnidentifiedImageError
from starlette.datastructures import UploadFile

from ..config import get_settings
from ..errors import FormError
from ..security import rate_limit
from ..storage.base import Storage

log = logging.getLogger("postify.media")

# Photos only. GIF and WebP were dropped: GIFs were stored without re-encoding (their metadata extensions survived)
# and animated WebP/PNG were silently flattened to one frame. Every accepted upload is decoded and re-encoded.
ALLOWED = {
    "image/jpeg": ("jpg", "image"), "image/png": ("png", "image"),
}
_PIL_FORMAT = {"jpg": "JPEG", "png": "PNG"}
ALLOWED_LABEL = "JPEG, PNG"

# Processing an upload holds it in memory: image decoding is bounded by pixels, not file size (a ~160 KB PNG of
# MAX_IMAGE_PIXELS = 40 MP RGBA peaks at ~300 MB while decoded, transposed and re-encoded). Unbounded, a few parallel uploads exhaust a small
# instance (512 MB), so at most this many uploads are processed at once; the rest wait. Receiving the request body
# (spooled to disk by the multipart parser) is not limited by this.
MAX_CONCURRENT_UPLOADS = 1
_upload_slots: tuple[asyncio.AbstractEventLoop, asyncio.Semaphore] | None = None


def _upload_semaphore() -> asyncio.Semaphore:
    # One semaphore per running loop (a semaphore must not be shared across event loops, e.g. tests / asyncio.run).
    global _upload_slots
    loop = asyncio.get_running_loop()
    if _upload_slots is None or _upload_slots[0] is not loop:
        _upload_slots = (loop, asyncio.Semaphore(MAX_CONCURRENT_UPLOADS))
    return _upload_slots[1]


@dataclass
class Stored:
    key: str
    mime: str
    kind: str
    size: int
    filename: str


def real_uploads(values) -> list[UploadFile]:
    """Filter form values down to non-empty uploads (an empty file input arrives as an UploadFile with no name)."""
    return [v for v in values if isinstance(v, UploadFile) and v.filename]


def _clean_filename(name: str) -> str:
    base = name.replace("\\", "/").split("/")[-1]
    return re.sub(r"[^A-Za-z0-9._ -]", "_", base)[:100] or "upload"


def _process_image(data: bytes, ext: str, max_pixels: int) -> bytes:
    Image.MAX_IMAGE_PIXELS = max_pixels
    try:
        with Image.open(io.BytesIO(data)) as probe:
            probe.verify()
        img = Image.open(io.BytesIO(data))
        if img.width * img.height > max_pixels:
            raise ValueError("image dimensions too large")
        if getattr(img, "is_animated", False):  # APNG: refuse instead of silently keeping only the first frame
            raise ValueError("animated images are not supported")
        img = ImageOps.exif_transpose(img)  # drops EXIF while honouring orientation
        if ext == "jpg" and img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        out = io.BytesIO()
        img.save(out, format=_PIL_FORMAT[ext])
        return out.getvalue()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, SyntaxError) as exc:
        raise ValueError("invalid image") from exc


async def process_and_store(upload: UploadFile, storage: Storage, field: str = "files", images_only: bool = False, *,
                            owner_id: int) -> Stored:
    async with _upload_semaphore():  # the file's bytes are only held in memory inside this block
        return await _process_and_store(upload, storage, field, images_only, owner_id)


async def _process_and_store(upload: UploadFile, storage: Storage, field: str, images_only: bool, owner_id: int) -> Stored:
    s = get_settings()
    data = await upload.read(s.max_image_bytes + 1)
    if not data:
        raise FormError({field: "Empty file."})
    guess = filetype.guess(data)
    mime = guess.mime if guess else None
    if mime not in ALLOWED:
        raise FormError({field: f"Unsupported file type. Only photos are allowed: {ALLOWED_LABEL}."}, 415)
    ext, kind = ALLOWED[mime]
    if images_only and kind != "image":
        raise FormError({field: "Only images are allowed here."}, 415)
    limit = s.max_image_bytes
    if len(data) > limit:
        raise FormError({field: f"File too large (max {limit // 1024 // 1024 or 1} MB for {kind}s)."}, 413)
    if kind == "image":
        try:
            data = await asyncio.to_thread(_process_image, data, ext, s.max_image_pixels)
        except ValueError:
            raise FormError({field: "The image could not be read."}, 415)
    # Charged with the bytes actually stored (after re-encoding), before they are written.
    if not await rate_limit.allow(f"upload-bytes:{owner_id}", s.rl_upload_bytes, s.rl_upload_window, len(data)):
        raise FormError({field: "Upload limit reached. Please try again later."}, 429)
    key = f"{secrets.token_hex(16)}.{ext}"
    await storage.save(key, data)
    return Stored(key, mime, kind, len(data), _clean_filename(upload.filename or ""))


async def cleanup(storage: Storage, stored: list[Stored] | list[str]) -> None:
    for item in stored:
        key = item if isinstance(item, str) else item.key
        try:
            await storage.delete(key)
        except Exception as exc:  # best effort
            log.warning("failed to delete media file: %s", type(exc).__name__)
