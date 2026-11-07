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
from ..storage.base import Storage

log = logging.getLogger("postify.media")

ALLOWED = {
    "image/jpeg": ("jpg", "image"), "image/png": ("png", "image"), "image/webp": ("webp", "image"), "image/gif": ("gif", "image"),
    "video/mp4": ("mp4", "video"), "video/webm": ("webm", "video"),
}
_PIL_FORMAT = {"jpg": "JPEG", "png": "PNG", "webp": "WEBP"}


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
        if ext == "gif":
            img.load()
            return data  # animated GIFs are kept as validated
        img = ImageOps.exif_transpose(img)  # drops EXIF while honouring orientation
        if ext == "jpg" and img.mode not in ("RGB", "L"):
            img = img.convert("RGB")
        out = io.BytesIO()
        img.save(out, format=_PIL_FORMAT[ext])
        return out.getvalue()
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError, SyntaxError) as exc:
        raise ValueError("invalid image") from exc


async def process_and_store(upload: UploadFile, storage: Storage, field: str = "files", images_only: bool = False) -> Stored:
    s = get_settings()
    data = await upload.read(max(s.max_image_bytes, s.max_video_bytes) + 1)
    if not data:
        raise FormError({field: "Empty file."})
    guess = filetype.guess(data)
    mime = guess.mime if guess else None
    if mime not in ALLOWED:
        raise FormError({field: "Unsupported file type. Allowed: JPEG, PNG, WebP, GIF, MP4, WebM."}, 415)
    ext, kind = ALLOWED[mime]
    if images_only and kind != "image":
        raise FormError({field: "Only images are allowed here."}, 415)
    limit = s.max_image_bytes if kind == "image" else s.max_video_bytes
    if len(data) > limit:
        raise FormError({field: f"File too large (max {limit // 1024 // 1024 or 1} MB for {kind}s)."}, 413)
    if kind == "image":
        try:
            data = await asyncio.to_thread(_process_image, data, ext, s.max_image_pixels)
        except ValueError:
            raise FormError({field: "The image could not be read."}, 415)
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
