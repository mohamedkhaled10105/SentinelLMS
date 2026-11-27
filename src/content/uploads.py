"""Secure file uploads (proposal 5.2): type allow-list checked by file content, 25 MB limit,
random file names, stored outside the web root, scanned by ClamAV before anyone can download.

A new upload is written to <filestore>/quarantine/<random name>. The Celery task in
content.tasks scans it; only a clean file moves to <filestore>/clean/ and becomes downloadable.
"""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import unicodedata
import zipfile
from pathlib import Path

import magic
from django.conf import settings
from django.core.exceptions import ValidationError

from .models import StoredFile

# MIME type detected from the bytes (libmagic) -> file extensions allowed for it.
ALLOWED_TYPES: dict[str, set[str]] = {
    "application/pdf": {".pdf"},
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": {".docx"},
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": {".pptx"},
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": {".xlsx"},
    "text/plain": {".txt", ".csv"},
    "text/csv": {".csv"},
    "image/png": {".png"},
    "image/jpeg": {".jpg", ".jpeg"},
    "application/zip": {".zip"},
}
OOXML = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}
ALLOWED_EXTENSIONS = sorted({ext for exts in ALLOWED_TYPES.values() for ext in exts})
CHUNK = 64 * 1024


def filestore() -> Path:
    return Path(settings.SENTINEL_FILESTORE)


def quarantine_path(f: StoredFile) -> Path:
    return filestore() / "quarantine" / f.storage_name


def clean_path(f: StoredFile) -> Path:
    return filestore() / "clean" / f.storage_name


def safe_display_name(name: str) -> str:
    """The original name is only ever shown (and used in Content-Disposition), never used as a
    path: keep the last path component, drop control and unusual characters, cap the length."""
    name = unicodedata.normalize("NFKC", os.path.basename((name or "").replace("\\", "/")))
    name = re.sub(r"[^\w .()\-]", "_", name).strip(" .")
    stem, ext = os.path.splitext(name)
    return (stem[:120] or "file") + ext.lower()[:10]


def detect_type(path: Path, extension: str) -> str:
    """The real type from the content. Office files are ZIP containers, so a ZIP that holds
    [Content_Types].xml and has an Office extension counts as that Office type."""
    mime = magic.from_file(str(path), mime=True)
    if mime == "application/zip" and extension in OOXML:
        try:
            with zipfile.ZipFile(path) as zf:
                if "[Content_Types].xml" in zf.namelist():
                    return OOXML[extension]
        except zipfile.BadZipFile:
            pass
    return mime


def store_upload(uploaded, *, user) -> StoredFile:
    """Validate and quarantine one uploaded file. Raises ValidationError with a user-facing
    message; nothing is kept when validation fails."""
    original = safe_display_name(uploaded.name)
    extension = os.path.splitext(original)[1]
    if extension not in ALLOWED_EXTENSIONS:
        raise ValidationError(f"This file type is not allowed. Allowed: {', '.join(ALLOWED_EXTENSIONS)}.")
    limit = settings.SENTINEL_MAX_UPLOAD_BYTES
    if uploaded.size is not None and uploaded.size > limit:
        raise ValidationError("The file is larger than the 25 MB limit.")

    storage_name = secrets.token_urlsafe(32)  # 43 characters, never derived from user input
    path = filestore() / "quarantine" / storage_name
    path.parent.mkdir(parents=True, exist_ok=True)
    digest, size = hashlib.sha256(), 0
    # O_EXCL: never overwrite an existing file; 0o640: no access for other users.
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o640)
    try:
        with os.fdopen(fd, "wb") as out:
            for chunk in uploaded.chunks(CHUNK):
                size += len(chunk)
                if size > limit:
                    raise ValidationError("The file is larger than the 25 MB limit.")
                digest.update(chunk)
                out.write(chunk)
        if size == 0:
            raise ValidationError("The file is empty.")
        mime = detect_type(path, extension)
        if extension not in ALLOWED_TYPES.get(mime, set()):
            raise ValidationError(
                f"The file content does not match its extension or is not an allowed type (detected: {mime})."
            )
    except BaseException:
        path.unlink(missing_ok=True)
        raise
    return StoredFile.objects.create(
        storage_name=storage_name,
        original_name=original,
        mime_type=mime,
        size_bytes=size,
        sha256=digest.hexdigest(),
        uploaded_by=user,
    )


def remove_bytes(f: StoredFile) -> None:
    for p in (quarantine_path(f), clean_path(f)):
        p.unlink(missing_ok=True)
