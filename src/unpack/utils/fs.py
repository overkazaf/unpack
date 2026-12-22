"""Shared filesystem, archive safety, hashing, timestamp, and filename-sanitization helpers."""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import stat
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SAFE_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_UNDERSCORE_RE = re.compile(r"_+")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")

DEFAULT_MAX_ZIP_ENTRY_BYTES = 16 * 1024 * 1024
DEFAULT_MAX_ZIP_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_ZIP_ENTRIES = 50_000
DEFAULT_MAX_ZIP_RATIO = 200.0
_RATIO_ENFORCEMENT_FLOOR_BYTES = 1024 * 1024


class ZipSafetyError(ValueError):
    """Raised when an untrusted archive entry fails traversal or zip-bomb checks."""


def utc_now_iso() -> str:
    """Return the current UTC timestamp in ISO-8601 format with microseconds."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def resolve_unpack_home(base_dir: str | Path | None = None) -> Path:
    """Resolve the root UNPACK home directory (``base_dir`` > ``UNPACK_HOME`` > ``~/.unpack``)."""
    if base_dir is not None:
        return Path(base_dir).expanduser()
    env_home = os.environ.get("UNPACK_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser()
    return Path.home() / ".unpack"


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    mode: int | None = None,
    indent: int = 2,
) -> None:
    """Atomically write JSON to ``path`` using a same-directory temp file + ``os.replace``.

    When ``mode`` is provided on POSIX systems (e.g. ``0o600`` for secret config
    files), permissions are applied to the file descriptor before data is written
    so sensitive contents are never temporarily world-readable.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=indent, ensure_ascii=False, default=str)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    tmp_path = Path(tmp_name)
    try:
        if mode is not None and os.name == "posix":
            os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, path)
        if mode is not None and os.name == "posix":
            os.chmod(path, mode)
    except Exception:
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def file_sha256(path: Path, *, chunk_size: int = 131072) -> str:
    """Compute the SHA-256 hex digest of ``path`` by streaming in chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_filename(
    name: str,
    fallback: str = "file",
    *,
    max_length: int = 128,
) -> str:
    """Sanitize an untrusted filename into a safe single-component basename.

    Strips directory components (both ``/`` and ``\\``), neutralizes traversal
    segments (``..``, ``.``), replaces unsafe characters (e.g. ``:``, spaces,
    shell metacharacters, NUL bytes) with ``_``, and enforces ``max_length``.
    """
    raw = str(name or "").replace("\x00", "").replace("\\", "/").strip()
    leaf = raw.rsplit("/", 1)[-1]
    if leaf in ("", ".", ".."):
        return fallback

    cleaned = _SAFE_CHAR_RE.sub("_", leaf)
    cleaned = _MULTI_UNDERSCORE_RE.sub("_", cleaned)
    cleaned = cleaned.lstrip("._").rstrip("_")
    if not cleaned or cleaned in (".", ".."):
        return fallback

    if len(cleaned) > max_length:
        stem, dot, ext = cleaned.rpartition(".")
        if dot and stem and len(ext) <= 16:
            keep = max(1, max_length - len(ext) - 1)
            cleaned = f"{stem[:keep]}.{ext}"
        else:
            cleaned = cleaned[:max_length]

    return cleaned


def is_safe_zip_member(member_name: str) -> bool:
    """Return True iff ``member_name`` is a relative archive path free of traversal."""
    if not member_name or "\x00" in member_name:
        return False
    if member_name.startswith(("/", "\\")) or "\\" in member_name:
        return False
    if _DRIVE_PREFIX_RE.match(member_name):
        return False
    parts = [p for p in member_name.split("/") if p != ""]
    if not parts:
        return False
    return all(part not in (".", "..") for part in parts)


def safe_resolve_child(base_dir: Path, relative_path: str | Path) -> Path:
    """Resolve ``relative_path`` strictly inside ``base_dir``, blocking zip-slip & symlinks."""
    rel_str = str(relative_path)
    if not is_safe_zip_member(rel_str):
        raise ZipSafetyError(f"Unsafe archive relative path: {rel_str!r}")
    root = base_dir.resolve()
    candidate = (root / rel_str).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as exc:
        raise ZipSafetyError(
            f"Archive path {rel_str!r} escapes destination directory {str(base_dir)!r}"
        ) from exc
    return candidate


def _is_zip_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    return unix_mode != 0 and stat.S_ISLNK(unix_mode)


def safe_read_zip_entry(
    zf: zipfile.ZipFile,
    member: str | zipfile.ZipInfo,
    *,
    max_uncompressed_bytes: int = DEFAULT_MAX_ZIP_ENTRY_BYTES,
    max_ratio: float = DEFAULT_MAX_ZIP_RATIO,
    chunk_size: int = 65536,
) -> bytes:
    """Read an archive member with streaming byte-budget and compression-ratio enforcement.

    Protects against both honest large entries and adversarial zip bombs whose
    central-directory ``file_size`` header is spoofed below the real inflate size.
    """
    info = member if isinstance(member, zipfile.ZipInfo) else zf.getinfo(member)
    if not is_safe_zip_member(info.filename):
        raise ZipSafetyError(f"Unsafe zip member path: {info.filename!r}")
    if _is_zip_symlink(info):
        raise ZipSafetyError(f"Refusing symlink zip entry: {info.filename!r}")
    if max_uncompressed_bytes <= 0:
        raise ValueError("max_uncompressed_bytes must be positive")
    if info.file_size < 0 or info.file_size > max_uncompressed_bytes:
        raise ZipSafetyError(
            f"Zip entry {info.filename!r} declared size ({info.file_size} B) "
            f"exceeds limit ({max_uncompressed_bytes} B)"
        )
    if (
        max_ratio > 0
        and info.file_size >= _RATIO_ENFORCEMENT_FLOOR_BYTES
        and (info.file_size / max(1, info.compress_size)) > max_ratio
    ):
        raise ZipSafetyError(
            f"Zip entry {info.filename!r} exceeds max compression ratio ({max_ratio:.1f}x)"
        )

    chunks: list[bytes] = []
    total = 0
    read_step = max(4096, chunk_size)
    with zf.open(info, "r") as entry_stream:
        while True:
            piece = entry_stream.read(read_step)
            if not piece:
                break
            total += len(piece)
            if total > max_uncompressed_bytes:
                raise ZipSafetyError(
                    f"Zip entry {info.filename!r} inflated past limit ({max_uncompressed_bytes} B)"
                )
            if (
                max_ratio > 0
                and total >= _RATIO_ENFORCEMENT_FLOOR_BYTES
                and (total / max(1, info.compress_size)) > max_ratio
            ):
                raise ZipSafetyError(
                    f"Zip entry {info.filename!r} stream exceeded max compression ratio ({max_ratio:.1f}x)"
                )
            chunks.append(piece)

    return b"".join(chunks)


def safe_extract_zip(
    zf: zipfile.ZipFile,
    dest_dir: Path,
    *,
    max_entries: int = DEFAULT_MAX_ZIP_ENTRIES,
    max_total_uncompressed_bytes: int = DEFAULT_MAX_ZIP_TOTAL_BYTES,
    max_single_entry_bytes: int = 128 * 1024 * 1024,
    max_ratio: float = DEFAULT_MAX_ZIP_RATIO,
) -> list[Path]:
    """Safely extract archive members into ``dest_dir`` with traversal, symlink, and bomb guards."""
    infos = zf.infolist()
    if len(infos) > max_entries:
        raise ZipSafetyError(
            f"Archive contains {len(infos)} entries, exceeding max_entries={max_entries}"
        )

    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    cumulative_bytes = 0

    for info in infos:
        if info.is_dir():
            continue
        if _is_zip_symlink(info):
            raise ZipSafetyError(f"Refusing symlink zip entry: {info.filename!r}")
        out_path = safe_resolve_child(dest_dir, info.filename)
        remaining_budget = max_total_uncompressed_bytes - cumulative_bytes
        if remaining_budget <= 0:
            raise ZipSafetyError(
                f"Archive exceeded total uncompressed budget ({max_total_uncompressed_bytes} B)"
            )
        entry_cap = min(max_single_entry_bytes, remaining_budget)
        payload = safe_read_zip_entry(
            zf,
            info,
            max_uncompressed_bytes=entry_cap,
            max_ratio=max_ratio,
        )
        cumulative_bytes += len(payload)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(payload)
        extracted.append(out_path)

    return extracted


__all__ = [
    "DEFAULT_MAX_ZIP_ENTRIES",
    "DEFAULT_MAX_ZIP_ENTRY_BYTES",
    "DEFAULT_MAX_ZIP_RATIO",
    "DEFAULT_MAX_ZIP_TOTAL_BYTES",
    "ZipSafetyError",
    "atomic_write_json",
    "file_sha256",
    "is_safe_zip_member",
    "resolve_unpack_home",
    "safe_extract_zip",
    "safe_read_zip_entry",
    "safe_resolve_child",
    "sanitize_filename",
    "utc_now_iso",
]

