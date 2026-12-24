"""Security helpers, local-library sandboxing, and HTTP security headers."""

from __future__ import annotations

import io
import os
import re
import zipfile
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from flask import request
from werkzeug.utils import secure_filename

if TYPE_CHECKING:
    from flask import Flask, Response

APK_ARCHIVE_EXTS: frozenset[str] = frozenset({".apk", ".apks", ".xapk"})
ALLOWED_UPLOAD_EXTS: frozenset[str] = frozenset({".apk", ".apks", ".xapk", ".dex"})
MUTATING_HTTP_METHODS: frozenset[str] = frozenset({"POST", "PUT", "PATCH", "DELETE"})

# Tight CSP tailored for UNPACK Studio (100% air-gapped local assets + inline SVG/data icons).
STUDIO_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "font-src 'self' data:; "
    "connect-src 'self'; "
    "frame-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'self'"
)

_CTRL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f\"\\]")


def safe_filename(raw: str | None, default: str = "upload.bin") -> str:
    """Return a traversal-safe and header-injection-safe single filename component."""
    if not raw or "\x00" in raw:
        return default
    first_line = raw.split("\r", 1)[0].split("\n", 1)[0]
    cleaned_raw = _CTRL_CHARS_RE.sub("_", first_line.replace("\\", "/"))
    base = Path(cleaned_raw).name
    cleaned = secure_filename(base)
    if not cleaned or cleaned in {".", ".."}:
        return default
    return cleaned[:180]


def safe_content_disposition(raw_filename: str | None, default: str = "download.bin") -> str:
    """Build an injection-proof RFC-compliant Content-Disposition attachment header."""
    fname = safe_filename(raw_filename, default)
    return f'attachment; filename="{fname}"'


def is_safe_subpath(candidate: Path, parent: Path) -> bool:
    """Return True if ``candidate`` resolves strictly inside ``parent`` (blocks symlink escapes)."""
    try:
        resolved_cand = candidate.resolve()
        resolved_parent = parent.resolve()
        return resolved_cand.is_relative_to(resolved_parent)
    except OSError:
        return False


def discover_default_local_roots() -> list[Path]:
    """Discover safe local sample directories (env override + test_apks/e2e_test)."""
    roots: list[Path] = []
    seen: set[Path] = set()

    def _add(p: Path) -> None:
        try:
            rp = p.resolve()
        except OSError:
            return
        if rp.exists() and rp.is_dir() and rp not in seen:
            seen.add(rp)
            roots.append(rp)

    env_roots = os.environ.get("UNPACK_LOCAL_ROOTS", "")
    if env_roots:
        for part in env_roots.split(os.pathsep):
            if part.strip():
                _add(Path(part.strip()))

    # studio/security.py -> parents[3] is repo root (or package parent when installed)
    repo_root = Path(__file__).resolve().parents[3]
    for base in (Path.cwd(), repo_root):
        for sub in ("test_apks", "e2e_test"):
            _add(base / sub)

    return roots


def resolve_allowed_local_path(raw_path: str, allowed_roots: list[Path]) -> Path | None:
    """Resolve ``raw_path`` and ensure it lies strictly inside an allowlisted root."""
    if not raw_path or "\x00" in raw_path:
        return None
    try:
        candidate = Path(raw_path).resolve()
    except OSError:
        return None
    if not candidate.exists():
        return None
    for root in allowed_roots:
        try:
            resolved_root = root.resolve()
            if candidate.is_relative_to(resolved_root):
                return candidate
        except OSError:
            continue
    return None


_MAX_SPLIT_PROBE_BYTES = 512 * 1024 * 1024


def is_valid_apk_zip(path: Path) -> bool:
    """Verify ``path`` is a valid APK archive or ``.apks`` / ``.xapk`` split-APK bundle."""
    try:
        if not path.is_file():
            return False
        with zipfile.ZipFile(path, "r") as zf:
            names = zf.namelist()
            if any("\x00" in n for n in names):
                return False
            name_set = set(names)
            if "AndroidManifest.xml" in name_set or any(n.endswith(".dex") for n in name_set):
                return True

            # Support .apks / .xapk split bundles containing base.apk / split_*.apk members
            nested_apks = [
                n
                for n in names
                if n.lower().endswith(".apk")
                and not n.endswith("/")
                and ".." not in n.replace("\\", "/").split("/")
            ]
            for apk_member in nested_apks[:8]:
                chunks: list[bytes] = []
                total = 0
                too_big = False
                with zf.open(apk_member, "r") as fp:
                    while True:
                        buf = fp.read(64 * 1024)
                        if not buf:
                            break
                        total += len(buf)
                        if total > _MAX_SPLIT_PROBE_BYTES:
                            too_big = True
                            break
                        chunks.append(buf)
                if too_big or total < 22:
                    continue
                try:
                    with zipfile.ZipFile(io.BytesIO(b"".join(chunks)), "r") as inner_zf:
                        inner_names = inner_zf.namelist()
                        if any("\x00" in x for x in inner_names):
                            return False
                        inner_set = set(inner_names)
                        if "AndroidManifest.xml" in inner_set or any(x.endswith(".dex") for x in inner_set):
                            return True
                except zipfile.BadZipFile:
                    continue
            return False
    except (zipfile.BadZipFile, OSError):
        return False


def is_valid_dex_header(path: Path) -> bool:
    """Verify ``path`` starts with a valid DEX (>= 0x70 bytes) or CompactDex (>= 0x40 bytes) header."""
    try:
        if not path.is_file():
            return False
        st_size = path.stat().st_size
        with open(path, "rb") as f:
            magic = f.read(8)
        if len(magic) < 8:
            return False
        if magic[:4] == b"dex\n":
            return st_size >= 0x70
        if magic[:4] == b"cdex":
            return st_size >= 0x40
        return False
    except OSError:
        return False


def enforce_same_origin_api_guard():
    """Block cross-origin browser CSRF requests against mutating /api/* endpoints."""
    if request.method not in MUTATING_HTTP_METHODS or not request.path.startswith("/api/"):
        return None

    sec_fetch_site = (request.headers.get("Sec-Fetch-Site") or "").strip().lower()
    if sec_fetch_site == "cross-site":
        from unpack.studio.schemas import api_error

        return api_error(
            "Cross-origin browser request blocked by Studio CSRF protection",
            "CROSS_ORIGIN_BLOCKED",
            403,
        )

    origin = (request.headers.get("Origin") or "").strip()
    if origin:
        if origin.lower() == "null":
            from unpack.studio.schemas import api_error

            return api_error(
                "Null-origin browser request blocked by Studio CSRF protection",
                "CROSS_ORIGIN_BLOCKED",
                403,
            )
        parsed = urlparse(origin)
        req_host = (request.host or "").strip().lower()
        if not parsed.netloc or parsed.netloc.lower() != req_host:
            from unpack.studio.schemas import api_error

            return api_error(
                f"Cross-origin request from '{origin}' blocked by Studio CSRF protection",
                "CROSS_ORIGIN_BLOCKED",
                403,
            )
    return None


def apply_security_headers(response: Response) -> Response:
    """Attach standard commercial HTTP security headers to every response."""
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
    response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
    response.headers.setdefault("Cross-Origin-Resource-Policy", "same-origin")

    if request.path.startswith("/api/") and "Cache-Control" not in response.headers:
        response.headers["Cache-Control"] = "no-store"

    # Do not override CSP on downloaded/rendered standalone HTML audit reports
    content_disp = response.headers.get("Content-Disposition", "")
    if not content_disp.startswith("attachment") and not response.mimetype.startswith("text/event-stream"):
        response.headers.setdefault("Content-Security-Policy", STUDIO_CSP)
    return response


def register_security_middleware(app: Flask) -> None:
    """Register cross-origin CSRF before_request guard and security-header after_request hook."""
    app.before_request(enforce_same_origin_api_guard)
    app.after_request(apply_security_headers)
