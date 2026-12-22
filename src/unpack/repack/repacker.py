from __future__ import annotations

import re
import stat
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unpack.logging_config import get_logger
from unpack.utils.fs import file_sha256

log = get_logger(__name__)

_SIGNATURE_SUFFIXES = (".SF", ".RSA", ".DSA", ".EC", ".MF")
_ROOT_DEX_RE = re.compile(r"^classes\d*\.dex$")
_DETERMINISTIC_ZIP_DT = (1981, 1, 1, 0, 0, 0)
_MAX_ENTRY_UNCOMPRESSED_BYTES = 256 * 1024 * 1024
_MAX_REPACK_TOTAL_UNCOMPRESSED_BYTES = 1024 * 1024 * 1024
_PAGE_ALIGNMENT_BYTES = 4096
_DEFAULT_STORED_ALIGNMENT_BYTES = 4


def _is_signature_entry(filename: str) -> bool:
    if not filename.startswith("META-INF/"):
        return False
    upper = filename.upper()
    base = upper.rsplit("/", 1)[-1]
    return (
        upper == "META-INF/MANIFEST.MF"
        or upper.endswith(_SIGNATURE_SUFFIXES)
        or base.startswith("SIG-")
    )


def _is_native_so_entry(filename: str) -> bool:
    return filename.startswith("lib/") and filename.endswith(".so")


def is_safe_zip_entry(info: zipfile.ZipInfo) -> bool:
    """Return True if ``info`` has a traversal-free relative path and is not a symlink."""
    name = info.filename
    if not name or "\x00" in name or "\\" in name or ":" in name:
        return False
    if name.startswith("/") or name.startswith("./"):
        return False
    parts = [p for p in name.split("/") if p]
    if not parts or any(p in (".", "..") for p in parts):
        return False
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    return not (unix_mode and stat.S_ISLNK(unix_mode))


def _is_safe_dex_source(dex_path: Path, dex_root: Path) -> bool:
    """Ensure ``dex_path`` is a regular file resolved strictly inside ``dex_root``."""
    try:
        if dex_path.is_symlink():
            resolved = dex_path.resolve(strict=True)
            if not resolved.is_relative_to(dex_root):
                return False
            return resolved.is_file()
        resolved = dex_path.resolve(strict=True)
        return resolved.is_file() and resolved.is_relative_to(dex_root)
    except OSError:
        return False


def _dex_sort_key(path: Path) -> tuple[int, str]:
    """Order ``classes.dex``, ``classes2.dex``, ..., ``classes10.dex`` naturally before custom names."""
    m = re.match(r"^classes(\d*).*\.dex$", path.name)
    if m:
        num = int(m.group(1)) if m.group(1) else 1
        return (0, f"{num:06d}_{path.name}")
    return (1, path.name)


def _build_aligned_zipinfo(
    filename: str,
    compress_type: int,
    current_offset: int,
) -> zipfile.ZipInfo:
    """Construct a deterministic ZipInfo compliant with Android ``zipalign -p 4``.

    - Uncompressed ``lib/*.so`` entries are aligned to 4096-byte page boundaries
      for ``android:extractNativeLibs="false"`` direct ``mmap`` compatibility.
    - All other ``ZIP_STORED`` entries (such as ``resources.arsc``) are aligned
      to 4-byte boundaries.
    """
    zinfo = zipfile.ZipInfo(filename=filename, date_time=_DETERMINISTIC_ZIP_DT)
    zinfo.compress_type = compress_type
    zinfo.create_system = 3  # Unix
    zinfo.external_attr = 0o644 << 16
    if compress_type == zipfile.ZIP_STORED:
        align = (
            _PAGE_ALIGNMENT_BYTES
            if _is_native_so_entry(filename)
            else _DEFAULT_STORED_ALIGNMENT_BYTES
        )
        fname_len = len(filename.encode("utf-8"))
        data_start = current_offset + 30 + fname_len
        pad = (align - (data_start % align)) % align
        if pad:
            zinfo.extra = b"\x00" * pad
    return zinfo


def _read_zip_member_bounded(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    limit: int,
) -> bytes:
    """Stream at most ``limit + 1`` decompressed bytes without trusting ``info.file_size``."""
    if limit < 0 or info.file_size > limit:
        raise ValueError(f"Oversized zip entry blocked: {info.filename!r}")
    with zf.open(info, "r") as fp:
        payload = fp.read(limit + 1)
    if len(payload) > limit:
        raise ValueError(f"Deflate stream exceeded uncompressed limit: {info.filename!r}")
    return payload


@dataclass
class RepackResult:
    success: bool = False
    output_path: Path | None = None
    dex_count: int = 0
    resources_preserved: int = 0
    signatures_stripped: int = 0
    output_size_bytes: int = 0
    output_sha256: str = ""
    error: str | None = None
    unsafe_entries_skipped: int = 0
    duplicate_entries_skipped: int = 0
    zipaligned: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "output_path": str(self.output_path) if self.output_path else None,
            "dex_count": self.dex_count,
            "resources_preserved": self.resources_preserved,
            "signatures_stripped": self.signatures_stripped,
            "output_size_bytes": self.output_size_bytes,
            "output_sha256": self.output_sha256,
            "error": self.error,
            "unsafe_entries_skipped": self.unsafe_entries_skipped,
            "duplicate_entries_skipped": self.duplicate_entries_skipped,
            "zipaligned": self.zipaligned,
        }


class Repacker:
    """Combines an original APK with dumped/repaired DEX files into a new APK.

    Security & commercial hardening:
    - Blocks zip-slip path traversal (``..``, leading ``/``, backslashes, drive prefixes,
      NUL bytes) and embedded Unix symlink entries inside untrusted APKs.
    - Enforces bounded streaming decompression (``fp.read(limit + 1)``) so spoofed
      ``ZipInfo.file_size`` deflate bombs cannot trigger unbounded RAM expansion.
    - Blocks symlink traversal in ``dex_dir`` escaping the input directory.
    - Deduplicates ZIP central-directory entries (mitigating Master-Key duplicate poisoning).
    - Strips stale JAR v1 signatures (``META-INF/*.SF|*.RSA|*.DSA|*.EC|MANIFEST.MF|SIG-*``)
      and omits APK Signing Block v2/v3/v4 padding so the output is ready for ``apksigner``.
    - Preserves ``ZIP_STORED`` with ``zipalign -p 4`` compliance (4096-byte page alignment
      for uncompressed ``lib/*.so`` and 4-byte alignment for ``resources.arsc``).
    """

    def safe_extract_apk(
        self,
        apk_path: Path,
        dest_dir: Path,
        *,
        max_total_bytes: int = 512 * 1024 * 1024,
        max_entry_bytes: int = _MAX_ENTRY_UNCOMPRESSED_BYTES,
    ) -> list[Path]:
        """Extract an APK archive into ``dest_dir`` with zip-slip, symlink, and streaming bomb guards."""
        dest_root = dest_dir.resolve()
        dest_root.mkdir(parents=True, exist_ok=True)
        extracted: list[Path] = []
        total_written = 0

        with zipfile.ZipFile(apk_path, "r") as zf:
            for item in zf.infolist():
                if item.is_dir():
                    continue
                if not is_safe_zip_entry(item):
                    raise ValueError(f"Unsafe zip entry blocked: {item.filename!r}")

                target = (dest_root / item.filename).resolve()
                if not target.is_relative_to(dest_root):
                    raise ValueError(f"Zip-slip traversal blocked: {item.filename!r}")

                if item.file_size > max_entry_bytes:
                    raise ValueError(f"Oversized zip entry blocked: {item.filename!r}")
                remaining_quota = max_total_bytes - total_written
                if remaining_quota < 0 or item.file_size > remaining_quota:
                    raise ValueError("Archive exceeds maximum uncompressed extraction quota")

                eff_limit = min(max_entry_bytes, remaining_quota)
                with zf.open(item, "r") as fp:
                    payload = fp.read(eff_limit + 1)
                if len(payload) > eff_limit:
                    raise ValueError("Archive exceeds maximum uncompressed extraction quota")

                total_written += len(payload)
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(payload)
                extracted.append(target)

        return extracted

    def repack(
        self,
        original_apk: Path,
        dex_dir: Path,
        output_dir: Path,
        strip_signatures: bool = True,
        *,
        max_entry_bytes: int = _MAX_ENTRY_UNCOMPRESSED_BYTES,
        max_total_bytes: int = _MAX_REPACK_TOTAL_UNCOMPRESSED_BYTES,
    ) -> RepackResult:
        result = RepackResult()

        if not original_apk.exists():
            result.error = f"APK not found: {original_apk}"
            return result

        if not dex_dir.exists():
            result.error = f"DEX directory not found: {dex_dir}"
            return result

        dex_root = dex_dir.resolve()
        candidate_dex = sorted(dex_dir.glob("*.dex"), key=_dex_sort_key)
        dex_files: list[Path] = []
        for p in candidate_dex:
            if _is_safe_dex_source(p, dex_root):
                dex_files.append(p)
            else:
                log.debug("Repacker skipping unsafe symlink DEX outside dex_dir: %s", p)
                result.unsafe_entries_skipped += 1

        if not dex_files:
            result.error = f"No DEX files in {dex_dir}"
            return result

        output_dir.mkdir(parents=True, exist_ok=True)
        output_path = output_dir / f"{original_apk.stem}_unpacked.apk"

        seen_entries: set[str] = set()
        total_unpacked = 0
        try:
            with (
                zipfile.ZipFile(original_apk, "r") as src,
                zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as dst,
            ):
                for item in src.infolist():
                    if item.is_dir():
                        continue
                    if not is_safe_zip_entry(item):
                        log.debug("Repacker dropping unsafe APK zip entry: %r", item.filename)
                        result.unsafe_entries_skipped += 1
                        continue
                    if _ROOT_DEX_RE.match(item.filename) or (
                        "/" not in item.filename
                        and item.filename.startswith("classes")
                        and item.filename.endswith(".dex")
                    ):
                        continue
                    if strip_signatures and _is_signature_entry(item.filename):
                        result.signatures_stripped += 1
                        continue
                    if item.filename in seen_entries:
                        result.duplicate_entries_skipped += 1
                        continue

                    eff_limit = min(max_entry_bytes, max_total_bytes - total_unpacked)
                    try:
                        payload = _read_zip_member_bounded(src, item, eff_limit)
                    except (ValueError, zipfile.BadZipFile) as exc:
                        log.debug(
                            "Repacker dropping oversized/corrupt APK entry %r: %s",
                            item.filename,
                            exc,
                        )
                        result.unsafe_entries_skipped += 1
                        continue

                    seen_entries.add(item.filename)
                    total_unpacked += len(payload)

                    # Android 11+ requires resources.arsc ZIP_STORED (4B aligned), and
                    # zipalign -p 4 aligns uncompressed lib/*.so to 4096-byte page boundaries.
                    if item.filename == "resources.arsc" or item.compress_type == zipfile.ZIP_STORED:
                        comp = zipfile.ZIP_STORED
                    else:
                        comp = zipfile.ZIP_DEFLATED

                    cur_off = dst.fp.tell() if dst.fp is not None else 0
                    zinfo = _build_aligned_zipinfo(item.filename, comp, cur_off)
                    dst.writestr(zinfo, payload)
                    result.resources_preserved += 1

                for i, dex_path in enumerate(dex_files):
                    name = "classes.dex" if i == 0 else f"classes{i + 1}.dex"
                    cur_off = dst.fp.tell() if dst.fp is not None else 0
                    zinfo = _build_aligned_zipinfo(name, zipfile.ZIP_DEFLATED, cur_off)
                    dst.writestr(zinfo, dex_path.read_bytes())
                    result.dex_count += 1
        except (zipfile.BadZipFile, OSError) as e:
            result.error = str(e)
            return result

        result.success = True
        result.output_path = output_path
        try:
            result.output_size_bytes = output_path.stat().st_size
            result.output_sha256 = file_sha256(output_path)
        except OSError as exc:
            log.debug("Failed computing output stats for %s: %s", output_path, exc)
        return result
