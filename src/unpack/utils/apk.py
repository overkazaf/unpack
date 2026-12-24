from __future__ import annotations

import contextlib
import json
import os
import re
import shlex
import struct
import subprocess
import tempfile
import warnings
import zipfile
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from unpack.logging_config import get_logger
from unpack.utils.adb import adb_cmd, adb_shell, get_device_serial
from unpack.utils.fs import (
    DEFAULT_MAX_ZIP_RATIO,
    ZipSafetyError,
    is_safe_zip_member,
    safe_read_zip_entry,
    sanitize_filename,
)

log = get_logger(__name__)

_PACKAGE_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+$")
_COMPONENT_CLASS_RE = re.compile(
    r"^\.?[a-zA-Z_$][a-zA-Z0-9_$]*(\.[a-zA-Z_$][a-zA-Z0-9_$]*)*$"
)
_INTENT_ACTION_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9_.-]{1,254}$")
_DEX_NATURAL_RE = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)
_MAX_PACKAGE_NAME_LEN = 255
_MAX_COMPONENT_NAME_LEN = 512
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_AXML_STRING_BYTES = 4096
_MAX_ZIP_LIST_ENTRIES = 100_000
_MAX_BUNDLE_APK_MEMBERS = 128
_MAX_BUNDLE_ENTRY_BYTES = 512 * 1024 * 1024
_MAX_BUNDLE_TOTAL_BYTES = 2 * 1024 * 1024 * 1024
_BUNDLE_EXTENSIONS: frozenset[str] = frozenset({".apks", ".xapk", ".apkm"})


def natural_dex_sort_key(name: str) -> tuple[int, int, str]:
    """Return a sort key ordering ``classes.dex, classes2.dex, ..., classes10.dex`` naturally."""
    leaf = str(name or "").replace("\\", "/").rsplit("/", 1)[-1]
    m = _DEX_NATURAL_RE.match(leaf)
    if m:
        idx_str = m.group(1)
        idx = 1 if idx_str == "" else int(idx_str)
        return (0, idx, str(name))
    return (1, 0, str(name))


def silence_androguard_logs() -> None:
    """Suppress verbose loguru output emitted by androguard on import/parse."""
    os.environ.setdefault("LOGURU_LEVEL", "ERROR")
    try:
        from loguru import logger as _lg

        _lg.disable("androguard")
    except ImportError:
        pass


def validate_package_name(name: str) -> str:
    """Validate and return a safe Android package name, or raise ValueError.

    Package names are extracted from untrusted APKs (AndroidManifest.xml) and
    are later interpolated into ADB shell commands (`am force-stop <pkg>`,
    `monkey -p <pkg> ...`, etc.) and Frida `spawn([<pkg>])` calls. A malicious
    APK could set a package name like `com.evil;rm -rf /` or `com.evil$(reboot)`
    to achieve command injection on the connected device. This validator
    enforces the strict subset of characters a real Android package name is
    allowed to contain (letters, digits, underscores, dot-separated segments,
    each segment starting with a letter), which structurally excludes every
    shell metacharacter.
    """
    if not isinstance(name, str) or not name or not _PACKAGE_RE.match(name):
        raise ValueError(f"Invalid package name: {name!r}")
    if len(name) > _MAX_PACKAGE_NAME_LEN:
        raise ValueError(f"Package name too long: {len(name)}")
    return name


def validate_component_name(name: str, *, allow_relative: bool = True) -> str:
    """Validate an Android component class name or flattened ``package/class`` target."""
    if not isinstance(name, str):
        raise ValueError(f"Invalid component name: {name!r}")
    cleaned = name.strip()
    if not cleaned or len(cleaned) > _MAX_COMPONENT_NAME_LEN:
        raise ValueError(f"Invalid component name: {name!r}")

    if "/" in cleaned:
        pkg_part, sep, cls_part = cleaned.partition("/")
        if not sep or "/" in cls_part:
            raise ValueError(f"Invalid flattened component name: {name!r}")
        validate_package_name(pkg_part)
        validate_component_name(cls_part, allow_relative=True)
        return f"{pkg_part}/{cls_part}"

    if cleaned.startswith("."):
        if not allow_relative or len(cleaned) < 2:
            raise ValueError(f"Relative component name not permitted: {name!r}")
    elif "." not in cleaned:
        raise ValueError(f"Unqualified component name requires leading dot or package: {name!r}")

    if not _COMPONENT_CLASS_RE.match(cleaned):
        raise ValueError(f"Invalid component class name: {name!r}")
    return cleaned


def validate_intent_action(action: str) -> str:
    """Validate an Android Intent / Broadcast action identifier."""
    if not isinstance(action, str):
        raise ValueError(f"Invalid intent action: {action!r}")
    cleaned = action.strip()
    if not cleaned or not _INTENT_ACTION_RE.match(cleaned):
        raise ValueError(f"Invalid intent action: {action!r}")
    return cleaned


def _is_manifest_zip_safe(apk_path: Path) -> bool:
    """Pre-screen ``AndroidManifest.xml`` before third-party parsers (androguard) open it."""
    if not apk_path.is_file():
        return True
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            if len(zf.infolist()) > _MAX_ZIP_LIST_ENTRIES:
                return False
            if "AndroidManifest.xml" in zf.namelist():
                safe_read_zip_entry(
                    zf,
                    "AndroidManifest.xml",
                    max_uncompressed_bytes=_MAX_MANIFEST_BYTES,
                )
        return True
    except ZipSafetyError as exc:
        log.debug("Rejected unsafe APK archive %s before parser load: %s", apk_path, exc)
        return False
    except (zipfile.BadZipFile, OSError):
        return False


def get_package_name(apk_path: Path) -> str | None:
    if is_apk_bundle(apk_path):
        try:
            with resolve_apk_bundle(apk_path) as bundle:
                xapk_pkg = bundle.bundle_manifest.get("package_name")
                if isinstance(xapk_pkg, str) and xapk_pkg:
                    with contextlib.suppress(ValueError):
                        return validate_package_name(xapk_pkg)
                if bundle.base_apk != apk_path:
                    return get_package_name(bundle.base_apk)
        except (ZipSafetyError, zipfile.BadZipFile, OSError) as exc:
            log.debug("Bundle get_package_name rejected for %s: %s", apk_path, exc)
            return None

    if not _is_manifest_zip_safe(apk_path):
        return None

    # Fast pure-Python AXML string-pool & AXMLPrinter extraction avoids loading
    # multi-hundred-MB ZIPs + 30 MB resources.arsc inside AndroAPK.__init__.
    fast_pkg = _parse_package_from_binary_manifest(apk_path)
    if fast_pkg:
        with contextlib.suppress(ValueError):
            return validate_package_name(fast_pkg)

    try:
        silence_androguard_logs()
        from androguard.core.apk import APK

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            a = APK(str(apk_path))
            pkg = a.get_package()
            if pkg:
                return validate_package_name(pkg)
    except ImportError:
        pass
    except Exception as exc:
        log.debug("androguard get_package_name fallback for %s: %s", apk_path, exc)

    return None


def _parse_package_from_binary_manifest(apk_path: Path) -> str | None:
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            data = safe_read_zip_entry(
                zf,
                "AndroidManifest.xml",
                max_uncompressed_bytes=_MAX_MANIFEST_BYTES,
            )
    except (KeyError, zipfile.BadZipFile, ZipSafetyError, OSError) as exc:
        log.debug("Binary manifest read rejected for %s: %s", apk_path, exc)
        return None

    try:
        silence_androguard_logs()
        from androguard.core.axml import AXMLPrinter

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            xml = AXMLPrinter(data).get_xml_obj()
            if xml is not None:
                pkg = xml.get("package")
                if isinstance(pkg, str) and pkg:
                    return validate_package_name(pkg)
    except Exception:
        pass

    pkg_fallback = _extract_package_from_axml(data)
    if pkg_fallback:
        with contextlib.suppress(ValueError):
            return validate_package_name(pkg_fallback)
    return None


def _extract_package_from_axml(data: bytes) -> str | None:
    if len(data) < 8:
        return None

    strings = _parse_string_pool(data)
    if not strings:
        return None

    pkg_attr_name = "package"
    for i, s in enumerate(strings):
        if s == pkg_attr_name:
            for j in range(i + 1, min(i + 10, len(strings))):
                candidate = strings[j]
                if len(candidate) <= _MAX_PACKAGE_NAME_LEN and _PACKAGE_RE.match(candidate):
                    return candidate
            break

    for s in strings:
        if (
            len(s) <= _MAX_PACKAGE_NAME_LEN
            and re.match(r"^[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*){2,}$", s)
        ):
            return s

    return None


def _parse_string_pool(data: bytes) -> list[str]:
    if len(data) < 28:
        return []

    magic = struct.unpack_from("<H", data, 0)[0]
    if magic != 0x0003:
        off = data.find(b"\x01\x00\x1c\x00")
        if off < 0:
            return []
        data = data[off:]

    if len(data) < 28:
        return []

    str_count = struct.unpack_from("<I", data, 8)[0]
    flags = struct.unpack_from("<I", data, 16)[0]
    str_start = struct.unpack_from("<I", data, 20)[0]

    if str_count > 100000 or str_count == 0 or str_start >= len(data):
        return []

    is_utf8 = (flags & (1 << 8)) != 0
    offsets_start = 28
    strings: list[str] = []

    for i in range(min(str_count, 10000)):
        off_pos = offsets_start + i * 4
        if off_pos + 4 > len(data):
            break
        str_off = struct.unpack_from("<I", data, off_pos)[0]
        abs_off = str_start + str_off

        if abs_off >= len(data):
            break

        try:
            if is_utf8:
                pos = abs_off
                b = data[pos]
                pos += 2 if b & 0x80 else 1
                if pos >= len(data):
                    strings.append("")
                    continue
                char_len = data[pos]
                pos += 2 if char_len & 0x80 else 1
                if pos >= len(data):
                    strings.append("")
                    continue
                scan_limit = min(len(data), pos + _MAX_AXML_STRING_BYTES)
                end = data.find(0, pos, scan_limit)
                if end < 0:
                    end = scan_limit
                strings.append(data[pos:end].decode("utf-8", errors="replace"))
            else:
                if abs_off + 2 > len(data):
                    strings.append("")
                    continue
                char_count = struct.unpack_from("<H", data, abs_off)[0]
                if char_count & 0x8000:
                    if abs_off + 4 > len(data):
                        strings.append("")
                        continue
                    low = struct.unpack_from("<H", data, abs_off + 2)[0]
                    char_count = ((char_count & 0x7FFF) << 16) | low
                    start = abs_off + 4
                else:
                    start = abs_off + 2
                capped_chars = min(char_count, _MAX_AXML_STRING_BYTES // 2)
                byte_end = min(len(data), start + capped_chars * 2)
                raw = data[start:byte_end]
                strings.append(raw.decode("utf-16-le", errors="replace"))
        except (IndexError, ValueError, UnicodeDecodeError, struct.error):
            strings.append("")

    return strings


@dataclass
class ResolvedApkBundle:
    """Resolved primary ``base.apk`` plus ABI/feature split APKs for single APKs or ``.apks``/``.xapk`` bundles."""

    original_path: Path
    base_apk: Path
    split_apks: list[Path] = field(default_factory=list)
    is_bundle: bool = False
    bundle_format: str = ""
    bundle_manifest: dict[str, Any] = field(default_factory=dict)

    @property
    def all_apks(self) -> list[Path]:
        return [self.base_apk, *self.split_apks]


def is_apk_bundle(apk_path: Path) -> bool:
    """Return True iff ``apk_path`` is an ``.apks``/``.xapk``/ZIP split-APK bundle rather than a single APK."""
    if not isinstance(apk_path, Path) or not apk_path.is_file():
        return False
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > _MAX_ZIP_LIST_ENTRIES:
                return False
            has_root_manifest = False
            nested_apk_count = 0
            for info in infos:
                fname = info.filename
                if fname == "AndroidManifest.xml":
                    has_root_manifest = True
                    break
                if (
                    not info.is_dir()
                    and fname.lower().endswith(".apk")
                    and is_safe_zip_member(fname)
                ):
                    nested_apk_count += 1
            return (not has_root_manifest) and nested_apk_count > 0
    except (zipfile.BadZipFile, OSError):
        return False


def _stream_zip_member_to_path(
    zf: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    dest_path: Path,
    *,
    max_uncompressed_bytes: int,
    max_ratio: float = DEFAULT_MAX_ZIP_RATIO,
    chunk_size: int = 65536,
) -> int:
    """Stream ``info`` from ``zf`` to ``dest_path`` with zip-slip, symlink, and zip-bomb enforcement."""
    if not is_safe_zip_member(info.filename):
        raise ZipSafetyError(f"Unsafe bundle member path: {info.filename!r}")
    unix_mode = (info.external_attr >> 16) & 0xFFFF
    if unix_mode != 0 and (unix_mode & 0o170000) == 0o120000:
        raise ZipSafetyError(f"Refusing symlink bundle entry: {info.filename!r}")
    if info.file_size < 0 or info.file_size > max_uncompressed_bytes:
        raise ZipSafetyError(
            f"Bundle entry {info.filename!r} declared size ({info.file_size} B) "
            f"exceeds limit ({max_uncompressed_bytes} B)"
        )
    ratio_floor = 1024 * 1024
    if (
        max_ratio > 0
        and info.file_size >= ratio_floor
        and (info.file_size / max(1, info.compress_size)) > max_ratio
    ):
        raise ZipSafetyError(
            f"Bundle entry {info.filename!r} exceeds max compression ratio ({max_ratio:.1f}x)"
        )

    total = 0
    with zf.open(info, "r") as src, dest_path.open("wb") as dst:
        while True:
            piece = src.read(chunk_size)
            if not piece:
                break
            total += len(piece)
            if total > max_uncompressed_bytes:
                raise ZipSafetyError(
                    f"Bundle entry {info.filename!r} inflated past limit ({max_uncompressed_bytes} B)"
                )
            if (
                max_ratio > 0
                and total >= ratio_floor
                and (total / max(1, info.compress_size)) > max_ratio
            ):
                raise ZipSafetyError(
                    f"Bundle entry {info.filename!r} stream exceeded max compression ratio ({max_ratio:.1f}x)"
                )
            dst.write(piece)
    return total


def _select_base_apk(
    extracted: list[tuple[str, Path]],
    xapk_manifest: dict[str, Any],
) -> tuple[Path, list[Path]]:
    """Select the primary ``base.apk`` and remaining split APKs from extracted bundle members."""
    if len(extracted) == 1:
        return extracted[0][1], []

    preferred_files: set[str] = set()
    pkg_name = str(xapk_manifest.get("package_name") or "").strip()
    if pkg_name:
        preferred_files.add(f"{pkg_name}.apk".lower())
    for item in xapk_manifest.get("split_apks") or []:
        if isinstance(item, dict) and str(item.get("id") or "").lower() == "base":
            fval = str(item.get("file") or "").strip()
            if fval:
                preferred_files.add(fval.replace("\\", "/").rsplit("/", 1)[-1].lower())

    scored: list[tuple[tuple[int, int, int, str], Path]] = []
    for member_name, local_path in extracted:
        leaf = member_name.replace("\\", "/").rsplit("/", 1)[-1].lower()
        is_split_named = leaf.startswith(("split_config.", "config.", "split_")) or (
            leaf.startswith("base-") and leaf != "base-master.apk"
        )
        has_manifest = False
        has_dex = False
        try:
            with zipfile.ZipFile(local_path, "r") as izf:
                inames = set(izf.namelist()[:_MAX_ZIP_LIST_ENTRIES])
                has_manifest = "AndroidManifest.xml" in inames
                has_dex = "classes.dex" in inames or any(
                    n.endswith(".dex") and "/" not in n for n in inames
                )
        except (zipfile.BadZipFile, OSError):
            pass

        if leaf in ("base.apk", "base-master.apk") or leaf in preferred_files:
            tier = 5
        elif leaf.startswith("standalone-"):
            tier = 4
        elif has_manifest and has_dex and not is_split_named:
            tier = 3
        elif has_manifest and not is_split_named:
            tier = 2
        elif has_manifest:
            tier = 1
        else:
            tier = 0

        fsize = local_path.stat().st_size if local_path.exists() else 0
        scored.append(((tier, int(has_dex), fsize, leaf), local_path))

    scored.sort(key=lambda item: item[0], reverse=True)
    base_apk = scored[0][1]
    splits = sorted((p for _, p in scored[1:]), key=lambda p: p.name)
    return base_apk, splits


@contextlib.contextmanager
def resolve_apk_bundle(apk_path: Path) -> Iterator[ResolvedApkBundle]:
    """Context-manage transparent resolution of single APKs and ``.apks``/``.xapk`` split bundles.

    For ordinary single APKs, yields ``base_apk=apk_path`` + ``find_sibling_splits(apk_path)``
    with zero disk extraction. For ``.apks``/``.xapk``/ZIP split bundles, safely streams
    embedded ``*.apk`` members into a temporary directory, identifies ``base.apk`` + ABI/feature
    splits, and cleans up on exit.
    """
    if not is_apk_bundle(apk_path):
        siblings = find_sibling_splits(apk_path) if apk_path.is_file() else []
        yield ResolvedApkBundle(
            original_path=apk_path,
            base_apk=apk_path,
            split_apks=siblings,
            is_bundle=False,
        )
        return

    with tempfile.TemporaryDirectory(prefix="unpack_bundle_") as tmp_str:
        tmp_dir = Path(tmp_str)
        xapk_manifest: dict[str, Any] = {}
        extracted: list[tuple[str, Path]] = []
        used_names: set[str] = set()
        cumulative_bytes = 0

        ext_low = apk_path.suffix.lower()
        bundle_fmt = ext_low.lstrip(".") if ext_low in _BUNDLE_EXTENSIONS else "zip_bundle"

        with zipfile.ZipFile(apk_path, "r") as zf:
            names_set = set(zf.namelist()[:_MAX_ZIP_LIST_ENTRIES])
            if "manifest.json" in names_set:
                bundle_fmt = "xapk"
                with contextlib.suppress(ZipSafetyError, json.JSONDecodeError, UnicodeDecodeError, KeyError):
                    raw_m = safe_read_zip_entry(zf, "manifest.json", max_uncompressed_bytes=1024 * 1024)
                    parsed_m = json.loads(raw_m.decode("utf-8"))
                    if isinstance(parsed_m, dict):
                        xapk_manifest = parsed_m
            elif "toc.pb" in names_set and bundle_fmt == "zip_bundle":
                bundle_fmt = "apks"

            apk_infos = [
                info
                for info in zf.infolist()[:_MAX_ZIP_LIST_ENTRIES]
                if not info.is_dir()
                and info.filename.lower().endswith(".apk")
                and is_safe_zip_member(info.filename)
            ]
            if len(apk_infos) > _MAX_BUNDLE_APK_MEMBERS:
                raise ZipSafetyError(
                    f"Bundle {apk_path.name} contains {len(apk_infos)} APKs (limit {_MAX_BUNDLE_APK_MEMBERS})"
                )

            for idx, info in enumerate(apk_infos):
                remaining = _MAX_BUNDLE_TOTAL_BYTES - cumulative_bytes
                if remaining <= 0:
                    raise ZipSafetyError(
                        f"Bundle {apk_path.name} exceeded total uncompressed budget ({_MAX_BUNDLE_TOTAL_BYTES} B)"
                    )
                safe_leaf = sanitize_filename(
                    info.filename.rsplit("/", 1)[-1],
                    fallback=f"split_{idx:02d}.apk",
                )
                if not safe_leaf.lower().endswith(".apk"):
                    safe_leaf = f"{safe_leaf}.apk"
                if safe_leaf in used_names:
                    stem, _, _ = safe_leaf.rpartition(".")
                    safe_leaf = f"{stem}_{idx:02d}.apk"
                used_names.add(safe_leaf)

                dest_apk = tmp_dir / safe_leaf
                written = _stream_zip_member_to_path(
                    zf,
                    info,
                    dest_apk,
                    max_uncompressed_bytes=min(_MAX_BUNDLE_ENTRY_BYTES, remaining),
                )
                cumulative_bytes += written
                extracted.append((info.filename, dest_apk))

        if not extracted:
            yield ResolvedApkBundle(
                original_path=apk_path,
                base_apk=apk_path,
                split_apks=[],
                is_bundle=False,
            )
            return

        base_apk, split_apks = _select_base_apk(extracted, xapk_manifest)
        yield ResolvedApkBundle(
            original_path=apk_path,
            base_apk=base_apk,
            split_apks=split_apks,
            is_bundle=True,
            bundle_format=bundle_fmt,
            bundle_manifest=xapk_manifest,
        )


def list_apk_files(apk_path: Path, prefix: str = "") -> list[str]:
    if is_apk_bundle(apk_path):
        try:
            with resolve_apk_bundle(apk_path) as bundle:
                merged = merge_apk_entries(bundle.all_apks)
                return [n for n in merged if n.startswith(prefix)]
        except (ZipSafetyError, zipfile.BadZipFile, OSError):
            return []
    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            names = zf.namelist()
            if len(names) > _MAX_ZIP_LIST_ENTRIES:
                names = names[:_MAX_ZIP_LIST_ENTRIES]
            return [
                n
                for n in names
                if n.startswith(prefix) and (n.endswith("/") or is_safe_zip_member(n))
            ]
    except (zipfile.BadZipFile, OSError):
        return []


def pull_all_splits(
    package_name: str,
    device_serial: str | None,
    output_dir: Path,
) -> list[Path]:
    # `adb shell <args...>` concatenates its arguments into a single command
    # line that is executed by a shell on the DEVICE side, so passing an
    # unvalidated package_name here is just as exploitable as an f-string
    # built shell command, even though this call uses list-form subprocess.
    validate_package_name(package_name)

    serial = device_serial or get_device_serial()
    if not serial:
        return []

    try:
        out = adb_shell(serial, f"pm path {shlex.quote(package_name)}", timeout=10, root=False)
    except (
        subprocess.CalledProcessError,
        subprocess.TimeoutExpired,
        FileNotFoundError,
        OSError,
    ) as exc:
        log.debug("pull_all_splits pm path failed for %s: %s", package_name, exc)
        return []

    output_dir.mkdir(parents=True, exist_ok=True)
    pulled: list[Path] = []
    used_names: set[str] = set()
    for idx, line in enumerate(out.strip().splitlines()):
        device_path = line.strip().removeprefix("package:").strip()
        if not device_path or not device_path.startswith("/"):
            continue
        if any(ord(ch) < 32 for ch in device_path):
            continue
        name = sanitize_filename(Path(device_path).name, fallback=f"split_{idx:02d}.apk")
        if name in used_names:
            stem, dot, ext = name.rpartition(".")
            name = f"{stem}_{idx:02d}.{ext}" if dot and stem else f"{name}_{idx:02d}"
        used_names.add(name)
        local_path = output_dir / name
        try:
            adb_cmd(serial, "pull", device_path, str(local_path), timeout=120)
            if local_path.exists():
                pulled.append(local_path)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            log.debug("pull_all_splits pull failed for %s: %s", device_path, exc)
            continue

    return pulled


def find_sibling_splits(apk_path: Path) -> list[Path]:
    parent = apk_path.parent
    candidates = set(parent.glob("split_*.apk"))
    if apk_path.name.lower() in ("base.apk", "base-master.apk"):
        candidates.update(parent.glob("config.*.apk"))
        candidates.update(parent.glob("base-*.apk"))
    return sorted(s for s in candidates if s != apk_path and s.is_file())


def merge_apk_entries(apk_paths: list[Path]) -> dict[str, Path]:
    merged: dict[str, Path] = {}
    for apk in apk_paths:
        try:
            with zipfile.ZipFile(apk, "r") as zf:
                names = zf.namelist()
                if len(names) > _MAX_ZIP_LIST_ENTRIES:
                    names = names[:_MAX_ZIP_LIST_ENTRIES]
                for name in names:
                    if not name.endswith("/") and not is_safe_zip_member(name):
                        continue
                    if name not in merged:
                        merged[name] = apk
        except (zipfile.BadZipFile, OSError):
            continue
    return merged

