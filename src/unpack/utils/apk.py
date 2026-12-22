from __future__ import annotations

import os
import re
import shlex
import struct
import subprocess
import warnings
import zipfile
from pathlib import Path

from unpack.logging_config import get_logger
from unpack.utils.adb import adb_cmd, adb_shell, get_device_serial
from unpack.utils.fs import (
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
_MAX_PACKAGE_NAME_LEN = 255
_MAX_COMPONENT_NAME_LEN = 512
_MAX_MANIFEST_BYTES = 16 * 1024 * 1024
_MAX_AXML_STRING_BYTES = 4096
_MAX_ZIP_LIST_ENTRIES = 100_000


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
    if not _is_manifest_zip_safe(apk_path):
        return None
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

    return _parse_package_from_binary_manifest(apk_path)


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

    return _extract_package_from_axml(data)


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


def list_apk_files(apk_path: Path, prefix: str = "") -> list[str]:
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
    splits = sorted(parent.glob("split_*.apk"))
    return [s for s in splits if s != apk_path]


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

