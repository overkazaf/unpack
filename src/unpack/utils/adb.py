from __future__ import annotations

import re
import shlex
import subprocess
from dataclasses import dataclass

from unpack.logging_config import get_logger

log = get_logger(__name__)

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\[\]-]{1,128}$")
_SYSTEM_PATH_PREFIXES = (
    "/system/",
    "/apex/",
    "/vendor/",
    "/product/",
    "/system_ext/",
    "/odm/",
)
_EXCLUDED_ANON_PREFIXES = (
    "[stack",
    "[vvar]",
    "[vdso]",
    "[vectors]",
    "[anon:cfi",
    "[anon:thread signal stack",
    "[anon:stack_and_tls",
    "[anon:bionic_alloc_small_objects",
    "[anon:linker_alloc",
    "/dev/",
)


@dataclass
class Device:
    serial: str
    state: str
    model: str | None = None


@dataclass(frozen=True)
class ProcMapRegion:
    """Parsed candidate DEX/Dalvik region from ``/proc/<pid>/maps``."""

    start: int
    end: int
    size: int
    perms: str
    path: str


def validate_pid(pid: str | int) -> str:
    """Validate that ``pid`` is a strictly positive decimal integer string."""
    raw = str(pid).strip()
    if not raw or not raw.isdigit() or int(raw) <= 0:
        raise ValueError(f"Invalid PID: {pid!r}")
    return raw


def validate_device_serial(serial: str) -> str:
    """Validate an ADB device serial against CLI flag injection and shell control chars."""
    if not isinstance(serial, str):
        raise ValueError(f"Invalid ADB serial: {serial!r}")
    cleaned = serial.strip()
    if not cleaned or cleaned.startswith("-") or not _SERIAL_RE.match(cleaned):
        raise ValueError(f"Invalid ADB serial: {serial!r}")
    return cleaned


def parse_dex_map_regions(
    maps_text: str,
    *,
    min_size: int = 256,
    max_size: int = 256 * 1024 * 1024,
    include_anonymous: bool = False,
) -> list[ProcMapRegion]:
    """Parse ``/proc/<pid>/maps`` into non-system candidate DEX/Dalvik regions.

    When ``include_anonymous`` is True, readable anonymous / ``memfd:`` heap and
    ``mmap`` allocations of plausible DEX size (4 KiB–64 MiB) are included so
    headerless or native-unpacked DEX buffers can be carved cleanly.
    """
    regions: list[ProcMapRegion] = []
    for line in maps_text.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        perms = parts[1]
        path = parts[-1] if len(parts) > 5 else ""
        if any(k in path for k in _SYSTEM_PATH_PREFIXES):
            continue

        is_standard_dex_region = "[anon:dalvik-" in line or any(
            k in path for k in (".vdex", ".apk", ".dex")
        )
        is_anon_candidate = False
        if (
            not is_standard_dex_region
            and include_anonymous
            and "r" in perms
            and (
                not path
                or path.startswith(("[anon:", "/memfd:", "memfd:"))
                or any(k in path for k in (".jar", ".odex"))
            )
        ):
            is_anon_candidate = not any(
                path.startswith(prefix) for prefix in _EXCLUDED_ANON_PREFIXES
            )

        if not is_standard_dex_region and not is_anon_candidate:
            continue

        addr_range = parts[0]
        try:
            start_hex, end_hex = addr_range.split("-", 1)
            start = int(start_hex, 16)
            end = int(end_hex, 16)
        except ValueError:
            continue
        size = end - start
        if size < min_size or size > max_size:
            continue
        if is_anon_candidate and (size < 4096 or size > 64 * 1024 * 1024):
            continue
        regions.append(ProcMapRegion(start=start, end=end, size=size, perms=perms, path=path))
    return regions


def read_proc_mem(
    serial: str,
    pid: str | int,
    addr: int,
    size: int,
    *,
    block_size: int = 4096,
    timeout: int = 30,
) -> bytes:
    """Read ``size`` bytes at ``addr`` from ``/proc/<pid>/mem`` via rooted ADB."""
    safe_serial = validate_device_serial(serial)
    safe_pid = validate_pid(pid)
    addr_i = int(addr)
    size_i = int(size)
    bs_i = int(block_size)
    if addr_i < 0 or size_i <= 0:
        return b""

    if bs_i <= 1:
        dd_cmd = f"dd if=/proc/{safe_pid}/mem bs=1 skip={addr_i} count={size_i} 2>/dev/null"
        offset = 0
    else:
        skip_blocks = addr_i // bs_i
        offset = addr_i % bs_i
        blocks = (size_i + offset + bs_i - 1) // bs_i
        dd_cmd = (
            f"dd if=/proc/{safe_pid}/mem bs={bs_i} "
            f"skip={skip_blocks} count={blocks} 2>/dev/null"
        )

    remote_cmd = f"su -c {shlex.quote(dd_cmd)} 2>/dev/null || {dd_cmd}"
    try:
        raw = subprocess.check_output(
            ["adb", "-s", safe_serial, "shell", remote_cmd],
            timeout=timeout,
        )
        return raw[offset : offset + size_i]
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        log.debug(
            "read_proc_mem failed for pid=%s addr=%#x size=%d: %s",
            safe_pid,
            addr_i,
            size_i,
            exc,
        )
        return b""


def list_devices() -> list[Device]:
    try:
        out = subprocess.check_output(
            ["adb", "devices", "-l"], text=True, timeout=5, stderr=subprocess.DEVNULL
        )
    except (
        FileNotFoundError,
        subprocess.TimeoutExpired,
        subprocess.CalledProcessError,
        OSError,
    ) as exc:
        log.debug("adb devices failed: %s", exc)
        return []

    devices = []
    for line in out.strip().splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            serial = parts[0]
            state = parts[1]
            model = None
            for p in parts[2:]:
                if p.startswith("model:"):
                    model = p.split(":", 1)[1]
            devices.append(Device(serial=serial, state=state, model=model))
    return devices


def get_device_serial(preferred: str | None = None) -> str | None:
    devices = [d for d in list_devices() if d.state == "device"]
    if not devices:
        return None
    if preferred:
        for d in devices:
            if d.serial == preferred:
                return d.serial
    return devices[0].serial


def get_package_name_from_device(serial: str, pid: int | str) -> str | None:
    try:
        safe_serial = validate_device_serial(serial)
        safe_pid = validate_pid(pid)
    except ValueError:
        return None
    try:
        out = subprocess.check_output(
            ["adb", "-s", safe_serial, "shell", f"cat /proc/{safe_pid}/cmdline"],
            text=True,
            timeout=5,
        )
        return out.strip().split("\x00")[0] or None
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        log.debug("get_package_name_from_device failed for pid=%s: %s", safe_pid, exc)
        return None


def shell(serial: str, cmd: str, timeout: int = 30) -> str:
    safe_serial = validate_device_serial(serial)
    return subprocess.check_output(
        ["adb", "-s", safe_serial, "shell", cmd],
        text=True,
        timeout=timeout,
    ).strip()


def adb_cmd(serial: str, *args: str, timeout: int = 15) -> str:
    safe_serial = validate_device_serial(serial)
    cmd = ["adb", "-s", safe_serial, *args]
    return subprocess.check_output(
        cmd, text=True, timeout=timeout, stderr=subprocess.STDOUT
    ).strip()


def adb_shell(serial: str, cmd: str, timeout: int = 30, root: bool = False) -> str:
    if root:
        cmd = f"su -c {shlex.quote(cmd)}"
    return adb_cmd(serial, "shell", cmd, timeout=timeout)


def adb_run(serial: str, *args: str, timeout: int = 10) -> subprocess.CompletedProcess[bytes]:
    """Run an ADB command capturing output without raising on non-zero exit."""
    safe_serial = validate_device_serial(serial)
    return subprocess.run(
        ["adb", "-s", safe_serial, *args],
        timeout=timeout,
        capture_output=True,
    )


def check_root(serial: str) -> bool:
    for use_su in (True, False):
        try:
            out = adb_shell(serial, "id", root=use_su, timeout=5)
            if "uid=0" in out:
                return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError):
            continue
    return False

