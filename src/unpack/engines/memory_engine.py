from __future__ import annotations

import base64
import contextlib
import hashlib
import shlex
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from unpack.engines.base import BaseEngine, DumpResult, EngineType
from unpack.logging_config import get_logger
from unpack.utils.adb import (
    adb_cmd,
    adb_shell,
    check_root,
    get_device_serial,
    parse_dex_map_regions,
    read_proc_mem,
    validate_pid,
)
from unpack.utils.apk import validate_component_name, validate_package_name

log = get_logger(__name__)

DEVICE_DUMP_DIR = "/data/local/tmp/unpack_memscan"
DEVICE_SCRIPT_PATH = "/data/local/tmp/unpack_memscan.sh"

_MAX_DEX_SIZE = 100 * 1024 * 1024
_ERASED_MAGIC_ANCHOR = b"\x70\x00\x00\x00\x78\x56\x34\x12"
_DEX_SECTION_SPECS: tuple[tuple[int, int, int], ...] = (
    (56, 60, 4),   # string_ids
    (64, 68, 4),   # type_ids
    (72, 76, 12),  # proto_ids
    (80, 84, 8),   # field_ids
    (88, 92, 8),   # method_ids
    (96, 100, 32), # class_defs
)


def validate_dex_header_bytes(
    data: bytes,
    offset: int = 0,
    *,
    allow_erased_magic: bool = True,
    allow_cdex: bool = True,
) -> tuple[int, str] | None:
    """Validate a DEX, CompactDEX, or erased-magic DEX header at ``data[offset:]``.

    Returns ``(file_size, kind)`` where ``kind`` is ``"dex"``, ``"cdex"``, or
    ``"erased_dex"``, or ``None`` when structural invariants do not hold.
    Erased-magic candidates must satisfy full 112-byte section alignment and
    bounds checks so arbitrary heap allocations never produce garbage dumps.
    """
    if offset < 0 or offset + 44 > len(data):
        return None
    try:
        fsize, hsize, endian = struct.unpack_from("<III", data, offset + 32)
    except struct.error:
        return None

    if fsize < 112 or fsize > _MAX_DEX_SIZE:
        return None
    if endian not in (0x12345678, 0x78563412):
        return None

    magic4 = data[offset : offset + 4]
    if magic4 == b"dex\n":
        if hsize != 0x70:
            return None
        if offset + 64 <= len(data):
            string_ids_off = struct.unpack_from("<I", data, offset + 60)[0]
            if string_ids_off > fsize:
                return None
        return fsize, "dex"

    if allow_cdex and magic4 == b"cdex":
        if not (0x70 <= hsize <= 0x100) or endian != 0x12345678:
            return None
        return fsize, "cdex"

    if allow_erased_magic and hsize == 0x70 and endian == 0x12345678:
        if offset + 112 > len(data):
            return None
        map_off = struct.unpack_from("<I", data, offset + 52)[0]
        if map_off != 0 and not (0x70 <= map_off < fsize):
            return None

        non_empty_sections = 0
        core_populated = False
        for count_off, _table_off_pos, item_bytes in _DEX_SECTION_SPECS:
            count, table_off = struct.unpack_from("<II", data, offset + count_off)
            if count == 0:
                if table_off > fsize:
                    return None
            else:
                if count > 2_000_000:
                    return None
                if table_off < 0x70 or (table_off & 3) != 0 or table_off >= fsize:
                    return None
                if table_off + count * item_bytes > fsize:
                    return None
                non_empty_sections += 1
                if count_off in (56, 96):
                    core_populated = True

        if non_empty_sections == 0 or not core_populated:
            return None

        data_size, data_off = struct.unpack_from("<II", data, offset + 104)
        if data_size > fsize:
            return None
        if data_off != 0 and not (0x70 <= data_off <= fsize):
            return None

        return fsize, "erased_dex"

    return None


def restore_erased_dex_magic(data: bytes) -> bytes:
    """Restore ``dex\\n035\\x00`` on structurally validated erased-magic DEX buffers."""
    if len(data) < 112 or data[:4] in (b"dex\n", b"cdex"):
        return data
    verdict = validate_dex_header_bytes(data, 0, allow_erased_magic=True, allow_cdex=False)
    if verdict is not None and verdict[1] == "erased_dex":
        return b"dex\n035\x00" + data[8:]
    return data


def _find_child_pids(serial: str, parent_pid: str) -> list[str]:
    """Find child PIDs of parent_pid via pgrep -P (for multi-process packers)."""
    try:
        safe_pid = validate_pid(parent_pid)
        out = adb_shell(serial, f"pgrep -P {safe_pid}", root=True, timeout=5)
        seen: set[str] = set()
        children: list[str] = []
        for line in out.splitlines():
            tok = line.strip()
            if tok.isdigit() and int(tok) > 0 and tok != safe_pid and tok not in seen:
                seen.add(tok)
                children.append(tok)
        return children
    except (ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
        log.debug("Failed to list child PIDs for %s: %s", parent_pid, exc)
        return []


def _discover_package_pids(serial: str, package_name: str, primary_pid: str) -> list[str]:
    """Discover the primary PID, Zygote-spawned ``package:*`` siblings, and forked children."""
    validate_package_name(package_name)
    safe_primary = validate_pid(primary_pid)
    ordered: list[str] = [safe_primary]
    seen: set[str] = {safe_primary}

    def _add(raw: str) -> None:
        tok = raw.strip()
        if tok.isdigit() and int(tok) > 0 and tok not in seen:
            seen.add(tok)
            ordered.append(tok)

    # 1. Direct children of primary_pid
    for child in _find_child_pids(serial, safe_primary):
        _add(child)

    # 2. Sibling Android app processes (e.g. com.pkg:remote, com.pkg:dexhelper)
    #    whose PPID is Zygote rather than primary_pid.
    safe_pkg = shlex.quote(package_name)
    proc_scan = (
        "for d in /proc/[0-9]*; do "
        "  [ -r \"$d/cmdline\" ] || continue; "
        "  cmd=$(tr '\\000' '\\n' < \"$d/cmdline\" 2>/dev/null | head -n 1); "
        f"  case \"$cmd\" in {safe_pkg}|{safe_pkg}:*) echo \"${{d##*/}}\" ;; esac; "
        "done"
    )
    with contextlib.suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        out = adb_shell(serial, proc_scan, root=True, timeout=6)
        for line in out.splitlines():
            _add(line)

    # 3. Grandchildren forked by any discovered sibling/child process
    for candidate_pid in list(ordered[1:]):
        for grandchild in _find_child_pids(serial, candidate_pid):
            _add(grandchild)

    return ordered


def _sliding_dex_scan(
    data: bytes,
    max_scan: int = 1024 * 1024,
    *,
    include_erased_magic: bool = False,
) -> list[int]:
    """Search for DEX/CDEX (and optionally erased-magic DEX) headers at any offset
    within the first ``max_scan`` bytes of ``data``.
    """
    offsets_set: set[int] = set()
    search_len = min(len(data), max_scan)
    if search_len < 44:
        return []

    for magic in (b"dex\n", b"cdex"):
        pos = 0
        while pos <= search_len - 44:
            idx = data.find(magic, pos, search_len)
            if idx < 0:
                break
            verdict = validate_dex_header_bytes(
                data,
                idx,
                allow_erased_magic=False,
                allow_cdex=True,
            )
            if verdict is not None:
                offsets_set.add(idx)
            pos = idx + 4

    if include_erased_magic and search_len >= 112:
        pos = 36
        while pos <= search_len - 8:
            sig_idx = data.find(_ERASED_MAGIC_ANCHOR, pos, search_len)
            if sig_idx < 0:
                break
            base_idx = sig_idx - 36
            if base_idx >= 0 and base_idx not in offsets_set:
                verdict = validate_dex_header_bytes(
                    data,
                    base_idx,
                    allow_erased_magic=True,
                    allow_cdex=False,
                )
                if verdict is not None and verdict[1] == "erased_dex":
                    offsets_set.add(base_idx)
            pos = sig_idx + 4

    return sorted(offsets_set)


class MemoryEngine(BaseEngine):
    engine_type = EngineType.MEMORY

    def __init__(self, wait_seconds: int = 8):
        self._wait_seconds = wait_seconds
        self._serial: str | None = None
        self._unavailable_reason: str | None = None

    def is_available(self) -> bool:
        serial = get_device_serial()
        if not serial:
            self._unavailable_reason = "no ADB device connected"
            return False
        self._serial = serial

        if not check_root(serial):
            self._unavailable_reason = (
                "device is not rooted -- memory engine requires root "
                "for /proc/pid/mem access (adb shell su -c id must return uid=0)"
            )
            return False

        return True

    @property
    def unavailable_reason(self) -> str | None:
        return self._unavailable_reason

    def dump(
        self,
        package_name: str,
        output_dir: Path,
        device_serial: str | None = None,
    ) -> DumpResult:
        result = DumpResult(engine=self.engine_type)
        t0 = time.monotonic_ns()
        serial = device_serial or self._serial or get_device_serial()

        if not serial:
            result.error = "no ADB device connected"
            result.duration_ms = int((time.monotonic_ns() - t0) / 1_000_000)
            return result

        try:
            result = self._do_dump(serial, package_name, output_dir, result)
        except Exception as exc:
            result.error = str(exc)
        finally:
            self._cleanup(serial)
            result.duration_ms = int((time.monotonic_ns() - t0) / 1_000_000)

        return result

    def _launch_target(self, serial: str, package_name: str, safe_pkg: str) -> bool:
        try:
            out = adb_shell(
                serial,
                f"monkey -p {safe_pkg} -c android.intent.category.LAUNCHER 1",
                root=False,
                timeout=10,
            )
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
            return False

        if "No activities found to run" in out:
            try:
                resolved = adb_shell(
                    serial,
                    f"cmd package resolve-activity --brief {safe_pkg} | tail -n 1",
                    root=False,
                    timeout=8,
                ).strip()
                safe_comp = validate_component_name(resolved, allow_relative=True)
                if not safe_comp.startswith(f"{package_name}/"):
                    return False
                adb_shell(serial, f"am start -n {shlex.quote(safe_comp)}", root=False, timeout=10)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError):
                return False
        return True

    def _do_dump(
        self,
        serial: str,
        package_name: str,
        output_dir: Path,
        result: DumpResult,
    ) -> DumpResult:
        # package_name originates from untrusted APK metadata (see
        # dispatcher.dispatch) and is interpolated into shell commands below
        # -- validate before it ever touches a command string.
        validate_package_name(package_name)
        safe_pkg = shlex.quote(package_name)

        with contextlib.suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired):
            adb_shell(serial, f"am force-stop {safe_pkg}", root=False, timeout=5)

        time.sleep(1)

        if not self._launch_target(serial, package_name, safe_pkg):
            result.error = f"failed to launch {package_name}"
            return result

        time.sleep(2)  # brief grace period for process to spawn

        try:
            pid_out = adb_shell(serial, f"pidof {safe_pkg}", root=False, timeout=5)
            pid = validate_pid(pid_out.strip().split()[0])
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, IndexError, ValueError):
            result.error = f"process not found for {package_name}"
            return result

        from unpack.utils.wait import SmartWaiter

        waiter = SmartWaiter(
            max_wait=max(float(self._wait_seconds), 15.0),
            min_wait=max(3.0, float(self._wait_seconds) / 3),
        )
        waiter.wait(serial, pid)

        all_pids = _discover_package_pids(serial, package_name, pid)

        output_dir.mkdir(parents=True, exist_ok=True)
        seen_header_keys: set[str] = set()
        seen_content_hashes: set[str] = set()
        total_targets = 0

        for raw_pid in all_pids:
            try:
                scan_pid = validate_pid(raw_pid)
                maps_text = adb_shell(
                    serial, f"cat /proc/{scan_pid}/maps", root=True, timeout=10
                )
            except (ValueError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                log.debug("Failed reading /proc/%s/maps: %s", raw_pid, exc)
                continue

            regions = parse_dex_map_regions(maps_text, include_anonymous=True)
            targets = [(r.start, r.size, r.path, r.perms) for r in regions]

            total_targets += len(targets)
            if not targets:
                continue

            dump_cmds: list[tuple[int, int, str, str]] = []

            # Batch-read all region headers in one script
            probe_script = "#!/system/bin/sh\n"
            for region_start, _region_size, _, _ in targets:
                probe_script += (
                    f"dd if=/proc/{scan_pid}/mem bs=1 skip={region_start} count=256 "
                    "2>/dev/null | base64\necho '---PROBE_SEP---'\n"
                )

            with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
                f.write(probe_script)
                probe_path = f.name
            try:
                adb_cmd(serial, "push", probe_path, "/data/local/tmp/_probe.sh", timeout=10)
                probe_out = adb_shell(
                    serial, "sh /data/local/tmp/_probe.sh", root=True, timeout=60
                )
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
                probe_out = ""
            finally:
                Path(probe_path).unlink(missing_ok=True)
                with contextlib.suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired):
                    adb_shell(serial, "rm -f /data/local/tmp/_probe.sh", root=True, timeout=5)

            probe_chunks = probe_out.split("---PROBE_SEP---")

            for i, (region_start, region_size, region_path, region_perms) in enumerate(targets):
                if i >= len(probe_chunks):
                    break
                try:
                    header = base64.b64decode(probe_chunks[i].strip())
                except Exception:
                    continue
                if len(header) < 44:
                    continue

                candidate_offsets: list[int] = []
                direct_verdict = validate_dex_header_bytes(
                    header, 0, allow_erased_magic=True, allow_cdex=True
                )
                if direct_verdict is not None:
                    candidate_offsets.append(0)
                elif header[:4] == b"vdex":
                    for voff in range(40, min(len(header) - 4, 200)):
                        if header[voff : voff + 4] in (b"dex\n", b"cdex"):
                            candidate_offsets.append(voff)
                            break
                elif header[:4] == b"oat\n":
                    for oat_off in range(28, min(len(header) - 4, 200)):
                        if header[oat_off : oat_off + 4] in (b"dex\n", b"cdex"):
                            candidate_offsets.append(oat_off)
                            break

                if (
                    not candidate_offsets
                    and region_size >= 4096
                    and "r" in region_perms
                    and (not region_path or region_path.startswith(("[anon:", "/memfd:", "memfd:")))
                ):
                    scan_size = min(region_size, 65536)
                    extended = (
                        self._read_mem(serial, scan_pid, region_start, scan_size)
                        if scan_size > len(header)
                        else header
                    )
                    candidate_offsets = _sliding_dex_scan(
                        extended,
                        max_scan=scan_size,
                        include_erased_magic=True,
                    )

                if not candidate_offsets:
                    continue

                pos = candidate_offsets[0]
                while pos <= region_size - 112:
                    dex_addr = region_start + pos
                    if pos + 112 <= len(header):
                        hdr = header[pos : pos + 112]
                    else:
                        hdr = self._read_mem(serial, scan_pid, dex_addr, 112)
                    verdict = validate_dex_header_bytes(
                        hdr, 0, allow_erased_magic=True, allow_cdex=True
                    )
                    if verdict is None:
                        break
                    fsize, kind = verdict

                    # Include section-offset fingerprint alongside header[:32] so two
                    # distinct erased-magic DEXes with zeroed checksums do not collide.
                    dk = f"{kind}_{fsize}_{hdr[:112].hex()}"
                    if dk not in seen_header_keys:
                        seen_header_keys.add(dk)
                        dump_cmds.append((dex_addr, fsize, scan_pid, kind))

                    pos += fsize
                    pos = (pos + 3) & ~3

            for dex_addr, fsize, dump_pid, kind in dump_cmds:
                local_path = output_dir / f"classes_{len(result.dex_files):03d}.dex"
                self._dump_mem_to_file(
                    serial,
                    dump_pid,
                    dex_addr,
                    fsize,
                    local_path,
                    restore_magic=(kind == "erased_dex"),
                )
                if local_path.exists() and local_path.stat().st_size >= 112:
                    data = local_path.read_bytes()
                    if data[:4] in (b"dex\n", b"cdex"):
                        digest = hashlib.sha256(data).hexdigest()
                        if digest in seen_content_hashes:
                            local_path.unlink(missing_ok=True)
                            continue
                        seen_content_hashes.add(digest)
                        result.dex_files.append(local_path)
                    else:
                        local_path.unlink(missing_ok=True)

        result.success = len(result.dex_files) > 0
        if not result.success and not result.error:
            result.error = (
                f"no DEX files found in {total_targets} memory regions across "
                f"{len(all_pids)} process(es) -- "
                "app may not be packed, or packer clears DEX after loading"
            )
        return result

    def _read_mem(self, serial: str, pid: str, addr: int, size: int) -> bytes:
        try:
            return read_proc_mem(serial, pid, addr, size, block_size=1, timeout=10)
        except ValueError as exc:
            log.debug("_read_mem rejected invalid pid %r: %s", pid, exc)
            return b""

    def _dump_mem_to_file(
        self,
        serial: str,
        pid: str,
        addr: int,
        size: int,
        local_path: Path,
        *,
        restore_magic: bool = False,
    ):
        try:
            data = read_proc_mem(serial, pid, addr, size, block_size=4096, timeout=60)
            if len(data) >= 112:
                if restore_magic:
                    data = restore_erased_dex_magic(data)
                local_path.write_bytes(data)
        except (ValueError, OSError) as exc:
            log.debug("_dump_mem_to_file failed for pid=%s addr=%#x: %s", pid, addr, exc)

    def _cleanup(self, serial: str):
        for path in (DEVICE_SCRIPT_PATH, DEVICE_DUMP_DIR):
            try:
                adb_shell(serial, f"rm -rf {shlex.quote(path)}", root=True, timeout=5)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
                log.debug("MemoryEngine cleanup ignored for %s: %s", path, exc)
