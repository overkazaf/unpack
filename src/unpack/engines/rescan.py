from __future__ import annotations

import hashlib
import json
import re
import shlex
import subprocess
import time
import zipfile
from dataclasses import dataclass, field
from pathlib import Path

from unpack.engines.memory_engine import restore_erased_dex_magic
from unpack.logging_config import get_logger
from unpack.utils.adb import (
    adb_run,
    adb_shell,
    parse_dex_map_regions,
    read_proc_mem,
    validate_pid,
)
from unpack.utils.apk import silence_androguard_logs, validate_package_name
from unpack.utils.fs import ZipSafetyError, safe_read_zip_entry

log = get_logger(__name__)

# Suffix -> component type. Order doesn't matter since suffixes are
# mutually exclusive in practice (a class name ends with at most one
# of these).
_COMPONENT_TYPE_SUFFIXES: list[tuple[str, str]] = [
    ("Activity", "activity"),
    ("Service", "service"),
    ("Receiver", "receiver"),
    ("Provider", "provider"),
]

# Fully-qualified (or relative, leading-dot) Java/Kotlin class name (including $ inner classes).
_CLASS_NAME_RE = re.compile(
    r"^\.?[a-zA-Z_$][a-zA-Z0-9_$]*(\.[a-zA-Z_$][a-zA-Z0-9_$]*)+$"
)


@dataclass
class RescanPlan:
    dex_targets: list[str] = field(default_factory=list)
    nop_count: int = 0
    components: list[dict] = field(default_factory=list)


@dataclass
class RescanResult:
    success: bool = False
    rounds: int = 0
    methods_recovered: int = 0
    methods_still_nop: int = 0
    new_dex_files: list[Path] = field(default_factory=list)
    error: str | None = None


class ComponentExtractor:
    """Classifies Android component class names (Activity / Service /
    Receiver / Provider) by suffix, and can pull candidate names out of
    an APK's AndroidManifest.xml."""

    def classify_components(self, strings: list[str]) -> list[dict]:
        """Classify a flat list of (possibly noisy) strings into app
        components. Non-class-name strings and unrecognized suffixes
        are dropped. Duplicates are collapsed."""
        seen: set[str] = set()
        components: list[dict] = []

        for raw in strings:
            name = (raw or "").strip()
            if not name or name in seen:
                continue
            if not _CLASS_NAME_RE.match(name):
                continue

            comp_type = self._classify_one(name)
            if comp_type is None:
                continue

            seen.add(name)
            components.append({"name": name, "type": comp_type})

        return components

    def _classify_one(self, name: str) -> str | None:
        for suffix, comp_type in _COMPONENT_TYPE_SUFFIXES:
            if name.endswith(suffix):
                return comp_type
        return None

    def extract_manifest_strings(self, apk_path: Path) -> list[str]:
        """Best-effort extraction of component class names from an APK.

        Prefers androguard (which parses AndroidManifest.xml properly
        and returns exactly the declared activities/services/receivers/
        providers). Falls back to a raw scan of the binary XML string
        pool when androguard isn't installed or fails to parse.
        """
        names = self._extract_via_androguard(apk_path)
        if names:
            return names
        return self._extract_manifest_strings_fallback(apk_path)

    def _extract_via_androguard(self, apk_path: Path) -> list[str]:
        from unpack.utils.apk import _is_manifest_zip_safe

        if not _is_manifest_zip_safe(apk_path):
            return []
        try:
            silence_androguard_logs()
            from androguard.core.apk import APK
        except ImportError:
            return []

        try:
            a = APK(str(apk_path))
        except Exception as exc:
            log.debug("androguard APK parse failed for %s: %s", apk_path, exc)
            return []

        names: list[str] = []
        for getter in ("get_activities", "get_services", "get_receivers", "get_providers"):
            try:
                names.extend(getattr(a, getter)())
            except Exception as exc:
                log.debug("androguard %s failed for %s: %s", getter, apk_path, exc)
                continue
        return names

    def _extract_manifest_strings_fallback(self, apk_path: Path) -> list[str]:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                data = safe_read_zip_entry(
                    zf,
                    "AndroidManifest.xml",
                    max_uncompressed_bytes=16 * 1024 * 1024,
                )
        except (KeyError, zipfile.BadZipFile, ZipSafetyError, FileNotFoundError, OSError):
            return []

        from unpack.utils.apk import _parse_string_pool

        return _parse_string_pool(data)


class RescanPlanner:
    """Reads a previous dump's report.json and decides which DEX files
    are worth re-scanning (those with NOP-only methods)."""

    def plan(self, report_path: Path) -> RescanPlan:
        plan = RescanPlan()

        if not report_path.exists():
            return plan

        try:
            data = json.loads(report_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError, UnicodeDecodeError):
            return plan

        for entry in data.get("per_dex", []):
            nop = entry.get("nop_methods", 0) or 0
            if nop <= 0:
                continue
            file_name = entry.get("file")
            if file_name:
                plan.dex_targets.append(file_name)
            plan.nop_count += nop

        return plan


class IncrementalRescanner:
    """Triggers app components via `am` to force class/method loading
    (and thus packer decryption), then re-scans the still-running
    process's memory for newly-decrypted DEX -- without force-stopping
    or relaunching the app, which would discard any progress."""

    def __init__(
        self,
        rounds: int = 3,
        trigger_delay: float = 1.0,
        settle_delay: float = 2.0,
    ):
        self._rounds = rounds
        self._trigger_delay = trigger_delay
        self._settle_delay = settle_delay

    def rescan(
        self,
        serial: str,
        package_name: str,
        plan: RescanPlan,
        output_dir: Path,
    ) -> RescanResult:
        result = RescanResult()

        if not plan.components:
            result.error = "no components to trigger"
            return result

        try:
            # package_name originates from untrusted APK metadata and is
            # interpolated into `am start/startservice/broadcast -n ...`
            # and `pidof ...` shell commands below -- validate up front so
            # neither helper ever builds a command from an unsafe value.
            validate_package_name(package_name)

            from unpack.core.reporter import Reporter

            reporter = Reporter()
            baseline_nop = plan.nop_count
            result.methods_still_nop = baseline_nop

            # Seed with hashes of whatever is already in output_dir (the
            # original dump) so round 0 only reports genuinely new content,
            # not the DEX we already have on disk.
            seen_hashes = self._hash_existing_dex(output_dir)

            for round_num in range(self._rounds):
                for component in plan.components:
                    self._trigger_component(serial, package_name, component)
                    time.sleep(self._trigger_delay)

                result.rounds += 1
                time.sleep(self._settle_delay)

                new_files = self._rescan_pid_memory(
                    serial, package_name, output_dir, round_num, seen_hashes,
                )
                result.new_dex_files.extend(new_files)

                report = reporter.evaluate(output_dir)
                if report.nop_methods < result.methods_still_nop:
                    result.methods_still_nop = report.nop_methods
                if report.nop_methods <= 0:
                    break

            result.methods_recovered = max(0, baseline_nop - result.methods_still_nop)
            result.success = result.methods_recovered > 0 or bool(result.new_dex_files)
            if not result.success and not result.error:
                result.error = (
                    f"no additional methods decrypted after triggering "
                    f"{len(plan.components)} component(s) over {result.rounds} round(s)"
                )
        except Exception as exc:
            result.error = str(exc)

        return result

    def _hash_existing_dex(self, output_dir: Path) -> set[str]:
        """SHA-1 of every *.dex already in output_dir (the prior dump),
        used to tell genuinely new memory content apart from regions that
        re-dump the same bytes we already captured."""
        hashes: set[str] = set()
        if not output_dir.exists():
            return hashes
        for p in output_dir.glob("*.dex"):
            try:
                hashes.add(hashlib.sha1(p.read_bytes()).hexdigest())
            except OSError:
                continue
        return hashes

    def _trigger_component(self, serial: str, package_name: str, component: dict):
        comp_type = component.get("type")
        name = component.get("name")
        if not name:
            return

        safe_target = shlex.quote(f"{package_name}/{name}")
        safe_uri = shlex.quote(f"content://{name}")

        try:
            if comp_type == "activity":
                adb_run(serial, "shell", "am", "start", "-n", safe_target, timeout=10)
            elif comp_type == "service":
                adb_run(serial, "shell", "am", "startservice", "-n", safe_target, timeout=10)
            elif comp_type == "receiver":
                adb_run(serial, "shell", "am", "broadcast", "-n", safe_target, timeout=10)
            elif comp_type == "provider":
                adb_run(serial, "shell", "content", "query", "--uri", safe_uri, timeout=10)
        except (
            subprocess.TimeoutExpired,
            subprocess.CalledProcessError,
            FileNotFoundError,
            OSError,
            ValueError,
        ) as exc:
            log.debug("Component trigger failed for %s (%s): %s", name, comp_type, exc)

    def _rescan_pid_memory(
        self,
        serial: str,
        package_name: str,
        output_dir: Path,
        round_num: int,
        seen_hashes: set[str],
    ) -> list[Path]:
        """Re-read the still-running process group's memory for DEX-shaped
        regions (including erased-magic DEX buffers) and write out only the
        ones we haven't already captured by content hash."""
        new_files: list[Path] = []

        try:
            pid_out = adb_shell(
                serial,
                f"pidof {shlex.quote(package_name)}",
                root=False,
                timeout=5,
            )
            pids: list[str] = []
            seen_pids: set[str] = set()
            for tok in pid_out.split():
                if tok.isdigit() and int(tok) > 0 and tok not in seen_pids:
                    seen_pids.add(tok)
                    pids.append(validate_pid(tok))
            if not pids:
                return new_files
        except (
            subprocess.CalledProcessError,
            subprocess.TimeoutExpired,
            IndexError,
            ValueError,
            OSError,
        ) as exc:
            log.debug("Failed to resolve PID for %s: %s", package_name, exc)
            return new_files

        output_dir.mkdir(parents=True, exist_ok=True)
        idx = 0

        for pid in pids:
            try:
                maps_text = adb_shell(serial, f"cat /proc/{pid}/maps", root=True, timeout=10)
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
                log.debug("Failed reading /proc/%s/maps: %s", pid, exc)
                continue

            for region in parse_dex_map_regions(maps_text):
                data = self._read_region(
                    serial, pid, region.start, min(region.size, 50 * 1024 * 1024)
                )
                if len(data) < 112:
                    continue
                if data[:4] not in (b"dex\n", b"cdex"):
                    restored = restore_erased_dex_magic(data)
                    if restored[:4] != b"dex\n":
                        continue
                    data = restored

                digest = hashlib.sha1(data).hexdigest()
                if digest in seen_hashes:
                    continue
                seen_hashes.add(digest)

                out_path = output_dir / f"rescan_r{round_num:02d}_{idx:03d}.dex"
                out_path.write_bytes(data)
                new_files.append(out_path)
                idx += 1

        return new_files

    def _read_region(self, serial: str, pid: str, addr: int, size: int) -> bytes:
        try:
            return read_proc_mem(serial, pid, addr, size, block_size=4096, timeout=30)
        except ValueError as exc:
            log.debug("_read_region rejected invalid pid %r: %s", pid, exc)
            return b""
