"""Runtime packer behavior fingerprinting.

Probes a live process via ADB (``/proc/pid/maps``, ``/proc/pid/status``,
``/proc/pid/task/*/comm``) or analyzes an offline ``/proc`` snapshot to build
a behavioral profile of a running app (ptrace self-protection, seccomp BPF
filters, watchdog/anti-tamper threads, RWX unpacker stubs, memfd/deleted DEX
regions, loaded protector SOs, custom linker namespaces).
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from typing import Any

from unpack.core.signatures import PACKER_SIGNATURES
from unpack.logging_config import get_logger
from unpack.utils.adb import adb_shell, validate_pid

log = get_logger(__name__)

# ---------------------------------------------------------------------------
# Thread classification
# ---------------------------------------------------------------------------

_BENIGN_THREAD_NAMES: frozenset[str] = frozenset(
    {
        "main",
        "Binder:main",
        "FinalizerDaemon",
        "FinalizerWatchdogDaemon",
        "ReferenceQueueDaemon",
        "HeapTaskDaemon",
        "Signal Catcher",
        "JDWP",
        "Jit thread pool",
        "perfetto_hprof_listener",
        "ADB-JDWP Connection Control Thread",
        "Profile Saver",
        "queued-work-looper",
        "ConnectivityThread",
        "RenderThread",
        "UnityMain",
        "UnityGfxDeviceW",
        "JavaBridge",
        "Chrome_IOThread",
        "Chrome_InProcGpuThread",
        "AudioTrack",
    }
)

_BENIGN_THREAD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^Binder:\d+(_\d+)?$"),
    re.compile(r"^Binder:interceptor$"),
    re.compile(r"^RenderThread$"),
    re.compile(r"^hwuiTask\d*$"),
    re.compile(r"^DartWorker$"),
    re.compile(r"^\d+\.(ui|raster|io)$"),
    re.compile(r"^OkHttp\s.*$"),
    re.compile(r"^mqt_(js|native_modules)$"),
    re.compile(r"^hermes-.*$"),
    re.compile(r"^(Mali|Adreno|Gralloc).*$", re.IGNORECASE),
)

_SUSPICIOUS_THREAD_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^pool-\d+-thread-\d+$"),
    re.compile(r"^Thread-\d+$"),
    re.compile(r"^timer-\d+$"),
    re.compile(r".*watchdog.*", re.IGNORECASE),
    re.compile(r".*monitor.*", re.IGNORECASE),
    re.compile(r".*checker.*", re.IGNORECASE),
    re.compile(r".*(seccomp|ptrace|antidebug|anti[-_]?frida|tamper).*", re.IGNORECASE),
    re.compile(r".*(jiagu|bangcle|secshell|dexprotector|promon|pairip|liapp|covault).*", re.IGNORECASE),
)

_DALVIK_ANON_MARKER = "[anon:dalvik-"
_MAPS_LINE_RE = re.compile(
    r"^[0-9a-fA-F]+-[0-9a-fA-F]+\s+([r-][w-][x-][ps])\s+[0-9a-fA-F]+\s+\S+\s+\d+\s*(.*)$"
)

_KNOWN_PROTECTOR_SOS: frozenset[str] = frozenset(
    so_name for sig in PACKER_SIGNATURES.values() for so_name in sig.so_files
)
_KNOWN_PROTECTOR_SO_REGEXES: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pat) for sig in PACKER_SIGNATURES.values() for pat in sig.so_regexes
)


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------


@dataclass
class FingerprintResult:
    dalvik_anon_regions: int = 0
    watchdog_threads: list[str] = field(default_factory=list)
    has_ptrace_protection: bool = False
    custom_linker_ns: bool = False
    thread_count: int = 0
    # Additive commercial runtime indicators
    seccomp_mode: int = 0
    tracer_pid: int = 0
    rwx_anonymous_regions: int = 0
    memfd_dex_regions: int = 0
    matched_protector_libs: list[str] = field(default_factory=list)
    recommended_bypass: list[str] = field(default_factory=list)

    @property
    def risk_score(self) -> float:
        score = 0.0
        if self.dalvik_anon_regions > 10:
            score += 0.2
        if self.watchdog_threads:
            score += min(0.3, len(self.watchdog_threads) * 0.1)
        if self.has_ptrace_protection:
            score += 0.2
        if self.custom_linker_ns:
            score += 0.15
        if self.thread_count > 30:
            score += 0.15
        if self.seccomp_mode == 2:
            score += 0.2
        if self.rwx_anonymous_regions > 0:
            score += 0.15
        if self.memfd_dex_regions > 0:
            score += 0.1
        if self.matched_protector_libs:
            score += 0.25
        return min(score, 1.0)

    def to_dict(self) -> dict[str, Any]:
        return {
            "dalvik_anon_regions": self.dalvik_anon_regions,
            "watchdog_threads": self.watchdog_threads,
            "has_ptrace_protection": self.has_ptrace_protection,
            "custom_linker_ns": self.custom_linker_ns,
            "thread_count": self.thread_count,
            "seccomp_mode": self.seccomp_mode,
            "tracer_pid": self.tracer_pid,
            "rwx_anonymous_regions": self.rwx_anonymous_regions,
            "memfd_dex_regions": self.memfd_dex_regions,
            "matched_protector_libs": list(self.matched_protector_libs),
            "recommended_bypass": list(self.recommended_bypass),
            "risk_score": round(self.risk_score, 3),
        }


# ---------------------------------------------------------------------------
# PackerFingerprint
# ---------------------------------------------------------------------------


class PackerFingerprint:
    """Probes a live process over ADB or inspects a `/proc` snapshot."""

    def probe(self, serial: str, pid: str) -> FingerprintResult:
        safe_pid = validate_pid(pid)
        maps_text = self._safe_shell(serial, f"cat /proc/{safe_pid}/maps", root=True)
        status_text = self._safe_shell(serial, f"cat /proc/{safe_pid}/status", root=True)
        comms = self._read_thread_comms(serial, safe_pid)
        return self.analyze_snapshot(maps_text=maps_text, status_text=status_text, comms=comms)

    def analyze_snapshot(
        self,
        maps_text: str = "",
        status_text: str = "",
        comms: list[str] | None = None,
    ) -> FingerprintResult:
        """Build a :class:`FingerprintResult` from captured `/proc/<pid>` text."""
        thread_list = list(comms or [])
        tracer_pid = self._extract_tracer_pid(status_text)
        seccomp_mode = self._extract_seccomp_mode(status_text)
        rwx_cnt, memfd_cnt, prot_libs = self._scan_maps_anomalies(maps_text)
        watchdogs = self._find_watchdog_threads(thread_list)
        custom_ns = self._has_custom_linker_ns(maps_text)

        result = FingerprintResult(
            dalvik_anon_regions=self._count_dalvik_anon(maps_text),
            watchdog_threads=watchdogs,
            has_ptrace_protection=tracer_pid > 0,
            custom_linker_ns=custom_ns,
            thread_count=len(thread_list),
            seccomp_mode=seccomp_mode,
            tracer_pid=tracer_pid,
            rwx_anonymous_regions=rwx_cnt,
            memfd_dex_regions=memfd_cnt,
            matched_protector_libs=prot_libs,
        )
        result.recommended_bypass = self._synthesize_bypass_advice(result)
        return result

    # -- probing helpers ----------------------------------------------------

    def _safe_shell(self, serial: str, cmd: str, root: bool = True) -> str:
        try:
            return adb_shell(serial, cmd, root=root)
        except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired) as exc:
            log.debug("PackerFingerprint adb_shell failed (%s): %s", cmd, exc)
            return ""

    def _read_thread_comms(self, serial: str, pid: str) -> list[str]:
        safe_pid = validate_pid(pid)
        out = self._safe_shell(
            serial, f'for f in /proc/{safe_pid}/task/*/comm; do cat "$f"; done', root=True
        )
        if not out:
            return []
        return [line.strip() for line in out.splitlines() if line.strip()]

    # -- parsing helpers ------------------------------------------------------

    def _count_dalvik_anon(self, maps_text: str) -> int:
        return sum(1 for line in maps_text.splitlines() if _DALVIK_ANON_MARKER in line)

    def _extract_tracer_pid(self, status_text: str) -> int:
        match = re.search(r"TracerPid:\s*(\d+)", status_text)
        return int(match.group(1)) if match else 0

    def _has_ptrace(self, status_text: str) -> bool:
        return self._extract_tracer_pid(status_text) > 0

    def _extract_seccomp_mode(self, status_text: str) -> int:
        match = re.search(r"Seccomp:\s*(\d+)", status_text)
        return int(match.group(1)) if match else 0

    def _has_custom_linker_ns(self, maps_text: str) -> bool:
        """Heuristic: a non-system linker/loader mapped outside the usual
        system library paths suggests a custom linker namespace used to
        hide/relocate native libraries at runtime."""
        for line in maps_text.splitlines():
            if "linker" not in line and "/apex/com.android.runtime" not in line:
                continue
            if "/system/" in line or "/apex/com.android.runtime" in line:
                continue
            if ".so" in line or "linker" in line:
                return True
        return False

    def _scan_maps_anomalies(self, maps_text: str) -> tuple[int, int, list[str]]:
        rwx_anon = 0
        memfd_dex = 0
        protector_libs: set[str] = set()

        for raw_line in maps_text.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            m = _MAPS_LINE_RE.match(line)
            if not m:
                continue
            perms, pathname = m.group(1), m.group(2).strip()
            if perms == "rwxp" and (not pathname or pathname.startswith("[anon:")):
                rwx_anon += 1
            if (
                pathname.startswith("/memfd:")
                or "[anon:dalvik-classes" in pathname
                or (pathname.endswith("(deleted)") and any(ext in pathname for ext in (".dex", ".jar", ".apk", ".so")))
            ):
                memfd_dex += 1
            if ".so" in pathname:
                clean_path = pathname.replace("(deleted)", "").strip()
                base = clean_path.rsplit("/", 1)[-1]
                if base in _KNOWN_PROTECTOR_SOS or any(rx.match(base) for rx in _KNOWN_PROTECTOR_SO_REGEXES):
                    protector_libs.add(base)

        return rwx_anon, memfd_dex, sorted(protector_libs)

    def _find_watchdog_threads(self, comms: list[str]) -> list[str]:
        flagged: list[str] = []
        for name in comms:
            if name in _BENIGN_THREAD_NAMES:
                continue
            if any(p.match(name) for p in _BENIGN_THREAD_PATTERNS):
                continue
            if any(p.match(name) for p in _SUSPICIOUS_THREAD_PATTERNS):
                flagged.append(name)
        return flagged

    @staticmethod
    def _synthesize_bypass_advice(res: FingerprintResult) -> list[str]:
        advice: list[str] = []
        if res.has_ptrace_protection:
            advice.append(
                f"Active ptrace self-attach detected (TracerPid={res.tracer_pid}); avoid ptrace-based attach — use zero-injection `unpack dump -e memory` or `ebpf`."
            )
        if res.seccomp_mode == 2:
            advice.append(
                "Seccomp BPF syscall filter active (Seccomp=2); use Frida spawn mode with early seccomp guard or out-of-process `/proc/<pid>/mem` engine."
            )
        if res.rwx_anonymous_regions > 0:
            advice.append(
                f"Detected {res.rwx_anonymous_regions} anonymous RWX memory region(s) consistent with dynamic native shellcode/VMP unpacking stubs."
            )
        if res.memfd_dex_regions > 0:
            advice.append(
                f"Detected {res.memfd_dex_regions} in-memory/deleted DEX or SO mapping(s); scan anonymous regions for erased-magic DEX headers."
            )
        if res.matched_protector_libs:
            advice.append(
                f"Protector shared libraries mapped in process: {', '.join(res.matched_protector_libs)}."
            )
        return advice
