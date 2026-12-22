from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass, field

from unpack.logging_config import get_logger
from unpack.utils.adb import adb_shell, parse_dex_map_regions, validate_pid

log = get_logger(__name__)


@dataclass
class WaitResult:
    waited_seconds: float
    reason: str  # "threads_stable" | "logcat_ready" | "max_wait" | "process_died"
    thread_counts: list[int] = field(default_factory=list)
    dex_region_counts: list[int] = field(default_factory=list)


_PACKER_DONE_KEYWORDS = [
    "decrypt finish",
    "unshell",
    "load dex success",
    "jiagu init done",
    "dexhelper init",
    "secneo init",
    "bangcle init",
    "legu unpack",
    "fully drawn",
]


class SmartWaiter:
    def __init__(
        self,
        poll_interval: float = 1.0,
        stable_rounds: int = 3,
        max_wait: float = 30.0,
        min_wait: float = 3.0,
        *,
        jitter_tolerance: int = 1,
        check_dex_maps: bool = False,
    ):
        self._poll_interval = poll_interval
        self._stable_rounds = max(1, stable_rounds)
        self._max_wait = max_wait
        self._min_wait = min_wait
        self._jitter_tolerance = max(0, jitter_tolerance)
        self._check_dex_maps = check_dex_maps

    def _is_thread_plateau(self, thread_counts: list[int], stable_count: int) -> bool:
        if stable_count >= self._stable_rounds:
            return True
        window_len = max(4, self._stable_rounds + 1)
        if self._jitter_tolerance <= 0 or len(thread_counts) < window_len:
            return False
        window = thread_counts[-window_len:]
        # Require bounded oscillation around a stationary baseline (zero net drift)
        # so monotonic ramps like [1, 2, 3, 4] never trigger false stabilization.
        return (max(window) - min(window) <= self._jitter_tolerance) and (window[-1] == window[0])

    def wait(self, serial: str, pid: str) -> WaitResult:
        safe_pid = validate_pid(pid)
        t0 = time.monotonic()
        thread_counts: list[int] = []
        dex_region_counts: list[int] = []
        stable_count = 0
        last_count = -1

        while True:
            elapsed = time.monotonic() - t0

            if elapsed >= self._max_wait:
                return WaitResult(
                    waited_seconds=elapsed,
                    reason="max_wait",
                    thread_counts=thread_counts,
                    dex_region_counts=dex_region_counts,
                )

            count = self._get_thread_count(serial, safe_pid)
            if count is None:
                return WaitResult(
                    waited_seconds=elapsed,
                    reason="process_died",
                    thread_counts=thread_counts,
                    dex_region_counts=dex_region_counts,
                )

            thread_counts.append(count)

            if count == last_count:
                stable_count += 1
            else:
                stable_count = 1
                last_count = count

            maps_settled = True
            if self._check_dex_maps:
                dex_regions = self._get_dex_region_count(serial, safe_pid)
                if dex_regions is not None:
                    dex_region_counts.append(dex_regions)
                    if len(dex_region_counts) >= 2 and dex_region_counts[-1] != dex_region_counts[-2]:
                        maps_settled = False

            if (
                self._is_thread_plateau(thread_counts, stable_count)
                and maps_settled
                and elapsed >= self._min_wait
            ):
                return WaitResult(
                    waited_seconds=elapsed,
                    reason="threads_stable",
                    thread_counts=thread_counts,
                    dex_region_counts=dex_region_counts,
                )

            if elapsed >= self._min_wait and self._check_logcat_ready(serial, safe_pid):
                return WaitResult(
                    waited_seconds=elapsed,
                    reason="logcat_ready",
                    thread_counts=thread_counts,
                    dex_region_counts=dex_region_counts,
                )

            time.sleep(self._poll_interval)

    def _get_thread_count(self, serial: str, pid: str) -> int | None:
        safe_pid = validate_pid(pid)
        probe_cmd = (
            f"awk '/^Threads:/{{print $2; exit}}' /proc/{safe_pid}/status 2>/dev/null "
            f"|| ls /proc/{safe_pid}/task 2>/dev/null | wc -l"
        )
        # On Android 10-15 with hidepid=2, unrooted shell (uid=2000) cannot read
        # third-party /proc/<pid>/status or /proc/<pid>/task and receives 0/empty;
        # fall back to root before concluding the process died.
        for use_root in (False, True):
            try:
                out = adb_shell(
                    serial,
                    probe_cmd,
                    timeout=5,
                    root=use_root,
                ).strip()
                first_tok = out.splitlines()[0].strip() if out else ""
                if first_tok.isdigit():
                    count = int(first_tok)
                    if count > 0:
                        return count
            except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, OSError) as exc:
                log.debug(
                    "SmartWaiter thread count probe (root=%s) failed for pid=%s: %s",
                    use_root,
                    pid,
                    exc,
                )
        return None

    def _get_dex_region_count(self, serial: str, pid: str) -> int | None:
        try:
            safe_pid = validate_pid(pid)
            maps_out = adb_shell(
                serial,
                f"cat /proc/{safe_pid}/maps 2>/dev/null",
                timeout=5,
                root=True,
            )
            if not maps_out:
                return None
            return len(parse_dex_map_regions(maps_out))
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, OSError) as exc:
            log.debug("SmartWaiter maps probe failed for pid=%s: %s", pid, exc)
            return None

    def _check_logcat_ready(self, serial: str, pid: str) -> bool:
        try:
            safe_pid = validate_pid(pid)
            out = adb_shell(
                serial,
                f"logcat -d --pid={safe_pid} -t 60 2>/dev/null",
                timeout=5,
                root=False,
            )
            lower = out.lower()
            for kw in _PACKER_DONE_KEYWORDS:
                if kw in lower:
                    return True
            if "displayed" in lower:
                return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, ValueError, OSError) as exc:
            log.debug("SmartWaiter logcat probe failed for pid=%s: %s", pid, exc)
        return False

