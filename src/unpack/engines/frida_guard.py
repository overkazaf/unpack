"""Fail-closed Frida spawn & attach process-group guard.

Prevents early self-directed and sibling-process fatal signals (e.g. SCYD raw
``SVC`` ``SIGKILL``/``SIGABRT`` bursts, ``SIGSEGV`` handler resets, and ``BRK``
fallbacks) from terminating the target before Frida instrumentation is active:

* **Spawn mode**: enables Frida spawn gating before launching the package,
  verifies Stage-1 ``seccomp(SECCOMP_FILTER_FLAG_TSYNC)`` thread-group coverage
  and Stage-2 extraction hook readiness before resuming any package process,
  handles uncertain/late Android launches safely, and enforces a pre-watchdog
  cutoff so Frida's 8-second spawn-gating watchdog can never resume an
  unprotected target.
* **Attach mode**: enables spawn gating *before* ``/proc`` discovery, snapshots
  and ``SIGSTOP``s the existing package process group (tracking ``owned_stops``
  separately from pre-stopped processes), validates ``(pid, uid, starttime,
  cmdline)`` identity across stop/attach/resume boundaries, protects the entire
  group before sending ``SIGCONT`` to ``owned_stops``, and falls back cleanly to
  guarded spawn (after ``am force-stop``) on any incomplete protection path.
"""

from __future__ import annotations

import contextlib
import json
import shlex
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from unpack.engines.frida_scripts import load_seccomp_guard_script
from unpack.logging_config import get_logger
from unpack.utils.adb import adb_shell, validate_pid
from unpack.utils.apk import validate_component_name, validate_package_name

log = get_logger(__name__)

FridaMode = Literal["spawn", "attach"]
MessageCallback = Callable[[dict[str, Any], bytes | None], None]

_ALLOWED_SIGNALS = frozenset({"STOP", "CONT", "KILL", "TERM", "0"})

# Frida 17.16+ enforces an internal 8-second spawn-gating watchdog that
# disables spawn gating and resumes pending processes on expiry. Keep our
# protection cutoff strictly below 8.0s so failed targets are terminated
# fail-closed before the watchdog can release them.
FRIDA_SPAWN_WATCHDOG_SECONDS = 8.0
WATCHDOG_SAFETY_MARGIN_SECONDS = 1.5
DEFAULT_PRIMARY_DEADLINE_SECONDS = FRIDA_SPAWN_WATCHDOG_SECONDS - WATCHDOG_SAFETY_MARGIN_SECONDS
DEFAULT_CHILD_DEADLINE_SECONDS = 4.5
DEFAULT_SPAWN_ARRIVAL_TIMEOUT_SECONDS = 12.0
DEFAULT_LATE_SPAWN_GRACE_SECONDS = 4.0


class FridaProtectionError(RuntimeError):
    """Raised when pre-resume protection fails closed."""


class _AttachRecoverableError(RuntimeError):
    """Internal error signaling that attach aborted safely without resuming targets."""


def is_primary_package_process(package_name: str, identifier: str | None) -> bool:
    """Return True iff ``identifier`` is the package's exact main process."""
    return bool(identifier) and identifier == package_name


def is_package_group_process(package_name: str, identifier: str | None) -> bool:
    """Return True iff ``identifier`` belongs to ``package_name`` or ``package_name:*``."""
    if not identifier:
        return False
    return identifier == package_name or identifier.startswith(f"{package_name}:")


def parse_proc_stat(stat_line: str) -> tuple[int, str, int] | None:
    """Parse ``(pid, state, starttime)`` from ``/proc/<pid>/stat``.

    Uses the last ``)`` delimiter of ``(comm)`` so process names containing
    whitespace, colons, or parentheses never shift field indices.
    """
    text = stat_line.strip()
    if not text:
        return None
    lparen = text.find("(")
    rparen = text.rfind(")")
    if lparen <= 0 or rparen <= lparen or rparen + 2 >= len(text):
        return None
    pid_raw = text[:lparen].strip()
    after = text[rparen + 2 :].split()
    # Field 3 is after[0] (state); field 22 is after[19] (starttime).
    if not pid_raw.isdigit() or len(after) <= 19:
        return None
    try:
        pid = int(pid_raw)
        state = after[0]
        starttime = int(after[19])
    except ValueError:
        return None
    if pid <= 0 or starttime < 0:
        return None
    return pid, state, starttime


def parse_proc_uid(status_text: str) -> int | None:
    """Extract real UID from ``/proc/<pid>/status``."""
    for line in status_text.splitlines():
        if line.startswith("Uid:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1])
    return None


def parse_proc_seccomp_modes(task_status_blob: str) -> list[tuple[int, int]]:
    """Parse ``(tid, seccomp_mode)`` pairs from structured task status output."""
    modes: list[tuple[int, int]] = []
    current_tid: int | None = None
    current_seccomp: int | None = None
    for raw in task_status_blob.splitlines():
        line = raw.strip()
        if line.startswith("===TID:"):
            if current_tid is not None and current_seccomp is not None:
                modes.append((current_tid, current_seccomp))
            tid_part = line.removeprefix("===TID:").removesuffix("===").strip()
            current_tid = int(tid_part) if tid_part.isdigit() else None
            current_seccomp = None
        elif line.startswith("Seccomp:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                current_seccomp = int(parts[1])
    if current_tid is not None and current_seccomp is not None:
        modes.append((current_tid, current_seccomp))
    return modes


@dataclass(frozen=True)
class ProcessIdentity:
    """Immutable kernel identity snapshot of a target Linux process."""

    pid: int
    cmdline: str
    uid: int | None = None
    starttime: int | None = None
    state: str = ""

    def matches(self, other: ProcessIdentity) -> bool:
        """Verify ``other`` refers to the exact same process incarnation."""
        if self.pid != other.pid or self.cmdline != other.cmdline:
            return False
        if other.state == "Z":
            return False
        if self.uid is not None and other.uid is not None and self.uid != other.uid:
            return False
        return not (
            self.starttime is not None
            and other.starttime is not None
            and self.starttime != other.starttime
        )


class AdbProcessController:
    """Root-aware ADB process discovery, identity validation, and signal helper."""

    def __init__(self, serial: str):
        self.serial = serial
        self._root_mode: Literal["adbd", "su", "none"] | None = None

    def _detect_privilege(self) -> Literal["adbd", "su", "none"]:
        if self._root_mode is not None:
            return self._root_mode
        with contextlib.suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            out = adb_shell(self.serial, "id", root=False, timeout=5)
            if "uid=0" in out:
                self._root_mode = "adbd"
                return self._root_mode
        with contextlib.suppress(subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            out = adb_shell(self.serial, "id", root=True, timeout=5)
            if "uid=0" in out:
                self._root_mode = "su"
                return self._root_mode
        self._root_mode = "none"
        return self._root_mode

    def _run_priv(self, cmd: str, timeout: int = 10) -> str:
        priv = self._detect_privilege()
        return adb_shell(self.serial, cmd, timeout=timeout, root=(priv == "su"))

    def force_stop(self, package_name: str, timeout: int = 8) -> bool:
        validate_package_name(package_name)
        safe_pkg = shlex.quote(package_name)
        try:
            adb_shell(self.serial, f"am force-stop {safe_pkg}", root=False, timeout=timeout)
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            log.debug("am force-stop failed for %s: %s", package_name, exc)
            return False

    def launch_package(self, package_name: str, timeout: int = 10) -> None:
        """Ask Android ActivityManager to cold-start ``package_name``."""
        validate_package_name(package_name)
        safe_pkg = shlex.quote(package_name)
        out = adb_shell(
            self.serial,
            f"monkey -p {safe_pkg} -c android.intent.category.LAUNCHER 1",
            root=False,
            timeout=timeout,
        )
        if "No activities found to run" in out:
            # Resolve explicit main/default activity if LAUNCHER monkey category is absent
            resolved = adb_shell(
                self.serial,
                f"cmd package resolve-activity --brief {safe_pkg} | tail -n 1",
                root=False,
                timeout=timeout,
            ).strip()
            safe_comp = ""
            if "/" in resolved and not resolved.startswith("No activity"):
                with contextlib.suppress(ValueError):
                    candidate = validate_component_name(resolved, allow_relative=True)
                    if candidate.startswith(f"{package_name}/"):
                        safe_comp = candidate
            if safe_comp:
                adb_shell(
                    self.serial,
                    f"am start -n {shlex.quote(safe_comp)}",
                    root=False,
                    timeout=timeout,
                )
            else:
                raise FridaProtectionError(
                    f"Android could not resolve a launchable activity for {package_name}"
                )

    def read_process_identity(self, pid: int | str) -> ProcessIdentity | None:
        safe_pid = validate_pid(pid)
        probe = (
            f"if [ -r /proc/{safe_pid}/stat ]; then "
            f"cat /proc/{safe_pid}/cmdline | tr '\\000' '\\n' | head -n 1; "
            f"echo '===STAT==='; cat /proc/{safe_pid}/stat; "
            f"echo '===UID==='; grep '^Uid:' /proc/{safe_pid}/status 2>/dev/null || true; "
            f"fi"
        )
        try:
            out = self._run_priv(probe, timeout=6)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            return None
        if "===STAT===" not in out:
            return None
        cmd_part, rest = out.split("===STAT===", 1)
        stat_part, _, uid_part = rest.partition("===UID===")
        cmdline = cmd_part.strip()
        parsed_stat = parse_proc_stat(stat_part.strip())
        if not cmdline or parsed_stat is None:
            return None
        parsed_pid, state, starttime = parsed_stat
        uid = parse_proc_uid(uid_part)
        return ProcessIdentity(
            pid=parsed_pid,
            cmdline=cmdline,
            uid=uid,
            starttime=starttime,
            state=state,
        )

    def verify_pid_identity(self, expected: ProcessIdentity) -> bool:
        current = self.read_process_identity(expected.pid)
        if current is None:
            return False
        return expected.matches(current)

    def discover_package_processes(self, package_name: str) -> list[ProcessIdentity]:
        """Snapshot all live processes belonging to ``package_name`` or ``package_name:*``."""
        validate_package_name(package_name)
        safe_pkg = shlex.quote(package_name)
        script = (
            "for d in /proc/[0-9]*; do "
            "  [ -r \"$d/cmdline\" ] || continue; "
            "  cmd=$(tr '\\000' '\\n' < \"$d/cmdline\" 2>/dev/null | head -n 1); "
            f"  case \"$cmd\" in {safe_pkg}|{safe_pkg}:*) "
            "    st=$(cat \"$d/stat\" 2>/dev/null || true); "
            "    uid=$(grep '^Uid:' \"$d/status\" 2>/dev/null || true); "
            "    printf '===PROC===\\n%s\\n===STAT===\\n%s\\n===UID===\\n%s\\n' \"$cmd\" \"$st\" \"$uid\"; "
            "  ;; esac; "
            "done"
        )
        try:
            out = self._run_priv(script, timeout=10)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            log.debug("discover_package_processes failed for %s: %s", package_name, exc)
            return []

        results: list[ProcessIdentity] = []
        for chunk in out.split("===PROC==="):
            body = chunk.strip()
            if not body or "===STAT===" not in body:
                continue
            cmd_part, rest = body.split("===STAT===", 1)
            stat_part, _, uid_part = rest.partition("===UID===")
            cmdline = cmd_part.strip()
            if not is_package_group_process(package_name, cmdline):
                continue
            parsed_stat = parse_proc_stat(stat_part.strip())
            if parsed_stat is None:
                continue
            pid, state, starttime = parsed_stat
            if state == "Z":
                continue
            uid = parse_proc_uid(uid_part)
            results.append(
                ProcessIdentity(
                    pid=pid,
                    cmdline=cmdline,
                    uid=uid,
                    starttime=starttime,
                    state=state,
                )
            )
        return results

    def send_signal_verified(self, target: ProcessIdentity, sig: str) -> bool:
        """Send ``sig`` (e.g. ``STOP``, ``CONT``, ``KILL``) iff ``target`` identity still holds."""
        sig_clean = str(sig).strip().upper()
        if sig_clean not in _ALLOWED_SIGNALS:
            raise ValueError(f"Unsupported signal: {sig!r}")
        if not self.verify_pid_identity(target):
            return False
        safe_pid = validate_pid(target.pid)
        safe_sig = shlex.quote(sig_clean)
        try:
            self._run_priv(f"kill -{safe_sig} {safe_pid}", timeout=5)
            return True
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
            log.debug("kill -%s %s failed: %s", sig_clean, safe_pid, exc)
            return False

    def wait_until_stopped(self, target: ProcessIdentity, timeout_s: float = 0.5) -> bool:
        """Confirm ``target`` has transitioned into kernel stopped state (``T``/``t``) with same identity."""
        deadline = time.monotonic() + max(0.05, timeout_s)
        while True:
            current = self.read_process_identity(target.pid)
            if current is None or not target.matches(current):
                return False
            if current.state in ("T", "t"):
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.02)

    def verify_thread_group_seccomp(self, pid: int) -> tuple[bool, str | None]:
        """Verify every thread in ``/proc/<pid>/task`` has ``Seccomp: 2`` (filter mode).

        If ``/proc/<pid>/task`` cannot be read due to unrooted ADB permissions,
        returns ``(True, None)`` and relies on kernel ``SECCOMP_FILTER_FLAG_TSYNC``
        return-code verification. If readable and any thread is not in mode 2,
        returns ``(False, reason)``.
        """
        safe_pid = validate_pid(pid)
        cmd = (
            f"if [ -d /proc/{safe_pid}/task ]; then "
            f"for t in /proc/{safe_pid}/task/[0-9]*; do "
            f"  [ -r \"$t/status\" ] || continue; "
            f"  echo \"===TID:${{t##*/}}===\"; "
            f"  grep '^Seccomp:' \"$t/status\" 2>/dev/null || true; "
            f"done; fi"
        )
        try:
            out = self._run_priv(cmd, timeout=6)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
            return True, None
        modes = parse_proc_seccomp_modes(out)
        if not modes:
            return True, None
        unprotected = [tid for tid, mode in modes if mode != 2]
        if unprotected:
            return (
                False,
                f"threads lacking Seccomp filter mode 2 in pid {pid}: {unprotected}",
            )
        return True, None


@dataclass
class GuardedProcessRecord:
    pid: int
    identifier: str
    is_primary: bool
    session: Any
    seccomp_script: Any
    hook_script: Any
    protected_threads: int = 0
    identity: ProcessIdentity | None = None


@dataclass
class GuardedFridaHandle:
    """Active guarded Frida instrumentation session over a package process group."""

    package_name: str
    primary_pid: int
    mode_requested: FridaMode
    mode_used: Literal["spawn", "attach", "attach_fallback_spawn"]
    device: Any
    adb_controller: AdbProcessController | None = None
    processes: dict[int, GuardedProcessRecord] = field(default_factory=dict)
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    attach_fallback_reason: str | None = None
    _cleanup_fn: Callable[[bool], None] | None = None
    _closed: bool = False

    def write_diagnostics(self, output_dir: Path) -> Path | None:
        """Persist retained signal, sigaction, thread-creation, and guard telemetry."""
        if not self.diagnostics:
            return None
        output_dir.mkdir(parents=True, exist_ok=True)
        out_path = output_dir / "frida_diagnostics.jsonl"
        lines = [json.dumps(ev, ensure_ascii=False, default=str) for ev in self.diagnostics]
        out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return out_path

    def close(self, *, kill_processes: bool | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        should_kill = (
            kill_processes
            if kill_processes is not None
            else self.mode_used in ("spawn", "attach_fallback_spawn")
        )
        if self._cleanup_fn is not None:
            self._cleanup_fn(should_kill)


class FridaProcessGuard:
    """Coordinates fail-closed Stage-1 seccomp + Stage-2 Frida hook installation."""

    def __init__(
        self,
        *,
        primary_deadline_s: float = DEFAULT_PRIMARY_DEADLINE_SECONDS,
        child_deadline_s: float = DEFAULT_CHILD_DEADLINE_SECONDS,
        spawn_arrival_timeout_s: float = DEFAULT_SPAWN_ARRIVAL_TIMEOUT_SECONDS,
        late_spawn_grace_s: float = DEFAULT_LATE_SPAWN_GRACE_SECONDS,
        seccomp_script_src: str | None = None,
    ):
        if primary_deadline_s >= FRIDA_SPAWN_WATCHDOG_SECONDS:
            raise ValueError(
                f"primary_deadline_s ({primary_deadline_s}) must stay strictly below "
                f"Frida's {FRIDA_SPAWN_WATCHDOG_SECONDS}s spawn-gating watchdog"
            )
        self._primary_deadline_s = primary_deadline_s
        self._child_deadline_s = child_deadline_s
        self._spawn_arrival_timeout_s = spawn_arrival_timeout_s
        self._late_spawn_grace_s = late_spawn_grace_s
        self._seccomp_src = seccomp_script_src or load_seccomp_guard_script()

    def start(
        self,
        *,
        device: Any,
        package_name: str,
        stage2_script_src: str,
        on_message: MessageCallback,
        mode: FridaMode = "spawn",
        adb_controller: AdbProcessController | None = None,
        allow_spawn_fallback: bool = True,
    ) -> GuardedFridaHandle:
        """Start a guarded Frida session in ``spawn`` or ``attach`` mode."""
        validate_package_name(package_name)
        if mode not in ("spawn", "attach"):
            raise ValueError(f"Unsupported Frida mode: {mode!r} (expected 'spawn' or 'attach')")

        if mode == "attach":
            return self._start_attach_with_fallback(
                device=device,
                package_name=package_name,
                stage2_script_src=stage2_script_src,
                on_message=on_message,
                adb_controller=adb_controller,
                allow_spawn_fallback=allow_spawn_fallback,
            )

        return self._start_guarded_spawn(
            device=device,
            package_name=package_name,
            stage2_script_src=stage2_script_src,
            on_message=on_message,
            adb_controller=adb_controller,
            mode_requested="spawn",
            mode_used="spawn",
        )

    # ── Guarded Spawn Implementation ──────────────────────────────────────────

    def _start_guarded_spawn(
        self,
        *,
        device: Any,
        package_name: str,
        stage2_script_src: str,
        on_message: MessageCallback,
        adb_controller: AdbProcessController | None,
        mode_requested: FridaMode,
        mode_used: Literal["spawn", "attach_fallback_spawn"],
        prior_diagnostics: list[dict[str, Any]] | None = None,
        attach_fallback_reason: str | None = None,
    ) -> GuardedFridaHandle:
        state_lock = threading.Lock()
        diagnostics: list[dict[str, Any]] = list(prior_diagnostics or [])
        records: dict[int, GuardedProcessRecord] = {}
        handled_pids: set[int] = set()
        aborted_pids: set[int] = set()
        inflight_workers: set[int] = set()
        primary_ready_event = threading.Event()
        primary_pid_box: list[int] = []
        primary_error_box: list[BaseException] = []
        gating_enabled = False
        closed = False
        launch_uncertain = False

        def record_diag(action: str, **fields: Any) -> None:
            ev = {"category": "guard", "action": action, "ts_ms": int(time.time() * 1000), **fields}
            with state_lock:
                diagnostics.append(ev)

        def wrapped_on_message(message: dict[str, Any], data: bytes | None) -> None:
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict) and payload.get("type") == "diagnostic":
                    ev = payload.get("event")
                    if isinstance(ev, dict):
                        with state_lock:
                            diagnostics.append(ev)
                    return
                if isinstance(payload, dict) and payload.get("type") == "frida-hooks-ready":
                    return
            on_message(message, data)

        def terminate_fail_closed(pid: int, identity: ProcessIdentity | None, reason: str) -> None:
            with state_lock:
                aborted_pids.add(pid)
            record_diag("fail_closed_terminate", pid=pid, reason=reason)
            self._terminate_unprotected_process(
                device=device,
                adb_controller=adb_controller,
                package_name=package_name,
                pid=pid,
                identity=identity,
            )

        def handle_gated_target(
            pid: int,
            identifier: str,
            is_primary: bool,
            resume_via_device: bool = True,
        ) -> None:
            deadline_s = self._primary_deadline_s if is_primary else self._child_deadline_s
            timed_out = threading.Event()

            def on_deadline() -> None:
                timed_out.set()
                err = FridaProtectionError(
                    f"Pre-resume protection exceeded {deadline_s:.2f}s safety deadline "
                    f"for {identifier} (pid={pid}); terminated before Frida watchdog release"
                )
                if is_primary:
                    with state_lock:
                        if not primary_error_box:
                            primary_error_box.append(err)
                terminate_fail_closed(pid, identity, str(err))
                if is_primary:
                    primary_ready_event.set()

            identity = adb_controller.read_process_identity(pid) if adb_controller else None
            timer = threading.Timer(deadline_s, on_deadline)
            timer.daemon = True
            timer.start()
            try:
                if identity is not None and not is_package_group_process(package_name, identity.cmdline):
                    raise FridaProtectionError(
                        f"Spawned PID {pid} cmdline {identity.cmdline!r} does not match {package_name!r}"
                    )
                rec = self._protect_single_process(
                    device=device,
                    pid=pid,
                    identifier=identifier,
                    is_primary=is_primary,
                    stage2_script_src=stage2_script_src,
                    on_message=wrapped_on_message,
                    adb_controller=adb_controller,
                    deadline_monotonic=time.monotonic() + deadline_s,
                    aborted_check=lambda: timed_out.is_set() or pid in aborted_pids,
                    identity=identity,
                )
                timer.cancel()
                with state_lock:
                    if timed_out.is_set() or pid in aborted_pids or closed:
                        should_resume = False
                    else:
                        records[pid] = rec
                        if is_primary:
                            primary_pid_box.append(pid)
                        should_resume = True

                if not should_resume:
                    terminate_fail_closed(pid, identity, "aborted_before_resume")
                    return

                if resume_via_device:
                    device.resume(pid)
                    record_diag(
                        "resumed_protected_process",
                        pid=pid,
                        identifier=identifier,
                        is_primary=is_primary,
                        protected_threads=rec.protected_threads,
                    )
                if is_primary:
                    primary_ready_event.set()
            except BaseException as exc:
                timer.cancel()
                if is_primary:
                    with state_lock:
                        if not primary_error_box:
                            primary_error_box.append(exc)
                terminate_fail_closed(pid, identity, str(exc))
                if is_primary:
                    primary_ready_event.set()
            finally:
                with state_lock:
                    inflight_workers.discard(pid)

        def on_spawn_added(spawn: Any) -> None:
            pid = getattr(spawn, "pid", None)
            identifier = getattr(spawn, "identifier", None)
            if not isinstance(pid, int) or pid <= 0:
                return
            if not is_package_group_process(package_name, identifier):
                try:
                    device.resume(pid)
                except Exception as exc:
                    log.debug("Ignored resume failure on unrelated spawn pid=%s: %s", pid, exc)
                return

            with state_lock:
                if closed or pid in handled_pids:
                    return
                handled_pids.add(pid)
                inflight_workers.add(pid)

            is_primary = is_primary_package_process(package_name, identifier)
            worker = threading.Thread(
                target=handle_gated_target,
                args=(pid, str(identifier), is_primary, True),
                daemon=True,
            )
            worker.start()

        def on_child_added(child: Any) -> None:
            pid = getattr(child, "pid", None)
            identifier = getattr(child, "identifier", None) or f"{package_name}:child"
            if not isinstance(pid, int) or pid <= 0:
                return
            if not is_package_group_process(package_name, identifier):
                try:
                    device.resume(pid)
                except Exception as exc:
                    log.debug("Ignored resume failure on unrelated child pid=%s: %s", pid, exc)
                return
            with state_lock:
                if closed or pid in handled_pids:
                    return
                handled_pids.add(pid)
                inflight_workers.add(pid)
            worker = threading.Thread(
                target=handle_gated_target,
                args=(pid, str(identifier), False, True),
                daemon=True,
            )
            worker.start()

        def cleanup(kill_processes: bool) -> None:
            nonlocal closed, gating_enabled
            with state_lock:
                if closed:
                    return
                closed = True
                active_records = list(records.values())
                uncertain = launch_uncertain and not primary_pid_box

            # If a launch remained uncertain without a resolved primary PID,
            # force-stop BEFORE disabling spawn gating so Android cannot spawn
            # a late unguarded process after the gate opens.
            if uncertain and adb_controller is not None:
                adb_controller.force_stop(package_name)

            if hasattr(device, "off"):
                for evt, fn in (("spawn-added", on_spawn_added), ("child-added", on_child_added)):
                    with contextlib.suppress(Exception):
                        device.off(evt, fn)

            if gating_enabled and hasattr(device, "disable_spawn_gating"):
                try:
                    device.disable_spawn_gating()
                except Exception as exc:
                    log.debug("disable_spawn_gating ignored: %s", exc)
                gating_enabled = False

            for rec in active_records:
                for scr in (rec.hook_script, rec.seccomp_script):
                    with contextlib.suppress(Exception):
                        scr.unload()
                with contextlib.suppress(Exception):
                    rec.session.detach()
                if kill_processes:
                    with contextlib.suppress(Exception):
                        device.kill(rec.pid)

            if kill_processes and adb_controller is not None:
                adb_controller.force_stop(package_name)

        try:
            if hasattr(device, "on"):
                device.on("spawn-added", on_spawn_added)
                device.on("child-added", on_child_added)

            if not hasattr(device, "enable_spawn_gating"):
                raise FridaProtectionError(
                    "Frida device does not support enable_spawn_gating(); refusing unguarded launch"
                )
            device.enable_spawn_gating()
            gating_enabled = True
            record_diag("spawn_gating_enabled", package=package_name, mode=mode_used)

            if adb_controller is not None:
                adb_controller.force_stop(package_name)
                try:
                    adb_controller.launch_package(package_name)
                except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError) as launch_exc:
                    # Ambiguous launch: Android may still deliver a late main-process spawn.
                    launch_uncertain = True
                    record_diag(
                        "launch_uncertain_retaining_gate",
                        package=package_name,
                        error=str(launch_exc),
                    )
                    primary_ready_event.wait(timeout=self._late_spawn_grace_s)
                    if not primary_pid_box and not primary_error_box:
                        raise FridaProtectionError(
                            f"ADB launch failed for {package_name} ({launch_exc}) and no "
                            f"gated main process arrived within {self._late_spawn_grace_s:.1f}s"
                        ) from launch_exc
                else:
                    primary_ready_event.wait(timeout=self._spawn_arrival_timeout_s)
                    if not primary_pid_box and not primary_error_box:
                        # Primary PID might have had hooks in-flight or never arrived
                        with state_lock:
                            still_inflight = bool(inflight_workers)
                        if still_inflight:
                            primary_ready_event.wait(timeout=self._primary_deadline_s)
                        if not primary_pid_box and not primary_error_box:
                            launch_uncertain = True
                            raise FridaProtectionError(
                                f"Timed out waiting for gated main process {package_name} "
                                f"after Android launch"
                            )
            else:
                # ADB-less USB Frida mode: spawn gating is active to catch companion
                # processes while device.spawn() creates the suspended main process.
                spawned_pid = int(device.spawn([package_name]))
                with state_lock:
                    already_claimed = spawned_pid in handled_pids
                    if not already_claimed:
                        handled_pids.add(spawned_pid)
                        inflight_workers.add(spawned_pid)
                if not already_claimed:
                    handle_gated_target(spawned_pid, package_name, True, resume_via_device=True)
                else:
                    primary_ready_event.wait(timeout=self._primary_deadline_s + 1.0)

            if primary_error_box:
                err = primary_error_box[0]
                if isinstance(err, FridaProtectionError):
                    raise err
                raise FridaProtectionError(str(err)) from err

            if not primary_pid_box:
                raise FridaProtectionError(f"Failed to establish guarded primary session for {package_name}")

            return GuardedFridaHandle(
                package_name=package_name,
                primary_pid=primary_pid_box[0],
                mode_requested=mode_requested,
                mode_used=mode_used,
                device=device,
                adb_controller=adb_controller,
                processes=records,
                diagnostics=diagnostics,
                attach_fallback_reason=attach_fallback_reason,
                _cleanup_fn=cleanup,
            )
        except BaseException:
            cleanup(True)
            raise

    # ── Guarded Attach + Fallback Implementation ──────────────────────────────

    def _start_attach_with_fallback(
        self,
        *,
        device: Any,
        package_name: str,
        stage2_script_src: str,
        on_message: MessageCallback,
        adb_controller: AdbProcessController | None,
        allow_spawn_fallback: bool,
    ) -> GuardedFridaHandle:
        state_lock = threading.Lock()
        diagnostics: list[dict[str, Any]] = []
        records: dict[int, GuardedProcessRecord] = {}
        handled_spawn_pids: set[int] = set()
        aborted_pids: set[int] = set()
        gating_enabled = False
        closed = False

        def record_diag(action: str, **fields: Any) -> None:
            ev = {"category": "guard", "action": action, "ts_ms": int(time.time() * 1000), **fields}
            with state_lock:
                diagnostics.append(ev)

        def wrapped_on_message(message: dict[str, Any], data: bytes | None) -> None:
            if message.get("type") == "send":
                payload = message.get("payload")
                if isinstance(payload, dict) and payload.get("type") == "diagnostic":
                    ev = payload.get("event")
                    if isinstance(ev, dict):
                        with state_lock:
                            diagnostics.append(ev)
                    return
                if isinstance(payload, dict) and payload.get("type") == "frida-hooks-ready":
                    return
            on_message(message, data)

        def on_spawn_or_child(proc_obj: Any) -> None:
            pid = getattr(proc_obj, "pid", None)
            identifier = getattr(proc_obj, "identifier", None) or f"{package_name}:child"
            if not isinstance(pid, int) or pid <= 0:
                return
            if not is_package_group_process(package_name, identifier):
                with contextlib.suppress(Exception):
                    device.resume(pid)
                return
            with state_lock:
                if closed or pid in handled_spawn_pids:
                    return
                handled_spawn_pids.add(pid)

            def protect_new_child() -> None:
                deadline_s = self._child_deadline_s
                timed_out = threading.Event()
                identity = adb_controller.read_process_identity(pid) if adb_controller else None

                def on_deadline() -> None:
                    timed_out.set()
                    with state_lock:
                        aborted_pids.add(pid)
                    self._terminate_unprotected_process(
                        device=device,
                        adb_controller=adb_controller,
                        package_name=package_name,
                        pid=pid,
                        identity=identity,
                    )

                timer = threading.Timer(deadline_s, on_deadline)
                timer.daemon = True
                timer.start()
                try:
                    rec = self._protect_single_process(
                        device=device,
                        pid=pid,
                        identifier=str(identifier),
                        is_primary=False,
                        stage2_script_src=stage2_script_src,
                        on_message=wrapped_on_message,
                        adb_controller=adb_controller,
                        deadline_monotonic=time.monotonic() + deadline_s,
                        aborted_check=lambda: timed_out.is_set() or pid in aborted_pids or closed,
                        identity=identity,
                    )
                    timer.cancel()
                    with state_lock:
                        if timed_out.is_set() or pid in aborted_pids or closed:
                            allow_resume = False
                        else:
                            records[pid] = rec
                            allow_resume = True
                    if allow_resume:
                        device.resume(pid)
                        record_diag("attach_gated_child_resumed", pid=pid, identifier=identifier)
                    else:
                        self._terminate_unprotected_process(
                            device=device,
                            adb_controller=adb_controller,
                            package_name=package_name,
                            pid=pid,
                            identity=identity,
                        )
                except BaseException as exc:
                    timer.cancel()
                    record_diag("attach_gated_child_failed", pid=pid, error=str(exc))
                    self._terminate_unprotected_process(
                        device=device,
                        adb_controller=adb_controller,
                        package_name=package_name,
                        pid=pid,
                        identity=identity,
                    )

            threading.Thread(target=protect_new_child, daemon=True).start()

        def detach_all(kill_processes: bool) -> None:
            nonlocal closed, gating_enabled
            with state_lock:
                if closed:
                    return
                closed = True
                active_records = list(records.values())
            if hasattr(device, "off"):
                for evt in ("spawn-added", "child-added"):
                    with contextlib.suppress(Exception):
                        device.off(evt, on_spawn_or_child)
            if gating_enabled and hasattr(device, "disable_spawn_gating"):
                with contextlib.suppress(Exception):
                    device.disable_spawn_gating()
                gating_enabled = False
            for rec in active_records:
                for scr in (rec.hook_script, rec.seccomp_script):
                    with contextlib.suppress(Exception):
                        scr.unload()
                with contextlib.suppress(Exception):
                    rec.session.detach()
                if kill_processes:
                    with contextlib.suppress(Exception):
                        device.kill(rec.pid)
            if kill_processes and adb_controller is not None:
                adb_controller.force_stop(package_name)

        # 1. Enable spawn gating BEFORE discovering existing processes.
        if not hasattr(device, "enable_spawn_gating"):
            raise FridaProtectionError(
                "Frida device does not support enable_spawn_gating(); refusing unguarded attach"
            )
        if hasattr(device, "on"):
            device.on("spawn-added", on_spawn_or_child)
            device.on("child-added", on_spawn_or_child)
        device.enable_spawn_gating()
        gating_enabled = True
        record_diag("attach_spawn_gating_enabled", package=package_name)

        owned_stops: dict[int, ProcessIdentity] = {}
        try:
            if adb_controller is None:
                raise _AttachRecoverableError(
                    "ADB process controller is required to validate PID identity and group-stop on attach"
                )

            # 2. Discover existing package process group and verify primary process presence.
            discovered = adb_controller.discover_package_processes(package_name)
            primaries = [p for p in discovered if is_primary_package_process(package_name, p.cmdline)]
            if not primaries:
                raise _AttachRecoverableError(f"no running primary process found for {package_name}")
            if len(primaries) > 1:
                raise _AttachRecoverableError(
                    f"ambiguous primary processes for {package_name}: {[p.pid for p in primaries]}"
                )
            primary_identity = primaries[0]

            known_uids = {p.uid for p in discovered if p.uid is not None}
            if len(known_uids) > 1:
                raise _AttachRecoverableError(
                    f"UID mismatch across package process group for {package_name}: {sorted(known_uids)}"
                )

            group_by_pid: dict[int, ProcessIdentity] = {p.pid: p for p in discovered}

            # 3. Group-stop non-stopped processes (recording owned_stops) & re-scan once
            #    to catch any sibling forked just before SIGSTOP landed.
            for _pass in range(2):
                current_scan = (
                    discovered
                    if _pass == 0
                    else adb_controller.discover_package_processes(package_name)
                )
                for proc in current_scan:
                    if proc.pid in group_by_pid and not group_by_pid[proc.pid].matches(proc):
                        raise _AttachRecoverableError(
                            f"PID {proc.pid} identity changed during group-stop"
                        )
                    group_by_pid.setdefault(proc.pid, proc)
                    if proc.state not in ("T", "t") and proc.pid not in owned_stops:
                        if not adb_controller.send_signal_verified(group_by_pid[proc.pid], "STOP"):
                            raise _AttachRecoverableError(
                                f"failed to SIGSTOP or verify PID {proc.pid} ({proc.cmdline})"
                            )
                        if not adb_controller.wait_until_stopped(group_by_pid[proc.pid]):
                            raise _AttachRecoverableError(
                                f"PID {proc.pid} ({proc.cmdline}) did not enter stopped state cleanly"
                            )
                        owned_stops[proc.pid] = group_by_pid[proc.pid]

            # Re-verify every process in the group still holds the exact pre-attach identity.
            for pid, expected in group_by_pid.items():
                if not adb_controller.verify_pid_identity(expected):
                    raise _AttachRecoverableError(
                        f"target PID {pid} ({expected.cmdline}) failed post-stop identity verification"
                    )

            record_diag(
                "attach_group_stopped",
                group_pids=sorted(group_by_pid),
                owned_stop_pids=sorted(owned_stops),
            )

            # 4. Protect every process in the frozen package group BEFORE resuming owned stops.
            ordered_group = sorted(
                group_by_pid.values(),
                key=lambda p: (0 if not is_primary_package_process(package_name, p.cmdline) else 1, p.pid),
            )
            for proc in ordered_group:
                if not adb_controller.verify_pid_identity(proc):
                    raise _AttachRecoverableError(
                        f"PID {proc.pid} failed identity check before Frida attach"
                    )
                is_prim = is_primary_package_process(package_name, proc.cmdline)
                deadline_s = self._primary_deadline_s if is_prim else self._child_deadline_s
                try:
                    rec = self._protect_single_process(
                        device=device,
                        pid=proc.pid,
                        identifier=proc.cmdline,
                        is_primary=is_prim,
                        stage2_script_src=stage2_script_src,
                        on_message=wrapped_on_message,
                        adb_controller=adb_controller,
                        deadline_monotonic=time.monotonic() + deadline_s,
                        aborted_check=lambda: closed,
                        identity=proc,
                    )
                except BaseException as attach_exc:
                    raise _AttachRecoverableError(
                        f"failed to protect {proc.cmdline} (pid={proc.pid}): {attach_exc}"
                    ) from attach_exc
                with state_lock:
                    records[proc.pid] = rec

            # 5. All processes in the package group are now protected; resume ONLY owned_stops.
            for stop_pid, stop_identity in owned_stops.items():
                if not adb_controller.send_signal_verified(stop_identity, "CONT"):
                    raise _AttachRecoverableError(
                        f"PID {stop_pid} failed identity check before SIGCONT resume"
                    )

            record_diag(
                "attach_owned_stops_resumed",
                primary_pid=primary_identity.pid,
                resumed_pids=sorted(owned_stops),
            )
            return GuardedFridaHandle(
                package_name=package_name,
                primary_pid=primary_identity.pid,
                mode_requested="attach",
                mode_used="attach",
                device=device,
                adb_controller=adb_controller,
                processes=records,
                diagnostics=diagnostics,
                _cleanup_fn=detach_all,
            )

        except _AttachRecoverableError as rec_err:
            reason = str(rec_err)
            record_diag("attach_aborted_fail_closed", reason=reason)
            # CRITICAL: Never send SIGCONT to owned_stops on failure! Tear down and
            # force-stop the half-protected/stopped group before falling back.
            detach_all(kill_processes=True)
            if not allow_spawn_fallback:
                raise FridaProtectionError(f"Guarded attach failed ({reason})") from rec_err

            log.info(
                "Guarded attach for %s could not complete safely (%s); recovering via guarded spawn",
                package_name,
                reason,
            )
            record_diag("attach_recovering_via_guarded_spawn", reason=reason)
            return self._start_guarded_spawn(
                device=device,
                package_name=package_name,
                stage2_script_src=stage2_script_src,
                on_message=on_message,
                adb_controller=adb_controller,
                mode_requested="attach",
                mode_used="attach_fallback_spawn",
                prior_diagnostics=diagnostics,
                attach_fallback_reason=reason,
            )
        except BaseException:
            detach_all(kill_processes=True)
            raise

    # ── Two-Stage Per-Process Protection ──────────────────────────────────────

    def _protect_single_process(
        self,
        *,
        device: Any,
        pid: int,
        identifier: str,
        is_primary: bool,
        stage2_script_src: str,
        on_message: MessageCallback,
        adb_controller: AdbProcessController | None,
        deadline_monotonic: float,
        aborted_check: Callable[[], bool],
        identity: ProcessIdentity | None,
    ) -> GuardedProcessRecord:
        if aborted_check():
            raise FridaProtectionError(f"Protection aborted before attach for pid={pid}")

        session = device.attach(pid)
        seccomp_script = None
        hook_script = None
        try:
            if hasattr(session, "enable_child_gating"):
                try:
                    session.enable_child_gating()
                except Exception as cg_exc:
                    log.debug("enable_child_gating ignored for pid=%s: %s", pid, cg_exc)

            # ── Stage 1: Seccomp thread-group bootstrap ──
            seccomp_ready = threading.Event()
            seccomp_payload_box: list[dict[str, Any]] = []
            seccomp_err_box: list[str] = []

            def on_seccomp_msg(message: dict[str, Any], _data: bytes | None) -> None:
                mtype = message.get("type")
                if mtype == "send":
                    payload = message.get("payload")
                    if isinstance(payload, dict) and payload.get("type") == "frida-seccomp-ready":
                        seccomp_payload_box.append(payload)
                        seccomp_ready.set()
                elif mtype == "error":
                    seccomp_err_box.append(str(message.get("description") or message))
                    seccomp_ready.set()

            seccomp_script = session.create_script(self._seccomp_src)
            seccomp_script.on("message", on_seccomp_msg)
            seccomp_script.load()

            rem = max(0.01, deadline_monotonic - time.monotonic())
            if not seccomp_ready.wait(timeout=rem):
                raise FridaProtectionError(
                    f"Stage-1 seccomp bootstrap did not report readiness for {identifier} (pid={pid})"
                )
            if seccomp_err_box:
                raise FridaProtectionError(
                    f"Stage-1 seccomp script error in {identifier} (pid={pid}): {seccomp_err_box[0]}"
                )
            if not seccomp_payload_box:
                raise FridaProtectionError(
                    f"Stage-1 seccomp payload missing for {identifier} (pid={pid})"
                )

            sp = seccomp_payload_box[0]
            no_new_privs = sp.get("no_new_privs_result")
            filter_res = sp.get("filter_result")
            failed_threads = int(sp.get("failed_threads", 1))
            protected_threads = int(sp.get("protected_threads", 0))
            total_threads = int(sp.get("total_threads", 0))

            if (
                no_new_privs != 0
                or filter_res != 0
                or failed_threads != 0
                or protected_threads < max(1, total_threads)
            ):
                raise FridaProtectionError(
                    f"Stage-1 seccomp TSYNC incomplete in {identifier} (pid={pid}): "
                    f"no_new_privs={no_new_privs} filter_result={filter_res} "
                    f"errno={sp.get('filter_errno')} protected={protected_threads}/{total_threads} "
                    f"error={sp.get('error')}"
                )

            if adb_controller is not None:
                ok_proc, proc_reason = adb_controller.verify_thread_group_seccomp(pid)
                if not ok_proc:
                    raise FridaProtectionError(
                        f"Kernel /proc thread-group seccomp check failed for {identifier}: {proc_reason}"
                    )

            if aborted_check():
                raise FridaProtectionError(f"Protection aborted after Stage-1 for pid={pid}")

            # ── Stage 2: Extraction + Anti-detect + Diagnostics hooks ──
            hooks_ready = threading.Event()
            hooks_err_box: list[str] = []

            def on_stage2_msg(message: dict[str, Any], data: bytes | None) -> None:
                mtype = message.get("type")
                if mtype == "send":
                    payload = message.get("payload")
                    if isinstance(payload, dict) and payload.get("type") == "frida-hooks-ready":
                        hooks_ready.set()
                        return
                elif mtype == "error" and not hooks_ready.is_set():
                    hooks_err_box.append(str(message.get("description") or message))
                    hooks_ready.set()
                on_message(message, data)

            hook_script = session.create_script(stage2_script_src)
            hook_script.on("message", on_stage2_msg)
            hook_script.load()

            rem2 = max(0.01, deadline_monotonic - time.monotonic())
            if not hooks_ready.wait(timeout=rem2):
                raise FridaProtectionError(
                    f"Stage-2 extraction hooks did not report readiness for {identifier} (pid={pid})"
                )
            if hooks_err_box:
                raise FridaProtectionError(
                    f"Stage-2 hook script error in {identifier} (pid={pid}): {hooks_err_box[0]}"
                )

            if (
                identity is not None
                and adb_controller is not None
                and not adb_controller.verify_pid_identity(identity)
            ):
                raise FridaProtectionError(
                    f"PID {pid} identity changed during hook installation"
                )

            return GuardedProcessRecord(
                pid=pid,
                identifier=identifier,
                is_primary=is_primary,
                session=session,
                seccomp_script=seccomp_script,
                hook_script=hook_script,
                protected_threads=protected_threads,
                identity=identity,
            )
        except BaseException:
            for scr in (hook_script, seccomp_script):
                if scr is not None:
                    with contextlib.suppress(Exception):
                        scr.unload()
            with contextlib.suppress(Exception):
                session.detach()
            raise

    @staticmethod
    def _terminate_unprotected_process(
        *,
        device: Any,
        adb_controller: AdbProcessController | None,
        package_name: str,
        pid: int,
        identity: ProcessIdentity | None,
    ) -> None:
        """Best-effort multi-path termination before Frida's watchdog can release ``pid``."""
        try:
            device.kill(pid)
        except Exception as exc:
            log.debug("Frida device.kill(%s) ignored during fail-closed cleanup: %s", pid, exc)

        if adb_controller is not None:
            target = identity or adb_controller.read_process_identity(pid)
            if target is not None and is_package_group_process(package_name, target.cmdline):
                adb_controller.send_signal_verified(target, "KILL")
            adb_controller.force_stop(package_name)


__all__ = [
    "AdbProcessController",
    "DEFAULT_CHILD_DEADLINE_SECONDS",
    "DEFAULT_PRIMARY_DEADLINE_SECONDS",
    "FRIDA_SPAWN_WATCHDOG_SECONDS",
    "FridaMode",
    "FridaProcessGuard",
    "FridaProtectionError",
    "GuardedFridaHandle",
    "GuardedProcessRecord",
    "ProcessIdentity",
    "is_package_group_process",
    "is_primary_package_process",
    "parse_proc_seccomp_modes",
    "parse_proc_stat",
    "parse_proc_uid",
]
