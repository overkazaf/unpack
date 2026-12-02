#!/usr/bin/env python3
"""Run Frida with signal protection enabled before app processes resume.

Attach mode enables spawn gating, snapshots the package process group, and
briefly group-stops the requested process before injection. Spawn mode uses
Frida's suspended spawn and waits for the same filter-ready message. If live
attach cannot establish complete protection, attach mode force-stops and
relaunches the package through the suspended-spawn path. Both modes gate later
app children.
"""

from __future__ import annotations

import argparse
import json
import os
import queue
import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any


def emit(event: str, **fields: Any) -> None:
    print(
        json.dumps({"event": event, **fields}, ensure_ascii=False, default=str),
        flush=True,
    )


def is_target(package: str, identifiers: tuple[str | None, ...]) -> bool:
    return any(
        value == package or (value or "").startswith(package + ":")
        for value in identifiers
    )


def adb_signal(adb: str, device_id: str, pid: int, signal_name: str) -> None:
    result = subprocess.run(
        [
            adb,
            "-s",
            device_id,
            "shell",
            f"su -c 'kill -{signal_name} {pid}'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"adb kill -{signal_name} {pid} failed: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )


def adb_force_stop(adb: str, device_id: str, package: str) -> None:
    result = subprocess.run(
        [
            adb,
            "-s",
            device_id,
            "shell",
            f"su -c 'am force-stop {package}'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"adb force-stop {package} failed: "
            f"{result.stderr.strip() or result.stdout.strip()}"
        )


def process_state(adb: str, device_id: str, pid: int) -> str | None:
    result = subprocess.run(
        [
            adb,
            "-s",
            device_id,
            "shell",
            f"su -c 'cat /proc/{pid}/status'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        return None
    for line in result.stdout.splitlines():
        if line.startswith("State:"):
            fields = line.split()
            return fields[1] if len(fields) > 1 else None
    return None


def process_identity(adb: str, device_id: str, pid: int) -> tuple[str, str] | None:
    """Return cmdline executable and proc start time for PID-reuse checks."""
    result = subprocess.run(
        [
            adb,
            "-s",
            device_id,
            "shell",
            f"su -c 'cat /proc/{pid}/cmdline; echo; cat /proc/{pid}/stat'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0 or "\n" not in result.stdout:
        return None
    cmdline, stat = result.stdout.split("\n", 1)
    process_name = cmdline.split("\0", 1)[0]
    try:
        stat_tail = stat.rsplit(")", 1)[1].split()
        start_time = stat_tail[19]
    except (IndexError, ValueError):
        return None
    if not process_name or not start_time:
        return None
    return process_name, start_time


def is_package_process(process_name: str, package: str) -> bool:
    return process_name == package or process_name.startswith(package + ":")


def seccomp_report_ready(report: dict[str, Any]) -> bool:
    """Require a successful filter and a complete, internally consistent report."""
    fields = ("filter_result", "total_threads", "protected_threads", "failed_threads")
    if any(type(report.get(field)) is not int for field in fields):
        return False
    return (
        report["filter_result"] == 0
        and report["total_threads"] > 0
        and report["protected_threads"] == report["total_threads"]
        and report["failed_threads"] == 0
    )


def extraction_hook_report_ready(report: dict[str, Any]) -> bool:
    """Require the app-specific exception callback on ABIs that need it."""
    arch = report.get("arch")
    required = report.get("exception_handler_required")
    ready = report.get("exception_handler_ready")
    if type(required) is not bool or type(ready) is not bool:
        return False
    if arch == "arm64":
        return required and ready
    if arch in {"arm", "x64"}:
        return not required and not ready
    return False


def suspend_process(adb: str, device_id: str, pid: int, package: str) -> bool:
    """Group-stop a live process; return whether this guard owns the stop."""
    identity_before = process_identity(adb, device_id, pid)
    if identity_before is None or not is_package_process(identity_before[0], package):
        raise RuntimeError(
            f"PID {pid} is not a verifiable process for package {package}"
        )
    initial_state = process_state(adb, device_id, pid)
    if initial_state is None:
        raise RuntimeError(f"cannot read state for target PID {pid}")
    if initial_state in {"T", "t"}:
        if process_identity(adb, device_id, pid) != identity_before:
            raise RuntimeError(f"PID {pid} changed identity while checking stop state")
        return False

    if process_identity(adb, device_id, pid) != identity_before:
        raise RuntimeError(f"PID {pid} changed identity before it could be suspended")
    adb_signal(adb, device_id, pid, "STOP")
    identity_after = process_identity(adb, device_id, pid)
    if identity_after != identity_before:
        try:
            adb_signal(adb, device_id, pid, "CONT")
        except Exception:
            pass
        raise RuntimeError(f"PID {pid} changed identity while being suspended")
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        state = process_state(adb, device_id, pid)
        if state == "T":
            if process_identity(adb, device_id, pid) != identity_before:
                raise RuntimeError(
                    f"PID {pid} changed identity while entering group-stop"
                )
            return True
        if state is None:
            raise RuntimeError(f"target PID {pid} exited while being suspended")
        time.sleep(0.01)
    raise RuntimeError(f"target PID {pid} did not enter group-stop state")


def build_source(path: Path, *, prearmed: bool = False) -> str:
    source = path.read_text(encoding="utf-8")
    marker = '"use strict";'
    prefix = (
        "\nvar __FRIDA_GUARD_CONTROLLER__ = true;\n"
        f"var __FRIDA_GUARD_PREARMED__ = {str(prearmed).lower()};\n"
    )
    if source.startswith(marker):
        return marker + prefix + source[len(marker) :]
    return prefix + source


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--device", default=os.environ.get("FRIDA_DEVICE_ID", "CSX0218316004475"))
    parser.add_argument("--package", default=os.environ.get("FRIDA_PACKAGE", "com.swhysc.scyd"))
    parser.add_argument("--mode", choices=("spawn", "attach"), default="attach")
    parser.add_argument("--pid", type=int)
    parser.add_argument("--script", type=Path, required=True)
    parser.add_argument(
        "--guard-script",
        type=Path,
        default=Path(__file__).resolve().parent
        / "src/unpack/engines/frida_seccomp_guard.js",
    )
    parser.add_argument("--adb", default=os.environ.get("ADB", "adb"))
    parser.add_argument("--ready-timeout", type=float, default=20.0)
    args = parser.parse_args()
    if not re.fullmatch(r"[A-Za-z0-9_.]+", args.package):
        parser.error("--package must be a simple Android package name")
    if args.ready_timeout <= 0:
        parser.error("--ready-timeout must be positive")
    if not args.script.is_file():
        parser.error(f"script does not exist: {args.script}")
    if not args.guard_script.is_file():
        parser.error(f"seccomp bootstrap script does not exist: {args.guard_script}")

    stopped_targets: dict[int, bool] = {}
    protected_targets: set[int] = set()

    def resume_stopped_targets() -> bool:
        succeeded = True
        for pid, owned in list(stopped_targets.items()):
            if owned and pid in protected_targets:
                for attempt in range(2):
                    try:
                        adb_signal(args.adb, args.device, pid, "CONT")
                        stopped_targets[pid] = False
                        emit("process_continued", pid=pid, owner="frida-guard")
                        break
                    except Exception as error:
                        if attempt == 0:
                            time.sleep(0.1)
                            continue
                        emit(
                            "process_continue_error",
                            pid=pid,
                            state=process_state(args.adb, args.device, pid),
                            error=str(error),
                        )
                        succeeded = False
        return succeeded

    try:
        # Connect before deciding which process to guard. Attach mode enables
        # spawn gating and selects the main PID from a fresh Frida snapshot.
        import frida

        device = frida.get_device(args.device, timeout=10)
    except Exception as error:
        emit("device_error", device=args.device, error=str(error))
        return 1

    source = build_source(args.script, prearmed=True)
    guard_source = args.guard_script.read_text(encoding="utf-8")
    spawn_events: queue.Queue[tuple[int, str | None, str | None] | None] = queue.Queue()
    sessions: dict[int, Any] = {}
    scripts: dict[int, list[Any]] = {}
    sessions_lock = threading.RLock()
    primary_pid: int | None = None
    primary_resumed = False
    primary_protection_ready = False
    primary_terminated = False

    def on_spawn_added(spawn: Any) -> None:
        spawn_events.put(
            (
                int(spawn.pid),
                getattr(spawn, "identifier", None),
                getattr(spawn, "path", None),
            )
        )

    def resume_gated_process(pid: int) -> None:
        try:
            device.resume(pid)
        except Exception as error:
            emit("resume_error", pid=pid, error=str(error))

    def terminate_gated_process(pid: int, reason: str) -> bool:
        """Keep a failed gated process from running without protection."""
        try:
            device.kill(pid)
            emit("unprotected_process_killed", pid=pid, reason=reason)
            return True
        except Exception as frida_error:
            emit(
                "frida_kill_error",
                pid=pid,
                reason=reason,
                error=str(frida_error),
            )
        identity = process_identity(args.adb, args.device, pid)
        if identity is None or not is_package_process(identity[0], args.package):
            emit(
                "unprotected_process_kill_skipped",
                pid=pid,
                reason=reason,
                current_identity=identity,
            )
            return False
        try:
            adb_signal(args.adb, args.device, pid, "KILL")
            emit("unprotected_process_killed", pid=pid, reason=reason, via="adb")
            return True
        except Exception as adb_error:
            emit(
                "unprotected_process_kill_error",
                pid=pid,
                reason=reason,
                error=str(adb_error),
            )
            return False

    def protect_process(pid: int, identifier: str | None, source_name: str) -> bool:
        ready = threading.Event()
        ready_record: dict[str, Any] = {}
        hook_ready = threading.Event()
        hook_ready_record: dict[str, Any] = {}
        session = None
        loaded_scripts: list[Any] = []
        try:
            attach_started = time.monotonic()
            emit("process_attach_stage", pid=pid, stage="attach_start", source=source_name)
            session = device.attach(pid)
            emit(
                "process_attach_stage",
                pid=pid,
                stage="attach_complete",
                elapsed_ms=round((time.monotonic() - attach_started) * 1000, 1),
            )
            session.on(
                "detached",
                lambda reason, crash, process_pid=pid: emit(
                    "session_detached", pid=process_pid, reason=reason, crash=crash
                ),
            )

            def on_guard_message(message: dict[str, Any], data: bytes | None) -> None:
                if message.get("type") == "send":
                    payload = message.get("payload")
                    if isinstance(payload, dict) and payload.get("type") == "frida-seccomp-ready":
                        ready_record.update(payload)
                        ready.set()
                        return
                elif message.get("type") == "log":
                    emit("guard_script_log", pid=pid, message=message.get("payload"))
                elif message.get("type") == "error":
                    emit("guard_script_error", pid=pid, message=message)

            guard_script = session.create_script(guard_source, name="frida-seccomp-bootstrap")
            guard_script.on("message", on_guard_message)
            loaded_scripts.append(guard_script)
            with sessions_lock:
                sessions[pid] = session
                scripts[pid] = loaded_scripts
            emit("process_attach_stage", pid=pid, stage="bootstrap_load_start")
            guard_script.load()
            if not ready.wait(args.ready_timeout):
                emit(
                    "bootstrap_timeout",
                    pid=pid,
                    source=source_name,
                    timeout_seconds=args.ready_timeout,
                )
                return False
            emit(
                "protection_ready",
                pid=pid,
                identifier=identifier,
                source=source_name,
                protected_threads=ready_record.get("protected_threads"),
                failed_threads=ready_record.get("failed_threads"),
                total_threads=ready_record.get("total_threads"),
                filter_result=ready_record.get("filter_result"),
                filter_errno=ready_record.get("filter_errno"),
            )
            if not seccomp_report_ready(ready_record):
                return False

            def on_message(message: dict[str, Any], data: bytes | None) -> None:
                if message.get("type") == "send":
                    payload = message.get("payload")
                    if (
                        isinstance(payload, dict)
                        and payload.get("type") == "frida-hook-ready"
                    ):
                        hook_ready_record.update(payload)
                        hook_ready.set()
                        return
                    emit(
                        "script_send",
                        pid=pid,
                        payload=payload,
                        data_size=0 if data is None else len(data),
                    )
                elif message.get("type") == "log":
                    emit(
                        "script_log",
                        pid=pid,
                        level=message.get("level"),
                        message=message.get("payload"),
                    )
                else:
                    emit("script_message", pid=pid, message=message)

            emit("process_attach_stage", pid=pid, stage="main_script_load_start")
            script = session.create_script(source, name="frida-extraction-hook")
            script.on("message", on_message)
            loaded_scripts.append(script)
            with sessions_lock:
                scripts[pid] = loaded_scripts
            script.load()
            if not hook_ready.wait(args.ready_timeout):
                emit("hook_readiness_timeout", pid=pid, source=source_name)
                return False
            if not extraction_hook_report_ready(hook_ready_record):
                emit(
                    "hook_readiness_failed",
                    pid=pid,
                    source=source_name,
                    report=hook_ready_record,
                )
                return False
            emit("instrumentation_ready", pid=pid, identifier=identifier, source=source_name)
            with sessions_lock:
                protected_targets.add(pid)
            return True
        except Exception as error:
            emit("attach_or_load_error", pid=pid, source=source_name, error=str(error))
            with sessions_lock:
                sessions.pop(pid, None)
                scripts.pop(pid, None)
            if session is not None:
                try:
                    session.detach()
                except Exception:
                    pass
            return False

    def spawn_worker() -> None:
        while True:
            try:
                item = spawn_events.get(timeout=0.2)
            except queue.Empty:
                continue
            if item is None:
                spawn_events.task_done()
                return
            pid, identifier, path = item
            try:
                if pid == primary_pid:
                    continue
                if not is_target(args.package, (identifier, path)):
                    resume_gated_process(pid)
                    continue
                try:
                    live_target = next(
                        (
                            process
                            for process in device.enumerate_processes()
                            if int(process.pid) == pid
                        ),
                        None,
                    )
                except Exception as error:
                    emit(
                        "spawn_process_check_error",
                        pid=pid,
                        error=str(error),
                    )
                    if not terminate_gated_process(
                        pid, "could not verify gated process identity"
                    ):
                        adb_force_stop(args.adb, args.device, args.package)
                    continue
                if live_target is None or not is_target(
                    args.package,
                    (
                        getattr(live_target, "identifier", None),
                        getattr(live_target, "name", None),
                    ),
                ):
                    emit("stale_spawn_event", pid=pid, identifier=identifier)
                    continue
                emit("target_spawn_paused", pid=pid, identifier=identifier, path=path)
                with sessions_lock:
                    already_protected = pid in protected_targets
                if already_protected:
                    resume_gated_process(pid)
                    continue
                if protect_process(pid, identifier, "spawn-gating"):
                    resume_gated_process(pid)
                elif not terminate_gated_process(
                    pid, "protection did not become ready"
                ):
                    adb_force_stop(args.adb, args.device, args.package)
            except Exception as error:
                emit("spawn_worker_error", pid=pid, error=str(error))
                if not terminate_gated_process(
                    pid, "spawn worker failed before protection completed"
                ):
                    try:
                        adb_force_stop(args.adb, args.device, args.package)
                    except Exception as force_stop_error:
                        emit("spawn_worker_force_stop_error", error=str(force_stop_error))
            finally:
                spawn_events.task_done()

    def start_worker() -> None:
        nonlocal worker_started
        if not worker_started:
            worker.start()
            worker_started = True

    def start_guarded_spawn(source_name: str, event_name: str) -> int:
        nonlocal primary_pid, primary_resumed, primary_protection_ready
        nonlocal primary_terminated
        primary_pid = int(device.spawn([args.package]))
        emit(event_name, pid=primary_pid, package=args.package)
        start_worker()
        primary_protection_ready = protect_process(
            primary_pid, args.package, source_name
        )
        if not primary_protection_ready:
            terminated = terminate_gated_process(
                primary_pid, "primary process protection did not become ready"
            )
            if not terminated:
                adb_force_stop(args.adb, args.device, args.package)
            primary_terminated = True
            raise RuntimeError(
                f"primary process {primary_pid} was not resumed because protection failed"
            )
        device.resume(primary_pid)
        primary_resumed = True
        emit("process_resumed", pid=primary_pid, protection_ready=True)
        return primary_pid

    def fallback_to_guarded_spawn(old_pid: int | None, reason: str) -> int:
        nonlocal primary_pid, primary_resumed, primary_protection_ready
        nonlocal primary_terminated
        emit(
            "attach_fallback_started",
            old_pid=old_pid,
            reason=reason,
        )
        adb_force_stop(args.adb, args.device, args.package)
        stopped_targets.clear()
        protected_targets.clear()
        while True:
            try:
                spawn_events.get_nowait()
            except queue.Empty:
                break
            else:
                spawn_events.task_done()
        return start_guarded_spawn(
            "attach-fallback-spawn", "attach_fallback_spawned_pid"
        )

    def attach_existing_process_group(
        main_pid: int, process_snapshot: list[Any]
    ) -> None:
        target_names: dict[int, str | None] = {main_pid: args.package}
        try:
            stopped_targets[main_pid] = suspend_process(
                args.adb, args.device, main_pid, args.package
            )
        except Exception as error:
            fallback_to_guarded_spawn(
                main_pid, f"could not suspend the requested main process: {error}"
            )
            return

        emit(
            "process_suspended",
            pid=main_pid,
            state=process_state(args.adb, args.device, main_pid),
            owned=stopped_targets[main_pid],
        )
        emit("process_attach_start", pid=main_pid, identifier=args.package)
        main_ready = protect_process(main_pid, args.package, "live-attach")
        emit(
            "process_attach_complete",
            pid=main_pid,
            protection_ready=main_ready,
        )
        if not main_ready:
            fallback_to_guarded_spawn(
                main_pid, "live attach could not establish protection"
            )
            return

        target_pids: set[int] = set()
        for process in process_snapshot:
            identifier = getattr(process, "identifier", None)
            name = getattr(process, "name", None)
            if is_target(args.package, (identifier, name)):
                pid = int(process.pid)
                if pid != main_pid:
                    target_pids.add(pid)
                    target_names[pid] = identifier or name

        try:
            for pid in sorted(target_pids):
                stopped_targets[pid] = suspend_process(
                    args.adb, args.device, pid, args.package
                )
                emit(
                    "process_suspended",
                    pid=pid,
                    state=process_state(args.adb, args.device, pid),
                    owned=stopped_targets[pid],
                )

            for pid in sorted(target_pids):
                emit(
                    "process_attach_start",
                    pid=pid,
                    identifier=target_names.get(pid),
                )
                sibling_ready = protect_process(
                    pid, target_names.get(pid), "live-attach"
                )
                emit(
                    "process_attach_complete",
                    pid=pid,
                    protection_ready=sibling_ready,
                )
                if not sibling_ready:
                    raise RuntimeError(
                        f"could not establish protection for app PID {pid}"
                    )
        except Exception as error:
            fallback_to_guarded_spawn(
                main_pid,
                f"could not protect the existing app process group: {error}",
            )
            return

        start_worker()
        if not resume_stopped_targets():
            fallback_to_guarded_spawn(
                main_pid, "could not resume the protected existing process group"
            )

    device.on("spawn-added", on_spawn_added)
    gating_enabled = False
    worker = threading.Thread(target=spawn_worker, name="frida-guard-spawns", daemon=True)
    worker_started = False
    try:
        if args.mode == "spawn":
            device.enable_spawn_gating()
            gating_enabled = True
            start_guarded_spawn("frida.spawn", "frida_spawned_pid")
        else:
            # Gate children before taking the process snapshot. Siblings created
            # during discovery stay paused in spawn_events until protected.
            device.enable_spawn_gating()
            gating_enabled = True
            try:
                process_snapshot = device.enumerate_processes()
            except Exception as error:
                fallback_to_guarded_spawn(
                    None if args.pid is None else int(args.pid),
                    f"could not enumerate app processes: {error}",
                )
            else:
                if args.pid is None:
                    main_candidates = [
                        process
                        for process in process_snapshot
                        if getattr(process, "identifier", None) == args.package
                        or (
                            getattr(process, "identifier", None) is None
                            and getattr(process, "name", None) == args.package
                        )
                    ]
                    if not main_candidates:
                        fallback_to_guarded_spawn(
                            None,
                            f"no running main process for {args.package} was found",
                        )
                        main_pid = None
                    else:
                        main_candidates.sort(key=lambda process: int(process.pid))
                        if len(main_candidates) > 1:
                            emit(
                                "multiple_main_processes_found",
                                pids=[int(process.pid) for process in main_candidates],
                            )
                        main_pid = int(main_candidates[0].pid)
                else:
                    main_pid = int(args.pid)
                    if not any(int(process.pid) == main_pid for process in process_snapshot):
                        fallback_to_guarded_spawn(
                            main_pid,
                            f"PID {main_pid} is absent from the Frida process snapshot",
                        )
                        main_pid = None

                if main_pid is not None:
                    attach_existing_process_group(main_pid, process_snapshot)


        emit(
            "guard_running",
            mode=args.mode,
            package=args.package,
            attached_pids=sorted(sessions),
            spawn_gating=True,
            instruction="Press Ctrl-C to detach the guard",
        )
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        emit("guard_stopping")
    except Exception as error:
        emit("guard_error", error=str(error))
        return 1
    finally:
        if gating_enabled and not worker_started and spawn_events.unfinished_tasks:
            try:
                adb_force_stop(args.adb, args.device, args.package)
                emit("unserviced_gated_spawns_force_stopped")
            except Exception as error:
                emit("unserviced_gated_spawns_force_stop_error", error=str(error))
        unprotected_stops = [
            pid
            for pid, owned in stopped_targets.items()
            if owned and pid not in protected_targets
        ]
        if args.mode == "attach" and unprotected_stops:
            try:
                adb_force_stop(args.adb, args.device, args.package)
                stopped_targets.clear()
                emit(
                    "unprotected_process_group_force_stopped",
                    pids=unprotected_stops,
                )
            except Exception as error:
                emit(
                    "unprotected_process_group_force_stop_error",
                    pids=unprotected_stops,
                    error=str(error),
                )
        resume_stopped_targets()
        if primary_pid is not None and not primary_resumed:
            if primary_protection_ready:
                try:
                    device.resume(primary_pid)
                    primary_resumed = True
                    emit("process_resumed_after_error", pid=primary_pid)
                except Exception as error:
                    emit(
                        "process_resume_after_error_failed",
                        pid=primary_pid,
                        error=str(error),
                    )
            elif not primary_terminated:
                if not terminate_gated_process(
                    primary_pid, "controller exited before protection was ready"
                ):
                    try:
                        adb_force_stop(args.adb, args.device, args.package)
                    except Exception as error:
                        emit("primary_process_force_stop_error", error=str(error))
        try:
            device.off("spawn-added", on_spawn_added)
        except Exception:
            pass
        if worker_started:
            drain_deadline = time.monotonic() + args.ready_timeout + 5.0
            while spawn_events.unfinished_tasks and time.monotonic() < drain_deadline:
                time.sleep(0.05)
            if spawn_events.unfinished_tasks:
                emit(
                    "spawn_queue_not_drained",
                    pending=spawn_events.unfinished_tasks,
                )
        if gating_enabled:
            try:
                device.disable_spawn_gating()
            except Exception:
                pass
        spawn_events.put(None)
        if worker_started:
            worker.join(timeout=5)
        with sessions_lock:
            active_sessions = list(sessions.values())
        for session in active_sessions:
            try:
                session.detach()
            except Exception:
                pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
