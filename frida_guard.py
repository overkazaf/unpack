#!/usr/bin/env python3
"""Run Frida with signal protection enabled before app processes resume.

Attach mode briefly group-stops the requested process before injection, then
installs the seccomp filter and extraction hook before continuing it. Spawn
mode uses Frida's suspended spawn and waits for the same filter-ready message.
If live attach cannot establish protection, attach mode force-stops and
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


def suspend_process(adb: str, device_id: str, pid: int) -> bool:
    """Group-stop a live process; return whether this guard owns the stop."""
    initial_state = process_state(adb, device_id, pid)
    if initial_state is None:
        raise RuntimeError(f"cannot read state for target PID {pid}")
    if initial_state in {"T", "t"}:
        return False

    adb_signal(adb, device_id, pid, "STOP")
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        state = process_state(adb, device_id, pid)
        if state == "T":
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
    if args.mode == "attach" and args.pid is None:
        parser.error("--pid is required in attach mode")
    if not args.script.is_file():
        parser.error(f"script does not exist: {args.script}")
    if not args.guard_script.is_file():
        parser.error(f"seccomp bootstrap script does not exist: {args.guard_script}")

    stopped_targets: dict[int, bool] = {}
    if args.mode == "attach":
        try:
            main_pid = int(args.pid)
            stopped_targets[main_pid] = suspend_process(
                args.adb, args.device, main_pid
            )
            emit(
                "process_suspended",
                pid=main_pid,
                state=process_state(args.adb, args.device, main_pid),
                owned=stopped_targets[main_pid],
            )
        except Exception as error:
            emit("suspend_error", pid=args.pid, error=str(error))
            return 1

    def resume_stopped_targets() -> None:
        for pid, owned in list(stopped_targets.items()):
            if owned:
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

    try:
        # In attach mode, suspending the target above is intentionally done
        # before loading Frida's native binding. Keep this import below that
        # safety step so its startup cost cannot consume the app's kill window.
        import frida

        device = frida.get_device(args.device, timeout=10)
    except Exception as error:
        resume_stopped_targets()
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

    def protect_process(pid: int, identifier: str | None, source_name: str) -> bool:
        ready = threading.Event()
        ready_record: dict[str, Any] = {}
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
            if int(ready_record.get("failed_threads", 1)) != 0:
                return False

            def on_message(message: dict[str, Any], data: bytes | None) -> None:
                if message.get("type") == "send":
                    emit(
                        "script_send",
                        pid=pid,
                        payload=message.get("payload"),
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
            emit("instrumentation_ready", pid=pid, identifier=identifier, source=source_name)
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
                emit("target_spawn_paused", pid=pid, identifier=identifier, path=path)
                try:
                    protect_process(pid, identifier, "spawn-gating")
                finally:
                    resume_gated_process(pid)
            finally:
                spawn_events.task_done()

    device.on("spawn-added", on_spawn_added)
    gating_enabled = False
    worker = threading.Thread(target=spawn_worker, name="frida-guard-spawns", daemon=True)
    worker_started = False
    try:
        if args.mode == "spawn":
            device.enable_spawn_gating()
            gating_enabled = True
            primary_pid = int(device.spawn([args.package]))
            emit("frida_spawned_pid", pid=primary_pid, package=args.package)
            worker.start()
            worker_started = True
            primary_ready = protect_process(primary_pid, args.package, "frida.spawn")
            try:
                device.resume(primary_pid)
                primary_resumed = True
                emit(
                    "process_resumed",
                    pid=primary_pid,
                    protection_ready=primary_ready,
                )
            except Exception as error:
                emit("resume_error", pid=primary_pid, error=str(error))
        else:
            main_pid = int(args.pid)
            protection_results: dict[int, bool] = {}
            target_names: dict[int, str | None] = {main_pid: args.package}
            emit("process_attach_start", pid=main_pid, identifier=args.package)
            protection_results[main_pid] = protect_process(
                main_pid, args.package, "live-attach"
            )
            emit(
                "process_attach_complete",
                pid=main_pid,
                protection_ready=protection_results[main_pid],
            )

            if not protection_results[main_pid]:
                # A live attach can lose the race before the first Frida agent
                # runs (for example, a SIGKILL was already queued while the
                # target was being stopped). Recover by restarting under
                # Frida's suspended-spawn path, which is the only point where
                # we can guarantee the bootstrap precedes app code.
                emit(
                    "attach_fallback_started",
                    old_pid=main_pid,
                    reason="live attach could not establish protection",
                )
                adb_force_stop(args.adb, args.device, args.package)
                stopped_targets.clear()
                try:
                    device.off("spawn-added", on_spawn_added)
                except Exception:
                    pass
                device = frida.get_device(args.device, timeout=10)
                device.on("spawn-added", on_spawn_added)
                device.enable_spawn_gating()
                gating_enabled = True
                primary_pid = int(device.spawn([args.package]))
                emit(
                    "attach_fallback_spawned_pid",
                    pid=primary_pid,
                    old_pid=main_pid,
                    package=args.package,
                )
                worker.start()
                worker_started = True
                protection_results[primary_pid] = protect_process(
                    primary_pid, args.package, "attach-fallback-spawn"
                )
                try:
                    device.resume(primary_pid)
                    primary_resumed = True
                    emit(
                        "process_resumed",
                        pid=primary_pid,
                        protection_ready=protection_results[primary_pid],
                    )
                except Exception as error:
                    emit("resume_error", pid=primary_pid, error=str(error))
                main_pid = primary_pid
            else:
                try:
                    processes = device.enumerate_processes()
                except Exception:
                    processes = []
                target_pids: set[int] = set()
                for process in processes:
                    identifier = getattr(process, "identifier", None)
                    name = getattr(process, "name", None)
                    if is_target(args.package, (identifier, name)):
                        pid = int(process.pid)
                        target_pids.add(pid)
                        target_names[pid] = identifier or name

                target_pids.add(main_pid)
                for pid in sorted(target_pids - {main_pid}):
                    try:
                        stopped_targets[pid] = suspend_process(
                            args.adb, args.device, pid
                        )
                        emit(
                            "process_suspended",
                            pid=pid,
                            state=process_state(args.adb, args.device, pid),
                            owned=stopped_targets[pid],
                        )
                    except Exception as error:
                        emit("suspend_error", pid=pid, error=str(error))

                for pid in sorted(target_pids - {main_pid}):
                    emit("process_attach_start", pid=pid, identifier=target_names.get(pid))
                    protection_results[pid] = protect_process(
                        pid, target_names.get(pid), "live-attach"
                    )
                    emit(
                        "process_attach_complete",
                        pid=pid,
                        protection_ready=protection_results[pid],
                    )

                # Attach while app leaders are stopped and spawn-gating is off.
                device.enable_spawn_gating()
                gating_enabled = True
                worker.start()
                worker_started = True
                resume_stopped_targets()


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
        resume_stopped_targets()
        if primary_pid is not None and not primary_resumed:
            try:
                device.resume(primary_pid)
                emit("process_resumed_after_error", pid=primary_pid)
            except Exception:
                pass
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
