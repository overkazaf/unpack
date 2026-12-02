#!/usr/bin/env python3
"""Device smoke check: require the guarded main process and activity to survive."""

from __future__ import annotations

import argparse
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
DEVICE = os.environ.get("FRIDA_DEVICE_ID", "CSX0218316004475")
PACKAGE = os.environ.get("FRIDA_PACKAGE", "com.swhysc.scyd")
HOOK = ROOT / "src/unpack/engines/frida_hook.js"
FRIDA_PYTHON = os.environ.get(
    "FRIDA_PYTHON", sys.executable
)
ADB = os.environ.get("ADB", "adb")


def adb_root(command: str, timeout: float = 20, allow_failure: bool = False) -> str:
    result = subprocess.run(
        [ADB, "-s", DEVICE, "shell", f"su -c '{command}'"],
        text=True,
        capture_output=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode and not allow_failure:
        raise RuntimeError(result.stderr.strip() or result.stdout.strip())
    return result.stdout.strip()


def current_main_pid() -> int | None:
    output = adb_root(f"pidof {PACKAGE}", allow_failure=True)
    match = re.search(r"\b\d+\b", output)
    return int(match.group()) if match else None


def pid_alive(pid: int) -> bool:
    result = subprocess.run(
        [ADB, "-s", DEVICE, "shell", f"su -c 'kill -0 {pid}'"],
        text=True,
        capture_output=True,
        timeout=10,
        check=False,
    )
    return result.returncode == 0


def app_is_resumed() -> bool:
    output = adb_root('dumpsys activity activities | grep -iE "Resumed:|ResumedActivity|topResumedActivity" | tail -1')
    return PACKAGE in output


def run(args: argparse.Namespace) -> int:
    adb_root(f"am force-stop {PACKAGE}")
    target_pid: int | None = None
    if args.mode == "attach":
        subprocess.run(
            [ADB, "-s", DEVICE, "shell", "monkey", "-p", PACKAGE, "1"],
            text=True,
            capture_output=True,
            timeout=30,
            check=True,
        )
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            target_pid = current_main_pid()
            if target_pid is not None:
                break
            time.sleep(0.2)
        if target_pid is None:
            raise RuntimeError("main app did not start before attach")

    if args.mode == "attach":
        guard_args = ["--mode", "attach", "--pid", str(target_pid)]
    else:
        guard_args = ["--mode", "spawn"]
    guard_command = [
        FRIDA_PYTHON,
        str(ROOT / "frida_guard.py"),
        *guard_args,
        "--script",
        str(HOOK),
    ]
    if args.mode == "spawn" or args.trace:
        command = [str(ROOT / "frida_trace.sh")]
        command += ["--spawn"] if args.mode == "spawn" else ["--attach", str(target_pid)]
        command += ["--", *guard_command]
    else:
        # Attach tests avoid tracefs setup latency: the target's in-process
        # killer can run before the guard starts if capture setup comes first.
        command = guard_command

    log_path = Path(args.log).expanduser() if args.log else Path.home() / ".tmp" / f"frida-survival-{args.mode}-{int(time.time())}.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("w", encoding="utf-8") as log:
        process = subprocess.Popen(
            command,
            cwd=ROOT,
            stdout=log,
            stderr=subprocess.STDOUT,
            start_new_session=True,
        )
        outcome = "survived"
        deadline = time.monotonic() + args.duration
        while time.monotonic() < deadline:
            log.flush()
            contents = log_path.read_text(encoding="utf-8", errors="replace")
            if args.mode == "spawn" and target_pid is None:
                match = re.search(r'"event": "frida_spawned_pid", "pid": (\d+)', contents)
                if match:
                    target_pid = int(match.group(1))
            if args.mode == "attach":
                fallback = re.search(
                    r'"event": "attach_fallback_spawned_pid", "pid": (\d+)',
                    contents,
                )
                if fallback:
                    target_pid = int(fallback.group(1))
            if target_pid is not None:
                awaiting_fallback_pid = (
                    args.mode == "attach"
                    and '"event": "attach_fallback_started"' in contents
                    and '"event": "attach_fallback_spawned_pid"' not in contents
                )
                expected_live_attach_failure = (
                    args.mode == "attach"
                    and '"event": "attach_fallback_started"' in contents
                )
                if not awaiting_fallback_pid and not pid_alive(target_pid):
                    outcome = "main PID exited during guard window"
                    break
                if (
                    not expected_live_attach_failure
                    and f'"event": "attach_or_load_error", "pid": {target_pid},' in contents
                ):
                    outcome = "Frida failed to attach/load before protection was ready"
                    break
            if process.poll() is not None:
                outcome = f"guard exited early ({process.returncode})"
                break
            time.sleep(0.2)

        if target_pid is None:
            guard_error = re.search(r'"event": "guard_error", "error": "([^"]+)', contents)
            outcome = (
                f"Frida guard failed before reporting a PID: {guard_error.group(1)}"
                if guard_error
                else "Frida did not report a spawned main PID"
            )
        elif outcome == "survived":
            contents = log_path.read_text(encoding="utf-8", errors="replace")
            ready = re.search(
                rf'"event": "protection_ready", "pid": {target_pid},.*?'
                rf'"protected_threads": ([1-9]\d*), "failed_threads": 0',
                contents,
            )
            if not ready:
                outcome = "main PID survived without a protection_ready event"
            elif not re.search(
                rf'"event": "instrumentation_ready", "pid": {target_pid},', contents
            ):
                outcome = "main PID was protected, but the extraction hook did not finish loading"
            elif not pid_alive(target_pid):
                outcome = "main PID exited before final verification"
            elif not app_is_resumed():
                outcome = "main PID survived but the app activity is not resumed"

        try:
            os.killpg(process.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=15)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                outcome = "guard controller did not exit after SIGINT/SIGTERM"
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    outcome += " or final SIGKILL"

    if outcome != "survived":
        adb_root(f"am force-stop {PACKAGE}")
        print(f"FAIL mode={args.mode} pid={target_pid} reason={outcome} log={log_path}")
        return 1
    print(f"PASS mode={args.mode} pid={target_pid} duration={args.duration}s log={log_path}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("spawn", "attach"))
    parser.add_argument("--duration", type=float, default=10)
    parser.add_argument("--log")
    parser.add_argument(
        "--trace",
        action="store_true",
        help="wrap attach mode in frida_trace.sh (use for already-paused/stable targets)",
    )
    args = parser.parse_args()
    if args.duration < 2:
        parser.error("--duration must be at least 2 seconds")
    return run(args)


if __name__ == "__main__":
    sys.exit(main())
