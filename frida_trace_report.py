#!/usr/bin/env python3
"""Report kernel task ancestry and signals alongside Frida observations."""

from __future__ import annotations

import argparse
import re
from collections import Counter
from collections import defaultdict
from pathlib import Path


KERNEL_EVENT = re.compile(
    r"^\s*(?P<comm>.*)-(?P<tid>\d+)\s+\[(?P<cpu>\d+)\].*?\s"
    r"(?P<timestamp>\d+\.\d+): "
    r"(?P<event>task_newtask|signal_generate|signal_deliver|sys_enter|sys_exit|sched_process_exit|tracing_mark_write): "
    r"(?P<payload>.*)$"
)
KEY_VALUE = re.compile(r"([A-Za-z_][A-Za-z_0-9]*)=([^\s]+)")
SYSCALL_ENTRY = re.compile(r"\bNR\s+(?P<nr>-?\d+)\s+\((?P<args>[^)]*)\)")
SYSCALL_EXIT = re.compile(r"\bNR\s+(?P<nr>-?\d+)\s*=\s*(?P<result>-?\d+)")
TRACE_STATS = re.compile(
    r"^# entries-in-buffer/entries-written:\s*(?P<retained>\d+)/(?P<written>\d+)"
)
FRIDA_PID = re.compile(r"spawned process pid=(\d+)")
FRIDA_TIMEOUT = re.compile(
    r"unexpectedly timed out while waiting for process with PID\s+(\d+)\s+to stop",
    re.IGNORECASE,
)
FRIDA_FAILURE = re.compile(r"Failed to (?:spawn|attach):\s*(.+)", re.IGNORECASE)
FRIDA_TERMINATED = re.compile(r"\bProcess terminated\b", re.IGNORECASE)
HOST_MONO_TIMESTAMP = re.compile(r"^\[host_mono_ns=(\d+)\]")
LOGCAT_EVENT = re.compile(
    r"^\s*(?P<timestamp>\d+\.\d+)\s+\d+\s+\d+\s+[A-Z]\s+"
    r"(?P<tag>am_proc_start|am_proc_died|am_crash|am_kill):\s*(?P<payload>.*)$"
)
FRIDA_THREAD = re.compile(r"\[thread\].*?process_pid=(\d+).*?tid=(\d+)")
FRIDA_CREATE = re.compile(
    r"\[thread-create\] api=(\S+) process_pid=(\d+) creator_tid=(\d+) (.*)"
)
SECCOMP_INSTALL = re.compile(
    r"\[sigkill-seccomp-bpf\] pid=(\d+) tid=(\d+) install_result=(-?\d+) "
    r"no_new_privs_result=(-?\d+) errno=(\d+)"
)
CLONE_THREAD = 0x00010000
SIGNAL_NAMES = {
    4: "SIGILL",
    5: "SIGTRAP",
    6: "SIGABRT",
    7: "SIGBUS",
    8: "SIGFPE",
    9: "SIGKILL",
    11: "SIGSEGV",
    15: "SIGTERM",
    31: "SIGSYS",
}
SIGNAL_SYSCALLS = {
    "arm64": {
        129: ("kill", 0, 1),
        130: ("tkill", 0, 1),
        131: ("tgkill", 0, 2),
        138: ("rt_sigqueueinfo", 0, 1),
        240: ("rt_tgsigqueueinfo", 0, 2),
        424: ("pidfd_send_signal", 0, 1),
    },
    "arm": {
        37: ("kill", 0, 1),
        178: ("rt_sigqueueinfo", 0, 1),
        238: ("tkill", 0, 1),
        268: ("tgkill", 0, 2),
        363: ("rt_tgsigqueueinfo", 0, 2),
        424: ("pidfd_send_signal", 0, 1),
    },
    "x64": {
        62: ("kill", 0, 1),
        129: ("rt_sigqueueinfo", 0, 1),
        200: ("tkill", 0, 1),
        234: ("tgkill", 0, 2),
        297: ("rt_tgsigqueueinfo", 0, 2),
        424: ("pidfd_send_signal", 0, 1),
    },
    "ia32": {
        37: ("kill", 0, 1),
        129: ("rt_sigqueueinfo", 0, 1),
        238: ("tkill", 0, 1),
        270: ("tgkill", 0, 2),
        335: ("rt_tgsigqueueinfo", 0, 2),
        424: ("pidfd_send_signal", 0, 1),
    },
}


def normalize_arch(arch: str) -> str:
    return {
        "arm64-v8a": "arm64",
        "aarch64": "arm64",
        "armeabi-v7a": "arm",
        "armeabi": "arm",
        "armv7l": "arm",
        "x86_64": "x64",
        "amd64": "x64",
        "x86": "ia32",
        "i686": "ia32",
    }.get(arch.lower(), arch.lower())


def parse_task_snapshot(
    path: Path | None,
) -> tuple[dict[int, dict[str, int | str]], dict[int, dict[str, int | str]]]:
    tasks: dict[int, dict[str, int | str]] = {}
    processes: dict[int, dict[str, int | str]] = {}
    if path is None:
        return tasks, processes

    current: dict[str, str] = {}

    def save_record() -> None:
        if not {"Pid", "Tgid", "PPid", "Name"}.issubset(current):
            return
        try:
            tid = int(current["Pid"])
            tgid = int(current["Tgid"])
            ppid = int(current["PPid"])
        except ValueError:
            return
        record: dict[str, int | str] = {
            "tid": tid,
            "tgid": tgid,
            "ppid": ppid,
            "comm": current["Name"],
        }
        tasks[tid] = record
        if tid == tgid or tgid not in processes:
            processes[tgid] = {"ppid": ppid, "comm": current["Name"]}

    for line in path.read_text(errors="replace").splitlines():
        if line.startswith("Name:") and current:
            save_record()
            current = {}
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        if key in {"Pid", "Tgid", "PPid", "Name"}:
            current[key] = value.strip()
    save_record()
    return tasks, processes


def infer_tgid(
    tid: int,
    created_tasks: dict[int, dict[str, int | str | None]],
    snapshot_tasks: dict[int, dict[str, int | str]] | None = None,
) -> int:
    seen: set[int] = set()
    current_tid = tid
    while current_tid not in seen:
        seen.add(current_tid)
        task = created_tasks.get(current_tid)
        if task is None:
            snapshot = (snapshot_tasks or {}).get(current_tid)
            if snapshot is not None:
                return int(snapshot["tgid"])
            return current_tid
        flags = task["clone_flags"]
        if not isinstance(flags, int) or not flags & CLONE_THREAD:
            return current_tid
        current_tid = int(task["creator_tid"])
    return current_tid


def process_ancestry(
    tgid: int,
    created_tasks: dict[int, dict[str, int | str | None]],
    snapshot_tasks: dict[int, dict[str, int | str]],
    snapshot_processes: dict[int, dict[str, int | str]],
) -> list[int]:
    ancestry = [tgid]
    seen = {tgid}
    current_tgid = tgid
    while True:
        task = created_tasks.get(current_tgid)
        if task is not None:
            flags = task["clone_flags"]
            if not isinstance(flags, int) or flags & CLONE_THREAD:
                return ancestry
            parent_tgid = infer_tgid(
                int(task["creator_tid"]), created_tasks, snapshot_tasks
            )
        else:
            process = snapshot_processes.get(current_tgid)
            if process is None:
                return ancestry
            parent_tgid = int(process["ppid"])
            if parent_tgid <= 0:
                return ancestry
        if parent_tgid in seen:
            return ancestry
        ancestry.append(parent_tgid)
        seen.add(parent_tgid)
        current_tgid = parent_tgid


def process_comm(
    tgid: int,
    created_tasks: dict[int, dict[str, int | str | None]],
    snapshot_processes: dict[int, dict[str, int | str]],
) -> str:
    created = created_tasks.get(tgid)
    if created is not None:
        return str(created.get("comm", "?"))
    snapshot = snapshot_processes.get(tgid)
    return str(snapshot["comm"]) if snapshot is not None else "?"


def print_task_hierarchy(
    mode: str,
    target_pid: int | None,
    package: str | None,
    created_tasks: dict[int, dict[str, int | str | None]],
    snapshot_tasks: dict[int, dict[str, int | str]],
    snapshot_processes: dict[int, dict[str, int | str]],
) -> None:
    print(f"Kernel task hierarchy (mode={mode}):")
    if target_pid is None:
        print("  Target PID is unknown; inspect the task snapshot and task_newtask records.")
        return

    target_threads = sorted(
        tid for tid, task in snapshot_tasks.items() if int(task["tgid"]) == target_pid
    )
    if target_threads:
        print(
            f"  Baseline: TGID={target_pid}, leader TID={target_pid}; "
            f"{len(target_threads)} TID(s) existed before Frida {mode}."
        )
        if len(target_threads) <= 32:
            print("  Baseline TIDs: " + ", ".join(map(str, target_threads)))
        else:
            print(
                "  Baseline TIDs: "
                + ", ".join(map(str, target_threads[:20]))
                + f", ... ({len(target_threads) - 20} more in the task snapshot)."
            )
    else:
        print(f"  No pre-Frida task snapshot entry for TGID={target_pid}.")

    leader_creation = created_tasks.get(target_pid)
    if leader_creation is not None:
        flags = leader_creation["clone_flags"]
        if isinstance(flags, int) and not flags & CLONE_THREAD:
            creator_tid = int(leader_creation["creator_tid"])
            creator_tgid = infer_tgid(creator_tid, created_tasks, snapshot_tasks)
            creator = snapshot_tasks.get(creator_tid)
            creator_creation = created_tasks.get(creator_tid)
            creator_comm = (
                str(creator["comm"])
                if creator is not None
                else str(creator_creation["comm"])
                if creator_creation is not None
                else str(leader_creation.get("creator_comm", "?"))
            )
            parent_process_comm = process_comm(
                creator_tgid, created_tasks, snapshot_processes
            )
            print(
                f"  Process creation: TGID={target_pid} was forked by TID={creator_tid} "
                f"(parent TGID={creator_tgid}/{parent_process_comm}, "
                f"creator comm={creator_comm}, "
                f"clone_flags=0x{flags:x}, CLONE_THREAD=false)."
            )
        else:
            print(
                f"  No process-leader fork record for TGID={target_pid}; "
                "the trace may have started after its creation."
            )
    elif target_threads:
        print(
            "  Process creation predates this trace window; the baseline records "
            "membership, not the historical creator of each thread."
        )

    ancestry = process_ancestry(
        target_pid, created_tasks, snapshot_tasks, snapshot_processes
    )
    if len(ancestry) > 1:
        labels = []
        for tgid in ancestry:
            comm = process_comm(tgid, created_tasks, snapshot_processes)
            if tgid == target_pid and mode == "spawn" and package:
                comm = package
            labels.append(f"{tgid}/{comm}")
        print("  Process ancestry (child TGID <- parent TGID): " + " <- ".join(labels))
    else:
        print("  Process ancestry is incomplete in the captured trace/snapshot.")

    known_processes = {target_pid}
    pending_processes = True
    while pending_processes:
        pending_processes = False
        for child_tgid, process in snapshot_processes.items():
            parent_tgid = int(process["ppid"])
            if child_tgid == target_pid or child_tgid in known_processes:
                continue
            if parent_tgid not in known_processes:
                continue
            child_thread_count = sum(
                int(task["tgid"]) == child_tgid for task in snapshot_tasks.values()
            )
            print(
                f"  Baseline child process TGID={child_tgid} "
                f"(comm={process['comm']}) <- parent TGID={parent_tgid}; "
                f"{child_thread_count} TID(s), creator event predates trace."
            )
            known_processes.add(child_tgid)
            pending_processes = True

    for tid, task in created_tasks.items():
        creator_tid = int(task["creator_tid"])
        creator_tgid = infer_tgid(creator_tid, created_tasks, snapshot_tasks)
        if creator_tgid not in known_processes:
            continue
        flags = task["clone_flags"]
        if isinstance(flags, int) and flags & CLONE_THREAD:
            task_kind = f"thread TID={tid} in TGID={creator_tgid}"
        elif isinstance(flags, int):
            task_kind = f"child process TGID={tid}"
            known_processes.add(tid)
        else:
            task_kind = f"task TID={tid} (TGID not inferred)"
        flag_text = "unknown" if not isinstance(flags, int) else f"0x{flags:x}"
        print(
            f"  task_newtask: {task_kind} <- creator TID={creator_tid} "
            f"(TGID={creator_tgid}, comm={task.get('creator_comm', '?')}); "
            f"child comm={task.get('comm', '?')}, clone_flags={flag_text}."
        )


def parse_fields(payload: str) -> dict[str, str]:
    return dict(KEY_VALUE.findall(payload))


def parse_clone_flags(value: str | None) -> int | None:
    if value is None:
        return None
    try:
        return int(value, 0 if value.lower().startswith("0x") else 16)
    except ValueError:
        return None


def parse_logcat_events(path: Path | None) -> list[dict[str, int | float | str]]:
    if path is None or not path.exists():
        return []
    events: list[dict[str, int | float | str]] = []
    for line in path.read_text(errors="replace").splitlines():
        match = LOGCAT_EVENT.match(line)
        if match is None:
            continue
        event: dict[str, int | float | str] = {
            "timestamp": float(match.group("timestamp")),
            "tag": match.group("tag"),
            "payload": match.group("payload"),
        }
        payload = match.group("payload")
        if payload.startswith("[") and "]" in payload:
            values = payload[1 : payload.index("]")].split(",")
            if len(values) > 3:
                try:
                    event["pid"] = int(values[1].strip())
                except ValueError:
                    pass
                event["process"] = values[3].strip()
        events.append(event)
    return events


def align_host_monotonic(
    host_ns: int,
    metadata: dict[str, str],
    markers: dict[str, float],
) -> tuple[float, float] | None:
    samples: list[tuple[float, float, float]] = []
    for label in ("start", "end"):
        try:
            before = int(metadata[f"host_sync_{label}_before_ns"])
            after = int(metadata[f"host_sync_{label}_after_ns"])
            trace_time = markers[f"host_sync_{label}"]
        except (KeyError, ValueError):
            continue
        midpoint = (before + after) / 2_000_000_000
        uncertainty = (after - before) / 2_000_000_000 + 0.000001
        samples.append((midpoint, trace_time, uncertainty))

    if not samples:
        return None
    host_seconds = host_ns / 1_000_000_000
    if len(samples) == 1 or samples[0][0] == samples[-1][0]:
        host_sync, trace_sync, uncertainty = samples[0]
        return trace_sync + host_seconds - host_sync, uncertainty

    host_start, trace_start, uncertainty_start = samples[0]
    host_end, trace_end, uncertainty_end = samples[-1]
    rate = (trace_end - trace_start) / (host_end - host_start)
    aligned = trace_start + (host_seconds - host_start) * rate
    uncertainty = max(uncertainty_start, uncertainty_end) + 0.000001
    return aligned, uncertainty


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("frida_log", type=Path)
    parser.add_argument("kernel_log", type=Path)
    parser.add_argument("device_abi", nargs="?", default="")
    parser.add_argument("--mode", choices=("spawn", "attach"), default="spawn")
    parser.add_argument("--target-pid", type=int)
    parser.add_argument("--tasks", type=Path, help="pre-Frida /proc task snapshot")
    parser.add_argument("--package", help="package name used for spawn fallback matching")
    parser.add_argument("--logcat", type=Path, help="monotonic Android events-buffer capture")
    parser.add_argument("--metadata", type=Path, help="host/device capture metadata")
    parser.add_argument(
        "--verbose-timeline",
        action="store_true",
        help="include every captured app task creation and exit in the unified timeline",
    )
    args = parser.parse_args()

    frida_path = args.frida_log
    kernel_path = args.kernel_log
    arch = normalize_arch(args.device_abi) if args.device_abi else ""
    frida_lines = frida_path.read_text(errors="replace").splitlines()
    kernel_lines = kernel_path.read_text(errors="replace").splitlines()
    snapshot_tasks, snapshot_processes = parse_task_snapshot(args.tasks)
    logcat_events = parse_logcat_events(args.logcat)
    metadata: dict[str, str] = {}
    if args.metadata is not None and args.metadata.exists():
        for line in args.metadata.read_text(errors="replace").splitlines():
            if "=" in line:
                key, value = line.split("=", 1)
                metadata[key] = value

    trace_stats = next(
        (
            (int(match.group("retained")), int(match.group("written")))
            for line in kernel_lines
            if (match := TRACE_STATS.match(line)) is not None
        ),
        None,
    )
    trace_overrun = (
        trace_stats[1] - trace_stats[0]
        if trace_stats is not None and trace_stats[1] > trace_stats[0]
        else 0
    )

    hook_process_pid = None
    timeout_pid = None
    frida_failure = None
    frida_error_host_ns = None
    observed_threads: dict[int, set[int]] = defaultdict(set)
    creation_calls: dict[tuple[int, int], list[tuple[str, str]]] = defaultdict(list)
    seccomp_results: dict[tuple[int, int], tuple[int, int, int]] = {}
    for line in frida_lines:
        host_time = HOST_MONO_TIMESTAMP.match(line)
        if match := FRIDA_PID.search(line):
            hook_process_pid = int(match.group(1))
        if match := FRIDA_TIMEOUT.search(line):
            timeout_pid = int(match.group(1))
            frida_failure = f"spawn stop timeout while waiting for PID {timeout_pid}"
            if host_time is not None:
                frida_error_host_ns = int(host_time.group(1))
        elif match := FRIDA_FAILURE.search(line):
            frida_failure = match.group(1).strip()
            if host_time is not None:
                frida_error_host_ns = int(host_time.group(1))
        if match := FRIDA_THREAD.search(line):
            observed_threads[int(match.group(1))].add(int(match.group(2)))
        if match := FRIDA_CREATE.search(line):
            api, process_pid, creator_tid, details = match.groups()
            creation_calls[(int(process_pid), int(creator_tid))].append((api, details))
        if match := SECCOMP_INSTALL.search(line):
            pid, tid, install_result, no_new_privs_result, install_errno = map(
                int, match.groups()
            )
            seccomp_results[(pid, tid)] = (
                install_result,
                no_new_privs_result,
                install_errno,
            )

    created_tasks: dict[int, dict[str, int | float | str | None]] = {}
    sigkills: list[dict[str, int | float | str]] = []
    sigabrt_signals: list[dict[str, int | float | str]] = []
    signal_generations: list[dict[str, int | float | str]] = []
    signal_syscalls: list[dict[str, int | float | str]] = []
    sigkill_syscalls: list[dict[str, int | float | str]] = []
    signal_deliveries: list[dict[str, int | float | str]] = []
    process_exits: list[dict[str, int | float | str]] = []
    sync_markers: dict[str, float] = {}
    pending_syscalls: dict[int, list[dict[str, int | float | str]]] = defaultdict(list)
    for line in kernel_lines:
        match = KERNEL_EVENT.match(line)
        if not match:
            continue
        fields = parse_fields(match.group("payload"))
        current_tid = int(match.group("tid"))
        timestamp = float(match.group("timestamp"))
        event_name = match.group("event")
        if event_name == "tracing_mark_write":
            marker = match.group("payload").strip()
            if marker.startswith("host_sync_"):
                sync_markers[marker] = timestamp
        elif event_name == "task_newtask":
            child_pid = fields.get("pid")
            if child_pid is None:
                continue
            created_tasks[int(child_pid)] = {
                "creator_tid": current_tid,
                "creator_comm": match.group("comm").strip(),
                "comm": fields.get("comm", "?"),
                "clone_flags": parse_clone_flags(fields.get("clone_flags")),
                "timestamp": timestamp,
            }
        elif event_name == "sys_enter":
            syscall_match = SYSCALL_ENTRY.search(match.group("payload"))
            if syscall_match is None:
                continue
            syscall_nr = int(syscall_match.group("nr"))
            syscall_info = SIGNAL_SYSCALLS.get(arch, {}).get(syscall_nr)
            if syscall_info is None:
                continue
            try:
                syscall_args = [
                    int(value.strip(), 16)
                    for value in syscall_match.group("args").split(",")
                ]
            except ValueError:
                continue
            name, target_index, signal_index = syscall_info
            if len(syscall_args) <= max(target_index, signal_index):
                continue
            signal_number = syscall_args[signal_index]
            if signal_number not in SIGNAL_NAMES:
                continue
            target = syscall_args[target_index]
            if name == "kill":
                target &= 0xFFFFFFFF
                if target & 0x80000000:
                    target -= 0x100000000
            syscall_event = {
                "sender_tid": current_tid,
                "syscall_nr": syscall_nr,
                "syscall_name": name,
                "target": target,
                "target_label": {
                    "kill": "pid_or_pgrp",
                    "tkill": "tid",
                    "tgkill": "tgid",
                    "rt_sigqueueinfo": "pid_or_pgrp",
                    "rt_tgsigqueueinfo": "tgid",
                    "pidfd_send_signal": "pidfd",
                }.get(name, "target"),
                "signal": signal_number,
                "timestamp": timestamp,
                "result": "not captured",
            }
            if name in {"tgkill", "rt_tgsigqueueinfo"} and len(syscall_args) > 1:
                syscall_event["target_tid"] = syscall_args[1]
            signal_syscalls.append(syscall_event)
            if signal_number == 9:
                sigkill_syscalls.append(syscall_event)
            pending_syscalls[current_tid].append(syscall_event)
        elif event_name == "sys_exit":
            exit_match = SYSCALL_EXIT.search(match.group("payload"))
            if exit_match is None:
                continue
            syscall_nr = int(exit_match.group("nr"))
            syscall_result = int(exit_match.group("result"))
            waiting = pending_syscalls.get(current_tid, [])
            for index in range(len(waiting) - 1, -1, -1):
                syscall_event = waiting[index]
                if int(syscall_event["syscall_nr"]) == syscall_nr:
                    syscall_event["result"] = syscall_result
                    syscall_event["exit_timestamp"] = timestamp
                    del waiting[index]
                    break
        elif event_name == "signal_deliver" and fields.get("sig") is not None:
            signal_deliveries.append(
                {
                    "timestamp": timestamp,
                    "target_tid": current_tid,
                    "comm": match.group("comm").strip(),
                    "signal": int(fields["sig"]),
                    "handler": fields.get("sa_handler", "?"),
                    "flags": fields.get("sa_flags", "?"),
                }
            )
        elif event_name == "sched_process_exit":
            process_exits.append(
                {
                    "timestamp": timestamp,
                    "tid": int(fields.get("pid", current_tid)),
                    "comm": fields.get("comm", match.group("comm").strip()),
                }
            )
        elif event_name == "signal_generate" and fields.get("sig") is not None and fields.get("pid") is not None:
            signal_event = {
                "timestamp": timestamp,
                "sender_tid": current_tid,
                "sender_comm": match.group("comm").strip(),
                "target_pid": int(fields["pid"]),
                "target_comm": fields.get("comm", "?"),
                "signal": int(fields["sig"]),
                "group": fields.get("grp", "?"),
                "result": fields.get("res", "?"),
            }
            signal_generations.append(signal_event)
            if fields["sig"] == "9":
                sigkills.append(signal_event)
            elif fields["sig"] == "6":
                sigabrt_signals.append(signal_event)

    spawned_pid = None
    target_pid = args.target_pid or timeout_pid or hook_process_pid
    target_source = (
        "command line"
        if args.target_pid is not None
        else "Frida timeout message"
        if timeout_pid is not None
        else "Frida hook"
        if hook_process_pid is not None
        else "unresolved"
    )
    if target_pid is not None and args.mode == "spawn":
        spawned_pid = target_pid
    if target_pid is None and args.package:
        process_starts = [
            (float(event["timestamp"]), int(event["pid"]))
            for event in logcat_events
            if event.get("tag") == "am_proc_start"
            and event.get("process") == args.package
            and "pid" in event
        ]
        leader_creations = [
            (float(task["timestamp"]), tid)
            for tid, task in created_tasks.items()
            if str(task.get("comm")) == args.package
            and isinstance(task.get("clone_flags"), int)
            and not int(task["clone_flags"]) & CLONE_THREAD
        ]
        candidates = [pid for _, pid in sorted(process_starts)]
        if not candidates:
            candidates = [pid for _, pid in sorted(leader_creations)]
        if candidates:
            target_pid = candidates[0]
            target_source = "monotonic ActivityManager/task_newtask package match"

    print(
        f"Instrumented target PID ({target_source}): "
        f"{target_pid if target_pid is not None else 'not found'}"
    )
    if frida_failure:
        print(f"Frida error: {frida_failure}")
        if frida_error_host_ns is not None:
            aligned = align_host_monotonic(frida_error_host_ns, metadata, sync_markers)
            if aligned is None:
                print(f"Frida error host monotonic timestamp: {frida_error_host_ns}")
            else:
                device_time, uncertainty = aligned
                print(
                    f"Frida error aligned to trace_clock=mono: ~{device_time:.6f} "
                    f"+/- {uncertainty:.6f}s (ADB marker bracket estimate)"
                )
    if FRIDA_TERMINATED.search("\n".join(frida_lines)):
        print("Frida CLI observation: target process terminated while the session was active.")
    if args.tasks is not None:
        print(
            f"Kernel baseline snapshot: {len(snapshot_tasks)} TIDs across "
            f"{len(snapshot_processes)} TGIDs ({args.tasks})"
        )
    if trace_stats is not None:
        retained, written = trace_stats
        print(
            f"Kernel trace ring: {retained} records retained, {written} written"
            + (f" (at least {trace_overrun} older records overwritten)" if trace_overrun else "")
        )
    if args.metadata is not None and args.metadata.exists():
        print("Capture metadata:")
        for line in args.metadata.read_text(errors="replace").splitlines():
            print(f"  {line}")
    print_task_hierarchy(
        args.mode,
        target_pid,
        args.package,
        created_tasks,
        snapshot_tasks,
        snapshot_processes,
    )

    tracked_tgids = {target_pid} if target_pid is not None else set()
    if args.package:
        tracked_tgids.update(
            int(event["pid"])
            for event in logcat_events
            if event.get("tag") == "am_proc_start"
            and event.get("process")
            and (
                str(event["process"]) == args.package
                or str(event["process"]).startswith(args.package + ":")
            )
            and "pid" in event
        )
        tracked_tgids.update(
            tid
            for tid, task in created_tasks.items()
            if str(task.get("comm")) == args.package
            or str(task.get("comm", "")).startswith(args.package + ":")
            if isinstance(task.get("clone_flags"), int)
            and not int(task["clone_flags"]) & CLONE_THREAD
        )

    def belongs_to_capture(tid: int) -> bool:
        return infer_tgid(tid, created_tasks, snapshot_tasks) in tracked_tgids

    def syscall_is_relevant(event: dict[str, int | float | str]) -> bool:
        sender_tid = int(event["sender_tid"])
        target = int(event["target"])
        return (
            belongs_to_capture(sender_tid)
            or abs(target) in tracked_tgids
            or any(
                int(generated["sender_tid"]) == sender_tid
                and int(generated["signal"]) == int(event["signal"])
                and int(generated["target_pid"]) in tracked_tgids
                and abs(float(generated["timestamp"]) - float(event["timestamp"])) <= 0.05
                for generated in signal_generations
            )
        )

    # Keep the default timeline readable while retaining the ancestry needed to
    # explain each signal sender and each app process leader. The raw trace and
    # --verbose-timeline preserve the complete event stream for deeper analysis.
    relevant_tids: set[int] = set()
    relevant_tids.update(tracked_tgids)
    for event in signal_generations:
        sender_tid = int(event["sender_tid"])
        if belongs_to_capture(sender_tid) or int(event["target_pid"]) in tracked_tgids:
            relevant_tids.add(sender_tid)
    for event in signal_deliveries:
        tid = int(event["target_tid"])
        if belongs_to_capture(tid) and (tid in tracked_tgids or tid in relevant_tids):
            relevant_tids.add(tid)
    for tid, task in created_tasks.items():
        flags = task.get("clone_flags")
        child_comm = str(task.get("comm", ""))
        if (
            tid in tracked_tgids
            or (
                isinstance(flags, int)
                and not flags & CLONE_THREAD
                and args.package
                and (child_comm == args.package or child_comm.startswith(args.package + ":"))
            )
        ):
            relevant_tids.add(tid)
    for process_pid, creator_tid in creation_calls:
        if process_pid in tracked_tgids:
            relevant_tids.add(creator_tid)
    for process_pid, tids in observed_threads.items():
        if process_pid in tracked_tgids:
            relevant_tids.update(tids)
    for process_pid, tid in seccomp_results:
        if process_pid in tracked_tgids:
            relevant_tids.add(tid)

    ancestry_frontier = list(relevant_tids)
    while ancestry_frontier:
        tid = ancestry_frontier.pop()
        task = created_tasks.get(tid)
        if task is None:
            continue
        creator_tid = int(task["creator_tid"])
        if creator_tid not in relevant_tids:
            relevant_tids.add(creator_tid)
            ancestry_frontier.append(creator_tid)

    timeline_lines: list[tuple[float, str]] = []
    for tid, task in created_tasks.items():
        creator_tid = int(task["creator_tid"])
        creator_tgid = infer_tgid(creator_tid, created_tasks, snapshot_tasks)
        child_tgid = infer_tgid(tid, created_tasks, snapshot_tasks)
        child_comm = str(task.get("comm", "?"))
        if not (
            child_tgid in tracked_tgids
            or creator_tgid in tracked_tgids
            or (args.package and (child_comm == args.package or child_comm.startswith(args.package + ":")))
        ):
            continue
        flags = task.get("clone_flags")
        is_thread = isinstance(flags, int) and bool(flags & CLONE_THREAD)
        if not args.verbose_timeline and is_thread and tid not in relevant_tids:
            continue
        kind = f"thread TID {tid} in TGID {creator_tgid}" if is_thread else f"process leader TGID {tid}"
        flag_text = "unknown" if not isinstance(flags, int) else f"0x{flags:x}"
        timeline_lines.append(
            (
                float(task.get("timestamp", 0.0)),
                f"task_newtask: {kind}, creator TID {creator_tid}/TGID {creator_tgid}, "
                f"comm={child_comm}, clone_flags={flag_text}",
            )
        )

    for event in signal_syscalls:
        sender_tid = int(event["sender_tid"])
        target = int(event["target"])
        if not syscall_is_relevant(event):
            continue
        signal_number = int(event["signal"])
        signal_label = SIGNAL_NAMES.get(signal_number, f"signal {signal_number}")
        result = event.get("result", "not captured")
        if isinstance(result, int) and result < 0:
            result_text = f"return {result} (errno={-result})"
        else:
            result_text = f"return {result}"
        timeline_lines.append(
            (
                float(event["timestamp"]),
                f"syscall: TID {sender_tid}/TGID {infer_tgid(sender_tid, created_tasks, snapshot_tasks)} "
                f"{event['syscall_name']}({event['target_label']}={target}"
                + (f", tid={event['target_tid']}" if "target_tid" in event else "")
                + f", sig={signal_label}); {result_text}",
            )
        )

    for event in signal_generations:
        sender_tid = int(event["sender_tid"])
        target = int(event["target_pid"])
        if not (belongs_to_capture(sender_tid) or target in tracked_tgids):
            continue
        signal_number = int(event["signal"])
        timeline_lines.append(
            (
                float(event["timestamp"]),
                f"signal_generate: TID {sender_tid}/TGID {infer_tgid(sender_tid, created_tasks, snapshot_tasks)} "
                f"-> PID {target} ({event['target_comm']}), {SIGNAL_NAMES[signal_number]}, "
                f"grp={event['group']} res={event['result']}",
            )
        )

    for event in signal_deliveries:
        target_tid = int(event["target_tid"])
        if not belongs_to_capture(target_tid) or (
            not args.verbose_timeline and target_tid not in relevant_tids
        ):
            continue
        signal_number = int(event["signal"])
        timeline_lines.append(
            (
                float(event["timestamp"]),
                f"signal_deliver: TID {target_tid}/TGID {infer_tgid(target_tid, created_tasks, snapshot_tasks)} "
                f"{SIGNAL_NAMES.get(signal_number, f'signal {signal_number}')}, "
                f"handler={event['handler']} flags={event['flags']}",
            )
        )

    for event in process_exits:
        tid = int(event["tid"])
        if belongs_to_capture(tid) and (args.verbose_timeline or tid in relevant_tids):
            timeline_lines.append(
                (
                    float(event["timestamp"]),
                    f"sched_process_exit: TID {tid}/TGID {infer_tgid(tid, created_tasks, snapshot_tasks)} "
                    f"comm={event['comm']}",
                )
            )

    summarized_group_exits: set[int] = set()
    if not args.verbose_timeline:
        for event in signal_generations:
            target = int(event["target_pid"])
            if (
                int(event["signal"]) != 9
                or str(event["group"]) != "1"
                or str(event["result"]) != "0"
                or target not in tracked_tgids
                or target in summarized_group_exits
            ):
                continue
            group_exits = [
                exit_event
                for exit_event in process_exits
                if infer_tgid(int(exit_event["tid"]), created_tasks, snapshot_tasks) == target
                and float(exit_event["timestamp"]) >= float(event["timestamp"])
            ]
            if len(group_exits) > 5:
                first_exit = min(float(item["timestamp"]) for item in group_exits)
                last_exit = max(float(item["timestamp"]) for item in group_exits)
                timeline_lines.append(
                    (
                        float(event["timestamp"]),
                        f"group-exit summary: {len(group_exits)} TIDs in TGID {target} "
                        f"exited from {first_exit:.6f} to {last_exit:.6f} after SIGKILL; "
                        "per-TID events remain in the kernel trace",
                    )
                )
                summarized_group_exits.add(target)

    for event in logcat_events:
        process = str(event.get("process", ""))
        pid = int(event.get("pid", -1))
        if pid in tracked_tgids or (
            args.package and (process == args.package or process.startswith(args.package + ":"))
        ):
            timeline_lines.append(
                (
                    float(event["timestamp"]),
                    f"logcat {event['tag']}: PID={pid} process={process} {event['payload']}",
                )
            )

    if timeline_lines:
        print("Unified device-monotonic timeline:")
        ordered_timeline = sorted(timeline_lines, key=lambda item: item[0])
        if not args.verbose_timeline:
            repeated_signals: dict[str, list[tuple[float, str]]] = defaultdict(list)
            compact_timeline: list[tuple[float, str]] = []
            for item in ordered_timeline:
                description = item[1]
                if description.startswith(("signal_generate:", "signal_deliver:")):
                    repeated_signals[description].append(item)
                else:
                    compact_timeline.append(item)
            for description, records in repeated_signals.items():
                if len(records) <= 6:
                    compact_timeline.extend(records)
                    continue
                first_time, last_time = records[0][0], records[-1][0]
                compact_timeline.append(
                    (
                        first_time,
                        f"{description} (first of {len(records)} matching records)",
                    )
                )
                compact_timeline.append(
                    (
                        last_time,
                        f"signal repetition summary: {len(records)} matching records from "
                        f"{first_time:.6f} to {last_time:.6f}",
                    )
                )
            ordered_timeline = sorted(compact_timeline, key=lambda item: item[0])
        for timestamp, description in ordered_timeline:
            print(f"  {timestamp:.6f} {description}")

    target_sigkills = [
        event for event in sigkills if target_pid is not None and int(event["target_pid"]) == target_pid
    ]
    target_exits = [
        event
        for event in process_exits
        if target_pid is not None and infer_tgid(int(event["tid"]), created_tasks, snapshot_tasks) == target_pid
    ]
    target_leader_exits = [
        event for event in target_exits if int(event["tid"]) == target_pid
    ]
    target_exit_time = min(
        (float(event["timestamp"]) for event in target_leader_exits or target_exits),
        default=None,
    )
    target_sigkills_before_exit = [
        event
        for event in target_sigkills
        if str(event["result"]) == "0"
        and (target_exit_time is None or float(event["timestamp"]) <= target_exit_time)
    ]
    target_sigkills_after_exit = [
        event
        for event in target_sigkills
        if str(event["result"]) == "0"
        and target_exit_time is not None
        and float(event["timestamp"]) > target_exit_time
    ]
    target_aborts_before_exit = [
        event
        for event in sigabrt_signals
        if target_pid is not None
        and int(event["target_pid"]) == target_pid
        and str(event["result"]) == "0"
        and (target_exit_time is None or float(event["timestamp"]) <= target_exit_time)
    ]
    default_abrt_delivery = any(
        target_pid is not None
        and int(event["target_tid"]) == target_pid
        and int(event["signal"]) == 6
        and str(event["handler"]).lower() in {"0", "0x0", "(nil)"}
        and (target_exit_time is None or float(event["timestamp"]) <= target_exit_time)
        for event in signal_deliveries
    )
    target_fatal_deliveries = [
        event
        for event in signal_deliveries
        if target_pid is not None
        and infer_tgid(int(event["target_tid"]), created_tasks, snapshot_tasks) == target_pid
        and int(event["signal"]) in {4, 6, 7, 8, 9, 11, 31}
        and str(event["handler"]).lower() in {"0", "0x0", "(nil)"}
        and (target_exit_time is None or float(event["timestamp"]) <= target_exit_time)
    ]
    if target_aborts_before_exit and target_exit_time is not None:
        abort_event = min(target_aborts_before_exit, key=lambda event: float(event["timestamp"]))
        sender = int(abort_event["sender_tid"])
        sender_in_group = infer_tgid(sender, created_tasks, snapshot_tasks) == target_pid
        origin = "an in-group SIGABRT" if sender_in_group else "SIGABRT"
        delivery = " with the default disposition" if default_abrt_delivery else ""
        print(
            f"Target exit sequence: {origin} was generated at "
            f"{float(abort_event['timestamp']):.6f}{delivery} before target exit at "
            f"{target_exit_time:.6f}."
        )
    if target_sigkills_after_exit:
        first_post_exit_kill = min(
            target_sigkills_after_exit, key=lambda event: float(event["timestamp"])
        )
        print(
            f"Post-exit SIGKILL: first matching generation was at "
            f"{float(first_post_exit_kill['timestamp']):.6f}, after target exit at "
            f"{target_exit_time:.6f}; it cannot explain the earlier exit."
        )
    if frida_failure:
        failure_kind = (
            "spawn timeout"
            if FRIDA_TIMEOUT.search(" ".join(frida_lines))
            else f"{args.mode} failure"
        )
        if target_sigkills_before_exit and target_exit_time is not None:
            in_group_sender = any(
                infer_tgid(int(event["sender_tid"]), created_tasks, snapshot_tasks) == target_pid
                for event in target_sigkills_before_exit
            )
            cause = "an in-group SIGKILL was accepted before target exit" if in_group_sender else "an external SIGKILL was accepted before target exit"
            print(f"Assessment: {cause}; this is a strong candidate for the observed Frida {failure_kind}.")
        elif target_fatal_deliveries and target_exit_time is not None:
            first_fatal = min(target_fatal_deliveries, key=lambda event: float(event["timestamp"]))
            print(
                f"Assessment: {SIGNAL_NAMES[int(first_fatal['signal'])]} reached TID "
                f"{first_fatal['target_tid']} with its default disposition before target exit; "
                f"this fatal-signal path is a strong candidate for the Frida {failure_kind}."
            )
        elif target_sigkills_after_exit:
            print(
                "Assessment: the observed target SIGKILL was generated only after the "
                "target exited; it is cleanup evidence, not the cause of that earlier exit."
            )
        elif not target_exits and not target_sigkills:
            if trace_overrun:
                print(
                    "Assessment: no target SIGKILL or exit is present in the retained trace, "
                    "but ring-buffer overwrites make absence inconclusive."
                )
            else:
                print(
                    f"Assessment: no target SIGKILL or exit is present in this trace; investigate "
                    f"the Frida {failure_kind}, transport/version, or trace coverage next."
                )
        else:
            print(f"Assessment: trace evidence does not establish what caused the Frida {failure_kind}.")

    if sigabrt_signals:
        print(f"SIGABRT signal_generate records captured: {len(sigabrt_signals)}")
        for event in sigabrt_signals:
            print(
                f"- sender tid={event['sender_tid']} ({event['sender_comm']}) -> "
                f"target pid={event['target_pid']} ({event['target_comm']}), "
                f"group={event['group']} result={event['result']}"
            )
        abort_only_calls = [
            event
            for event in signal_syscalls
            if int(event["signal"]) == 6
            and not any(
                int(generated["sender_tid"]) == int(event["sender_tid"])
                and int(generated["signal"]) == 6
                and abs(float(generated["timestamp"]) - float(event["timestamp"])) <= 0.05
                and (
                    int(generated["target_pid"]) == int(event["target"])
                    or int(event.get("target_tid", -1)) == int(generated["target_pid"])
                    or event["target_label"] == "pidfd"
                )
                for generated in sigabrt_signals
            )
        ]
        if abort_only_calls:
            print("SIGABRT syscall entries without a nearby SIGABRT signal_generate event:")
            for event in abort_only_calls:
                print(
                    f"- sender tid={event['sender_tid']} "
                    f"{event['syscall_name']}({event['target_label']}={event['target']}, "
                    "sig=SIGABRT)"
                )
    if not sigkills:
        print("No SIGKILL signal_generate events captured.")
        for event in sigkill_syscalls:
            if not syscall_is_relevant(event):
                continue
            print(
                f"- sender tid={event['sender_tid']} "
                f"{event['syscall_name']}({event['target_label']}={event['target']}, sig=SIGKILL); "
                "no signal_generate record (could be denied or otherwise fail)"
            )
        return 0

    grouped_sigkills: dict[tuple[int, int, str, str, str], int] = Counter(
        (
            int(event["sender_tid"]),
            int(event["target_pid"]),
            str(event["target_comm"]),
            str(event["group"]),
            str(event["result"]),
        )
        for event in sigkills
    )
    print(f"SIGKILL records captured: {len(sigkills)} ({len(grouped_sigkills)} unique sender/target/result groups)")
    for key, count in grouped_sigkills.items():
        sender, target, target_comm, group, result = key
        event = next(
            item
            for item in sigkills
            if int(item["sender_tid"]) == sender
            and int(item["target_pid"]) == target
            and str(item["group"]) == group
            and str(item["result"]) == result
        )
        sender = int(event["sender_tid"])
        target = int(event["target_pid"])
        sender_creation = created_tasks.get(sender)
        sender_comm = (
            str(sender_creation["comm"])
            if sender_creation is not None
            else str(event["sender_comm"])
        )
        sender_processes = [
            process_pid
            for process_pid, tids in observed_threads.items()
            if sender in tids
        ]
        sender_seen_in_target = target in sender_processes
        sender_tgid = infer_tgid(sender, created_tasks, snapshot_tasks)
        sender_in_target_group = sender_tgid == target
        creation = created_tasks.get(sender)
        creator_is_target_thread = False
        flags = None
        if creation:
            creator = int(creation["creator_tid"])
            flags = creation["clone_flags"]
            creator_is_target_thread = (
                creator == target
                or creator in observed_threads.get(target, set())
                or infer_tgid(creator, created_tasks, snapshot_tasks) == target
            )
        created_as_target_thread = (
            creation is not None
            and flags is not None
            and bool(flags & CLONE_THREAD)
            and creator_is_target_thread
        )
        self_signal = (
            sender == target
            or sender_seen_in_target
            or sender_in_target_group
            or created_as_target_thread
        )

        seccomp_status = None
        seccomp_source_tid = sender
        if target == spawned_pid:
            seen: set[int] = set()
            current_tid = sender
            while current_tid not in seen:
                seen.add(current_tid)
                seccomp_status = seccomp_results.get((target, current_tid))
                if seccomp_status is not None:
                    seccomp_source_tid = current_tid
                    break
                parent_task = created_tasks.get(current_tid)
                if parent_task is None:
                    break
                current_tid = int(parent_task["creator_tid"])

        print(
            f"- sender tid={sender} ({sender_comm}) -> "
            f"target pid={target} ({event['target_comm']}), "
            f"group={event['group']} result={event['result']} records={count}"
        )
        if sender_processes:
            print(
                "  Frida observer: sender TID was observed in process(es) "
                + ", ".join(map(str, sender_processes))
                + "."
            )
        if sender_in_target_group:
            print(
                f"  Kernel task map: sender TID={sender} belongs to target TGID={target}."
            )
        elif target == spawned_pid:
            print("  Frida output: sender TID is absent from captured thread records before exit.")
        if creation:
            is_thread = flags is not None and bool(flags & CLONE_THREAD)
            flag_text = "unknown" if flags is None else f"0x{flags:x}"
            print(
                f"  task_newtask: sender TID was created by TID {creation['creator_tid']} "
                f"(comm={creation['comm']}, clone_flags={flag_text}, "
                f"CLONE_THREAD={str(is_thread).lower()})."
            )
            if sender == target and not is_thread:
                creator_tgid = infer_tgid(
                    int(creation["creator_tid"]), created_tasks, snapshot_tasks
                )
                ancestry = process_ancestry(
                    target, created_tasks, snapshot_tasks, snapshot_processes
                )
                print(
                    f"  Process ancestry (TGIDs): {' <- '.join(map(str, ancestry))}; "
                    f"creator process TGID={creator_tgid}."
                )
                if spawned_pid is not None and spawned_pid not in ancestry:
                    spawn_ancestry = process_ancestry(
                        spawned_pid, created_tasks, snapshot_tasks, snapshot_processes
                    )
                    common = next(
                        (pid for pid in ancestry if pid in spawn_ancestry), None
                    )
                    if common is None:
                        relation = "no common ancestor was present in this trace"
                    else:
                        relation = f"common traced ancestor TGID={common}"
                    print(
                        f"  Filter scope: this process is not in Frida PID "
                        f"{spawned_pid}'s fork ancestry ({relation})."
                    )
            if is_thread and creator_is_target_thread:
                print(f"  Correlation: kernel lineage places sender in target process {target}.")
            caller_hits = creation_calls.get((target, int(creation["creator_tid"])), [])
            matching_clone_calls = []
            for api, details in caller_hits:
                if api not in {"clone", "__clone", "clone3", "__clone3", "syscall(clone)", "syscall(clone3)"}:
                    continue
                flags_match = re.search(r"\bflags=(0x[0-9a-fA-F]+|[0-9]+)", details)
                call_flags = parse_clone_flags(flags_match.group(1)) if flags_match else None
                if call_flags is not None and call_flags == flags:
                    matching_clone_calls.append((api, details))
            if matching_clone_calls:
                for api, details in matching_clone_calls:
                    print(
                        f"  Frida creation hook: intercepted {api} with flags="
                        f"0x{flags:x}, matching the kernel child event ({details})."
                    )
            elif target == spawned_pid and caller_hits:
                observed = ", ".join(
                    f"{api} {details}" for api, details in caller_hits
                )
                print(
                    "  Frida creation hook: saw other creation calls from this "
                    "creator TID, but none has clone flags matching the kernel "
                    f"child event ({observed})."
                )
            elif target == spawned_pid:
                print("  Frida creation hook: no intercepted libc thread-creation wrapper matched this creator TID.")
        if target == spawned_pid:
            if seccomp_status is None:
                print(
                    "  Seccomp protection: no successful filter install was recorded "
                    "for this sender or its creator chain."
                )
            elif seccomp_status[0] == 0:
                inherited = "" if seccomp_source_tid == sender else " (inherited)"
                print(
                    f"  Seccomp protection: filter installed for TID {seccomp_source_tid}"
                    f"{inherited}."
                )
            else:
                print(
                    f"  Seccomp protection: install failed for TID {seccomp_source_tid} "
                    f"(result={seccomp_status[0]}, errno={seccomp_status[2]})."
                )
        if sender == target:
            print(f"  Sender: target process leader {target} (self-directed SIGKILL).")
        elif self_signal:
            print(
                f"  Sender: thread in target process {target} "
                "(self-directed SIGKILL)."
            )
        else:
            print("  Sender: not matched to a thread in the target process.")
        if target == target_pid:
            print(f"  Target: Frida {args.mode} process.")
        elif self_signal:
            print(f"  Target: another process that sent SIGKILL to itself ({target}).")
        elif target_pid is not None:
            print("  Target: another task; use am_proc_start/am_kill events to distinguish app children from force-stopped processes.")

        syscall_matches = [
            item
            for item in signal_syscalls
            if int(item["sender_tid"]) == sender
            and int(item["signal"]) == 9
            and abs(float(item["timestamp"]) - float(event["timestamp"])) <= 0.05
            and (
                item["target_label"] == "pidfd"
                or int(item["target"]) == target
                or int(item.get("target_tid", -1)) == target
            )
        ]
        for item in syscall_matches:
            signal_name = SIGNAL_NAMES.get(int(item["signal"]), str(item["signal"]))
            print(
                "  Kernel syscall entry: "
                f"{item['syscall_name']}({item['target_label']}={item['target']}"
                + (f", tid={item['target_tid']}" if "target_tid" in item else "")
                + f", sig={signal_name})."
            )

    unmatched_syscalls = [
        event
        for event in sigkill_syscalls
        if syscall_is_relevant(event)
        and not any(
            int(generated["sender_tid"]) == int(event["sender_tid"])
            and int(generated["signal"]) == 9
            and abs(float(generated["timestamp"]) - float(event["timestamp"])) <= 0.05
            and (
                event["target_label"] == "pidfd"
                or int(generated["target_pid"]) == int(event["target"])
                or int(generated["target_pid"]) == int(event.get("target_tid", -1))
                or (
                    event["target_label"] == "pid_or_pgrp"
                    and int(event["target"]) <= 0
                )
            )
            for generated in sigkills
        )
    ]
    if unmatched_syscalls:
        print("SIGKILL syscall entries without a matching signal_generate event:")
        for event in unmatched_syscalls:
            print(
                f"- sender tid={event['sender_tid']} "
                f"{event['syscall_name']}({event['target_label']}={event['target']}, sig=SIGKILL); "
                "no nearby signal_generate record (could be denied or otherwise fail)"
            )

    unresolved_pidfd_calls = [
        event
        for event in sigkill_syscalls
        if event["syscall_name"] == "pidfd_send_signal"
        and not any(
            int(generated["sender_tid"]) == int(event["sender_tid"])
            and int(generated["signal"]) == 9
            and abs(float(generated["timestamp"]) - float(event["timestamp"])) <= 0.05
            for generated in sigkills
        )
    ]
    if unresolved_pidfd_calls:
        print("Unmatched pidfd_send_signal SIGKILL entries (pidfd does not identify the target PID):")
        for event in unresolved_pidfd_calls:
            print(
                f"- sender tid={event['sender_tid']} pidfd={event['target']} "
                f"return={event['result']} at {float(event['timestamp']):.6f}"
            )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
