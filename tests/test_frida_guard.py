"""Host unit tests for FridaProcessGuard, AdbProcessController, and diagnostics."""

from __future__ import annotations

import json
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from unpack.core.dispatcher import Dispatcher
from unpack.core.scanner import ProtectionLevel, ScanResult
from unpack.engines.base import DumpOptions
from unpack.engines.frida_engine import FridaEngine
from unpack.engines.frida_guard import (
    FRIDA_SPAWN_WATCHDOG_SECONDS,
    FridaProcessGuard,
    FridaProtectionError,
    ProcessIdentity,
    is_package_group_process,
    is_primary_package_process,
    parse_proc_seccomp_modes,
    parse_proc_stat,
    parse_proc_uid,
)
from unpack.engines.frida_scripts import FRIDA_ANTI_DETECT_JS

PKG = "com.swhysc.scyd"


# ── Deterministic Fake Frida + ADB Test Doubles ───────────────────────────────


class FakeScript:
    def __init__(self, source: str, behavior: Any):
        self.source = source
        self._behavior = behavior
        self._callbacks: dict[str, list[ Any]] = {}
        self.unloaded = False

    def on(self, event: str, fn: Any) -> None:
        self._callbacks.setdefault(event, []).append(fn)

    def emit(self, message: dict[str, Any], data: bytes | None = None) -> None:
        for fn in list(self._callbacks.get("message", [])):
            fn(message, data)

    def load(self) -> None:
        self._behavior(self)

    def unload(self) -> None:
        self.unloaded = True


class FakeSession:
    def __init__(self, pid: int, script_factory: Any):
        self.pid = pid
        self._script_factory = script_factory
        self.child_gating_enabled = False
        self.detached = False
        self.scripts: list[FakeScript] = []

    def enable_child_gating(self) -> None:
        self.child_gating_enabled = True

    def create_script(self, source: str) -> FakeScript:
        idx = len(self.scripts)
        scr = FakeScript(source, lambda s: self._script_factory(self.pid, idx, s))
        self.scripts.append(scr)
        return scr

    def detach(self) -> None:
        self.detached = True


class FakeFridaDevice:
    """Deterministic fake Frida Device recording ordering of every operation."""

    def __init__(self, script_factory: Any | None = None):
        self.events: list[tuple[str, Any]] = []
        self.gating_enabled = False
        self.resumed_pids: list[int] = []
        self.killed_pids: list[int] = []
        self.attached_pids: list[int] = []
        self.sessions: dict[int, FakeSession] = {}
        self._listeners: dict[str, list[Any]] = {}
        self._script_factory = script_factory or self._default_script_factory
        self.fail_enable_gating: Exception | None = None
        self.fail_attach_pids: set[int] = set()
        self.fail_kill: bool = False

    @staticmethod
    def _default_script_factory(pid: int, stage_idx: int, script: FakeScript) -> None:
        if stage_idx == 0:
            script.emit(
                {
                    "type": "send",
                    "payload": {
                        "type": "frida-seccomp-ready",
                        "pid": pid,
                        "total_threads": 3,
                        "protected_threads": 3,
                        "failed_threads": 0,
                        "filter_result": 0,
                        "no_new_privs_result": 0,
                    },
                }
            )
        else:
            script.emit(
                {
                    "type": "send",
                    "payload": {
                        "type": "diagnostic",
                        "event": {
                            "category": "thread_create",
                            "pid": pid,
                            "tid": pid,
                            "api": "pthread_create",
                            "start_routine": "libDexHelper.so+0x1234",
                        },
                    },
                }
            )
            script.emit({"type": "send", "payload": {"type": "frida-hooks-ready", "pid": pid}})

    def on(self, event: str, fn: Any) -> None:
        self._listeners.setdefault(event, []).append(fn)

    def off(self, event: str, fn: Any) -> None:
        if event in self._listeners and fn in self._listeners[event]:
            self._listeners[event].remove(fn)

    def emit_spawn(self, pid: int, identifier: str) -> None:
        self.events.append(("spawn-added", (pid, identifier)))
        for fn in list(self._listeners.get("spawn-added", [])):
            fn(SimpleNamespace(pid=pid, identifier=identifier))

    def emit_child(self, pid: int, identifier: str) -> None:
        self.events.append(("child-added", (pid, identifier)))
        for fn in list(self._listeners.get("child-added", [])):
            fn(SimpleNamespace(pid=pid, identifier=identifier))

    def enable_spawn_gating(self) -> None:
        if self.fail_enable_gating:
            raise self.fail_enable_gating
        self.gating_enabled = True
        self.events.append(("enable_spawn_gating", None))

    def disable_spawn_gating(self) -> None:
        self.gating_enabled = False
        self.events.append(("disable_spawn_gating", None))

    def attach(self, pid: int) -> FakeSession:
        self.events.append(("attach", pid))
        if pid in self.fail_attach_pids:
            raise RuntimeError(f"simulated ptrace/linjector failure on pid {pid}")
        self.attached_pids.append(pid)
        sess = FakeSession(pid, self._script_factory)
        self.sessions[pid] = sess
        return sess

    def resume(self, pid: int) -> None:
        self.events.append(("resume", pid))
        self.resumed_pids.append(pid)

    def kill(self, pid: int) -> None:
        self.events.append(("kill", pid))
        if self.fail_kill:
            raise RuntimeError("kill failed")
        self.killed_pids.append(pid)


@dataclass
class FakeAdbController:
    """Fake AdbProcessController modeling /proc process-group state & signals."""

    device: FakeFridaDevice
    processes: dict[int, ProcessIdentity] = field(default_factory=dict)
    seccomp_ok_by_pid: dict[int, tuple[bool, str | None]] = field(default_factory=dict)
    signals_sent: list[tuple[int, str]] = field(default_factory=list)
    force_stops: list[str] = field(default_factory=list)
    launches: list[str] = field(default_factory=list)
    launch_hook: Any = None
    on_before_verify: Any = None

    def force_stop(self, package_name: str, timeout: int = 8) -> bool:
        self.device.events.append(("adb_force_stop", package_name))
        self.force_stops.append(package_name)
        to_remove = [
            pid for pid, p in self.processes.items() if is_package_group_process(package_name, p.cmdline)
        ]
        for pid in to_remove:
            self.processes.pop(pid, None)
        return True

    def launch_package(self, package_name: str, timeout: int = 10) -> None:
        self.device.events.append(("adb_launch", package_name))
        self.launches.append(package_name)
        if self.launch_hook is not None:
            self.launch_hook(package_name)

    def read_process_identity(self, pid: int | str) -> ProcessIdentity | None:
        return self.processes.get(int(pid))

    def verify_pid_identity(self, expected: ProcessIdentity) -> bool:
        if self.on_before_verify is not None:
            self.on_before_verify(expected)
        cur = self.processes.get(expected.pid)
        return cur is not None and expected.matches(cur)

    def discover_package_processes(self, package_name: str) -> list[ProcessIdentity]:
        self.device.events.append(("discover_processes", package_name))
        return [
            p
            for p in self.processes.values()
            if is_package_group_process(package_name, p.cmdline) and p.state != "Z"
        ]

    def send_signal_verified(self, target: ProcessIdentity, sig: str) -> bool:
        self.device.events.append(("adb_signal", (target.pid, sig)))
        if not self.verify_pid_identity(target):
            return False
        self.signals_sent.append((target.pid, sig))
        cur = self.processes[target.pid]
        if sig == "STOP":
            self.processes[target.pid] = ProcessIdentity(
                pid=cur.pid,
                cmdline=cur.cmdline,
                uid=cur.uid,
                starttime=cur.starttime,
                state="T",
            )
        elif sig == "CONT":
            self.processes[target.pid] = ProcessIdentity(
                pid=cur.pid,
                cmdline=cur.cmdline,
                uid=cur.uid,
                starttime=cur.starttime,
                state="S",
            )
        elif sig == "KILL":
            self.processes.pop(target.pid, None)
        return True

    def wait_until_stopped(self, target: ProcessIdentity, timeout_s: float = 0.5) -> bool:
        cur = self.processes.get(target.pid)
        return cur is not None and target.matches(cur) and cur.state in ("T", "t")

    def verify_thread_group_seccomp(self, pid: int) -> tuple[bool, str | None]:
        return self.seccomp_ok_by_pid.get(pid, (True, None))


# ── 1. /proc Parsers & Package Classification Tests ───────────────────────────


class TestProcParsersAndClassification:
    def test_package_process_classification(self):
        assert is_primary_package_process(PKG, PKG) is True
        assert is_primary_package_process(PKG, f"{PKG}:push") is False
        assert is_primary_package_process(PKG, f"{PKG}2") is False

        assert is_package_group_process(PKG, PKG) is True
        assert is_package_group_process(PKG, f"{PKG}:push") is True
        assert is_package_group_process(PKG, f"{PKG}2") is False
        assert is_package_group_process(PKG, None) is False

    def test_parse_proc_stat_handles_spaces_colons_and_nested_parens(self):
        # Field 1=pid(4321), 2=comm("(weird) app:push"), 3=state("T"), 4..21=18 zeros, 22=starttime(987654)
        fields_4_to_21 = " ".join(["0"] * 18)
        raw = f"4321 (my (weird) app:push) T {fields_4_to_21} 987654 12345 100"
        assert parse_proc_stat(raw) == (4321, "T", 987654)
        assert parse_proc_stat("malformed stat line") is None

    def test_parse_proc_uid_and_seccomp_modes(self):
        status = "Name:\tapp_process64\nState:\tS (sleeping)\nUid:\t10247\t10247\t10247\t10247\n"
        assert parse_proc_uid(status) == 10247

        sec_blob = "===TID:5000===\nSeccomp:\t2\n===TID:5001===\nSeccomp:\t0\n"
        assert parse_proc_seccomp_modes(sec_blob) == [(5000, 2), (5001, 0)]

    def test_deadline_must_stay_below_frida_watchdog(self):
        with pytest.raises(ValueError, match="spawn-gating watchdog"):
            FridaProcessGuard(primary_deadline_s=FRIDA_SPAWN_WATCHDOG_SECONDS)


# ── 2. Guarded Spawn Mode Tests ───────────────────────────────────────────────


class TestGuardedSpawnMode:
    def test_spawn_verifies_seccomp_and_hooks_before_resuming_main_and_children(self):
        stage_order: list[tuple[str, int]] = []

        def script_factory(pid: int, stage_idx: int, script: FakeScript) -> None:
            if stage_idx == 0:
                stage_order.append(("stage1_seccomp", pid))
                FakeFridaDevice._default_script_factory(pid, 0, script)
            else:
                stage_order.append(("stage2_hooks", pid))
                FakeFridaDevice._default_script_factory(pid, 1, script)

        dev = FakeFridaDevice(script_factory=script_factory)
        adb = FakeAdbController(device=dev)

        def on_launch(_pkg: str) -> None:
            # Unrelated process + companion `:push` + actual main process
            dev.emit_spawn(999, "com.android.systemui")
            adb.processes[3001] = ProcessIdentity(3001, f"{PKG}:push", uid=10200, starttime=500, state="T")
            dev.emit_spawn(3001, f"{PKG}:push")
            adb.processes[3000] = ProcessIdentity(3000, PKG, uid=10200, starttime=501, state="T")
            dev.emit_spawn(3000, PKG)

        adb.launch_hook = on_launch
        guard = FridaProcessGuard()
        handle = guard.start(
            device=dev,
            package_name=PKG,
            stage2_script_src="// stage2",
            on_message=lambda _m, _d: None,
            mode="spawn",
            adb_controller=adb,
        )
        try:
            assert handle.primary_pid == 3000
            assert handle.mode_used == "spawn"
            # Unrelated spawn resumed promptly without attaching
            assert 999 in dev.resumed_pids
            assert 999 not in dev.attached_pids

            # Wait briefly for companion worker thread if still finishing
            for _ in range(20):
                if 3001 in dev.resumed_pids:
                    break
                time.sleep(0.01)
            assert 3000 in dev.resumed_pids
            assert 3001 in dev.resumed_pids

            # Verify strict ordering: gating -> force_stop -> launch -> attach(3000) -> resume(3000)
            evt_names = [e[0] for e in dev.events]
            assert evt_names.index("enable_spawn_gating") < evt_names.index("adb_force_stop")
            assert evt_names.index("adb_force_stop") < evt_names.index("adb_launch")
            assert stage_order.index(("stage1_seccomp", 3000)) < stage_order.index(("stage2_hooks", 3000))
            assert dev.events.index(("attach", 3000)) < dev.events.index(("resume", 3000))
        finally:
            handle.close()

    def test_spawn_seccomp_tsync_failure_never_resumes_target(self):
        def failing_seccomp_factory(pid: int, stage_idx: int, script: FakeScript) -> None:
            if stage_idx == 0:
                script.emit(
                    {
                        "type": "send",
                        "payload": {
                            "type": "frida-seccomp-ready",
                            "pid": pid,
                            "total_threads": 4,
                            "protected_threads": 0,
                            "failed_threads": 4,
                            "filter_result": 3002,  # unsynced sibling thread TID
                            "no_new_privs_result": 0,
                        },
                    }
                )

        dev = FakeFridaDevice(script_factory=failing_seccomp_factory)
        adb = FakeAdbController(device=dev)

        def on_launch(_pkg: str) -> None:
            adb.processes[3100] = ProcessIdentity(3100, PKG, uid=10200, starttime=600, state="T")
            dev.emit_spawn(3100, PKG)

        adb.launch_hook = on_launch
        guard = FridaProcessGuard()
        with pytest.raises(FridaProtectionError, match="TSYNC incomplete"):
            guard.start(
                device=dev,
                package_name=PKG,
                stage2_script_src="// stage2",
                on_message=lambda _m, _d: None,
                mode="spawn",
                adb_controller=adb,
            )

        assert 3100 not in dev.resumed_pids
        assert 3100 in dev.killed_pids
        assert len(adb.force_stops) >= 2  # pre-launch + fail-closed termination

    def test_spawn_proc_seccomp_mismatch_never_resumes_target(self):
        dev = FakeFridaDevice()
        adb = FakeAdbController(device=dev)
        adb.seccomp_ok_by_pid[3200] = (False, "threads lacking Seccomp filter mode 2: [3205]")

        def on_launch(_pkg: str) -> None:
            adb.processes[3200] = ProcessIdentity(3200, PKG, uid=10200, starttime=610, state="T")
            dev.emit_spawn(3200, PKG)

        adb.launch_hook = on_launch
        guard = FridaProcessGuard()
        with pytest.raises(FridaProtectionError, match="thread-group seccomp check failed"):
            guard.start(
                device=dev,
                package_name=PKG,
                stage2_script_src="// stage2",
                on_message=lambda _m, _d: None,
                mode="spawn",
                adb_controller=adb,
            )
        assert 3200 not in dev.resumed_pids
        assert 3200 in dev.killed_pids

    def test_spawn_deadline_kills_before_watchdog_and_blocks_late_resume(self):
        unblock_load = threading.Event()

        def stalling_stage2(pid: int, stage_idx: int, script: FakeScript) -> None:
            if stage_idx == 0:
                FakeFridaDevice._default_script_factory(pid, 0, script)
            else:
                unblock_load.wait(timeout=1.0)
                FakeFridaDevice._default_script_factory(pid, 1, script)

        dev = FakeFridaDevice(script_factory=stalling_stage2)
        adb = FakeAdbController(device=dev)

        def on_launch(_pkg: str) -> None:
            adb.processes[3300] = ProcessIdentity(3300, PKG, uid=10200, starttime=700, state="T")
            dev.emit_spawn(3300, PKG)

        adb.launch_hook = on_launch
        guard = FridaProcessGuard(primary_deadline_s=0.08, child_deadline_s=0.08)
        with pytest.raises(FridaProtectionError, match="safety deadline"):
            guard.start(
                device=dev,
                package_name=PKG,
                stage2_script_src="// stage2",
                on_message=lambda _m, _d: None,
                mode="spawn",
                adb_controller=adb,
            )

        # Even if the stalled Stage-2 script finishes right after deadline cleanup, it MUST NOT resume!
        unblock_load.set()
        time.sleep(0.05)
        assert 3300 not in dev.resumed_pids
        assert 3300 in dev.killed_pids

    def test_uncertain_adb_launch_retains_gate_and_protects_late_primary_spawn(self):
        dev = FakeFridaDevice()
        adb = FakeAdbController(device=dev)

        def timed_out_launch(_pkg: str) -> None:
            def deliver_late_spawn() -> None:
                time.sleep(0.05)
                # Gate MUST still be enabled when late spawn arrives!
                assert dev.gating_enabled is True
                adb.processes[3400] = ProcessIdentity(3400, PKG, uid=10200, starttime=800, state="T")
                dev.emit_spawn(3400, PKG)

            threading.Thread(target=deliver_late_spawn, daemon=True).start()
            raise subprocess.TimeoutExpired(cmd="adb shell monkey", timeout=10)

        adb.launch_hook = timed_out_launch
        guard = FridaProcessGuard(late_spawn_grace_s=1.0)
        handle = guard.start(
            device=dev,
            package_name=PKG,
            stage2_script_src="// stage2",
            on_message=lambda _m, _d: None,
            mode="spawn",
            adb_controller=adb,
        )
        try:
            assert handle.primary_pid == 3400
            assert 3400 in dev.resumed_pids
            assert any(
                d.get("action") == "launch_uncertain_retaining_gate" for d in handle.diagnostics
            )
        finally:
            handle.close()


# ── 3. Guarded Attach & Attach-Fallback Tests ─────────────────────────────────


class TestGuardedAttachAndFallback:
    def test_attach_gates_first_stops_group_protects_all_and_resumes_only_owned_stops(self):
        dev = FakeFridaDevice()
        adb = FakeAdbController(
            device=dev,
            processes={
                4000: ProcessIdentity(4000, PKG, uid=10300, starttime=900, state="S"),
                4001: ProcessIdentity(4001, f"{PKG}:push", uid=10300, starttime=901, state="R"),
                4002: ProcessIdentity(4002, f"{PKG}:prestopped", uid=10300, starttime=902, state="T"),
            },
        )

        guard = FridaProcessGuard()
        handle = guard.start(
            device=dev,
            package_name=PKG,
            stage2_script_src="// stage2",
            on_message=lambda _m, _d: None,
            mode="attach",
            adb_controller=adb,
            allow_spawn_fallback=False,
        )
        try:
            assert handle.mode_used == "attach"
            assert handle.primary_pid == 4000

            # 1. Spawn gating enabled BEFORE process discovery
            evt_names = [e[0] for e in dev.events]
            assert evt_names.index("enable_spawn_gating") < evt_names.index("discover_processes")

            # 2. All 3 processes in the group were attached & protected before any SIGCONT
            assert set(dev.attached_pids) == {4000, 4001, 4002}

            # 3. SIGSTOP and SIGCONT sent ONLY to owned stops (4000, 4001), NEVER to pre-stopped 4002
            stopped_pids = [pid for pid, sig in adb.signals_sent if sig == "STOP"]
            cont_pids = [pid for pid, sig in adb.signals_sent if sig == "CONT"]
            assert set(stopped_pids) == {4000, 4001}
            assert set(cont_pids) == {4000, 4001}
            assert 4002 not in cont_pids

            # 4. Every attach completed BEFORE any SIGCONT was sent
            last_attach_idx = max(i for i, e in enumerate(dev.events) if e[0] == "attach")
            first_cont_idx = min(
                i for i, e in enumerate(dev.events) if e[0] == "adb_signal" and e[1][1] == "CONT"
            )
            assert last_attach_idx < first_cont_idx
        finally:
            handle.close()
            # Normal attach detach must NOT kill the user's running app
            assert PKG not in adb.force_stops

    def test_attach_companion_protection_failure_never_resumes_owned_stops_and_falls_back_to_spawn(self):
        dev = FakeFridaDevice()
        # Simulate companion killer process 5001 failing Frida attach!
        dev.fail_attach_pids.add(5001)
        adb = FakeAdbController(
            device=dev,
            processes={
                5000: ProcessIdentity(5000, PKG, uid=10300, starttime=1000, state="S"),
                5001: ProcessIdentity(5001, f"{PKG}:killer", uid=10300, starttime=1001, state="S"),
            },
        )

        def on_fallback_launch(_pkg: str) -> None:
            adb.processes[6000] = ProcessIdentity(6000, PKG, uid=10300, starttime=2000, state="T")
            dev.emit_spawn(6000, PKG)

        adb.launch_hook = on_fallback_launch

        guard = FridaProcessGuard()
        handle = guard.start(
            device=dev,
            package_name=PKG,
            stage2_script_src="// stage2",
            on_message=lambda _m, _d: None,
            mode="attach",
            adb_controller=adb,
            allow_spawn_fallback=True,
        )
        try:
            # Attach failed -> NEVER sent SIGCONT to 5000 or 5001!
            cont_pids = [pid for pid, sig in adb.signals_sent if sig == "CONT"]
            assert cont_pids == []

            # Force-stopped old group and recovered via guarded spawn on new PID 6000!
            assert handle.mode_used == "attach_fallback_spawn"
            assert handle.primary_pid == 6000
            assert 6000 in dev.resumed_pids
            assert handle.attach_fallback_reason and "5001" in handle.attach_fallback_reason
        finally:
            handle.close()

    def test_attach_pid_reuse_starttime_mismatch_aborts_without_sigcont_and_falls_back(self):
        dev = FakeFridaDevice()
        adb = FakeAdbController(
            device=dev,
            processes={
                7000: ProcessIdentity(7000, PKG, uid=10300, starttime=3000, state="S"),
            },
        )

        # Simulate PID 7000 dying and being recycled with a new starttime right before attach!
        verify_calls = 0

        def mutate_on_third_verify(expected: ProcessIdentity) -> None:
            nonlocal verify_calls
            verify_calls += 1
            if verify_calls == 3 and expected.pid == 7000:
                adb.processes[7000] = ProcessIdentity(
                    7000, PKG, uid=10300, starttime=999999, state="T"
                )

        adb.on_before_verify = mutate_on_third_verify

        def on_fallback_launch(_pkg: str) -> None:
            adb.processes[7100] = ProcessIdentity(7100, PKG, uid=10300, starttime=3100, state="T")
            dev.emit_spawn(7100, PKG)

        adb.launch_hook = on_fallback_launch

        guard = FridaProcessGuard()
        handle = guard.start(
            device=dev,
            package_name=PKG,
            stage2_script_src="// stage2",
            on_message=lambda _m, _d: None,
            mode="attach",
            adb_controller=adb,
            allow_spawn_fallback=True,
        )
        try:
            assert [pid for pid, sig in adb.signals_sent if sig == "CONT"] == []
            assert 7000 not in dev.attached_pids
            assert handle.mode_used == "attach_fallback_spawn"
            assert handle.primary_pid == 7100
        finally:
            handle.close()


# ── 4. Diagnostics Context Retention & FridaEngine End-to-End ─────────────────


class TestDiagnosticsRetentionAndEngineIntegration:
    @pytest.mark.skipif(shutil.which("node") is None, reason="Node.js required")
    def test_stage2_js_retains_signal_sigaction_and_thread_creation_diagnostics(self):
        harness = r"""
        const vm = require('vm');
        const js = process.argv[1];
        const hooks = {};
        const sent = [];
        let excHandler = null;

        function FakePtr(val) { this.val = BigInt(val || 0); }
        FakePtr.prototype.isNull = function () { return this.val === 0n; };
        FakePtr.prototype.toInt32 = function () { return Number(BigInt.asIntN(32, this.val)); };
        FakePtr.prototype.toString = function () { return '0x' + this.val.toString(16); };
        FakePtr.prototype.sub = function (o) { return new FakePtr(this.val - o.val); };
        FakePtr.prototype.add = function (n) { return new FakePtr(this.val + BigInt(n)); };
        FakePtr.prototype.readPointer = function () { return new FakePtr(0x70002222n); };
        FakePtr.prototype.readU32 = function () { return 0xd4200000; }; // AArch64 BRK #0

        const sandbox = {
          Process: {
            id: 8888,
            arch: 'arm64',
            getCurrentThreadId: () => 8888,
            findModuleByAddress: (p) => ({ name: 'libSecShell.so', base: new FakePtr(0x70000000n) }),
            setExceptionHandler: (fn) => { excHandler = fn; },
          },
          Module: {
            findExportByName: (_mod, name) => new FakePtr(name.length + 0x1000),
          },
          Interceptor: {
            attach: (fnPtr, callbacks) => { hooks[fnPtr.toString()] = callbacks; },
            replace: () => {},
          },
          Thread: {
            backtrace: () => [new FakePtr(0x70001111n)],
          },
          Backtracer: { FUZZY: 1 },
          NativeFunction: function () { return () => 8888; },
          NativeCallback: function (fn) { return fn; },
          ptr: (v) => (v instanceof FakePtr ? v : new FakePtr(v)),
          send: (msg) => sent.push(msg),
        };
        // Map export names deterministically so we can invoke each hook
        const exportAddrs = {};
        let nextAddr = 0x1000n;
        sandbox.Module.findExportByName = (_m, name) => {
          if (!exportAddrs[name]) { exportAddrs[name] = new FakePtr(nextAddr); nextAddr += 0x10n; }
          return exportAddrs[name];
        };

        vm.runInNewContext(js + '\nantiDetect.apply();', sandbox);

        // 1. Trigger tgkill(8888, 8899, SIGKILL=9)
        const tgkillHook = hooks[exportAddrs['tgkill'].toString()];
        tgkillHook.onEnter.call(
          { returnAddress: new FakePtr(0x70001234n), context: {} },
          [new FakePtr(8888), new FakePtr(8899), new FakePtr(9)]
        );

        // 2. Trigger sigaction(SIGSEGV=11, nonNullAct)
        const sigactHook = hooks[exportAddrs['sigaction'].toString()];
        const sigCtx = { returnAddress: new FakePtr(0x70002345n) };
        const sigArgs = [new FakePtr(11), new FakePtr(0x70009000n)];
        sigactHook.onEnter.call(sigCtx, sigArgs);

        // 3. Trigger pthread_create(&th, attr, routine, arg)
        const pthreadHook = hooks[exportAddrs['pthread_create'].toString()];
        const ptCtx = { returnAddress: new FakePtr(0x70003456n), context: {} };
        pthreadHook.onEnter.call(ptCtx, [
          new FakePtr(0x70008000n),
          new FakePtr(0),
          new FakePtr(0x70004567n),
          new FakePtr(0xdeadbeefn),
        ]);
        pthreadHook.onLeave.call(ptCtx, new FakePtr(0));

        // 4. Trigger AArch64 BRK exception
        const excCtx = { pc: new FakePtr(0x70005000n) };
        const handled = excHandler({ type: 'breakpoint', address: new FakePtr(0x70005000n), context: excCtx });

        process.stdout.write(JSON.stringify({ sent, handled, newPc: excCtx.pc.toString() }));
        """
        out = subprocess.check_output(["node", "-e", harness, FRIDA_ANTI_DETECT_JS], text=True, timeout=10)
        res = json.loads(out)
        assert res["handled"] is True
        assert res["newPc"] == "0x70005004"

        diag_events = [m["event"] for m in res["sent"] if m.get("type") == "diagnostic"]
        categories = {e["category"] for e in diag_events}
        assert {"signal", "sigaction", "thread_create", "exception"} <= categories

        sig_ev = next(e for e in diag_events if e["category"] == "signal")
        assert sig_ev["api"] == "tgkill"
        assert sig_ev["signal"] == 9
        assert "libSecShell.so+" in sig_ev["caller"]

        sa_ev = next(e for e in diag_events if e["category"] == "sigaction")
        assert sa_ev["signal"] == 11
        assert sa_ev["disposition"] == "blocked"

        th_ev = next(e for e in diag_events if e["category"] == "thread_create")
        assert th_ev["api"] == "pthread_create"
        assert "libSecShell.so+" in th_ev["start_routine"]

    def test_frida_engine_persists_diagnostics_and_respects_attach_mode(self, tmp_path):
        def rich_script_factory(pid: int, stage_idx: int, script: FakeScript) -> None:
            if stage_idx == 0:
                FakeFridaDevice._default_script_factory(pid, 0, script)
            else:
                for cat, extra in (
                    ("signal", {"api": "tgkill", "signal": 9}),
                    ("sigaction", {"api": "sigaction", "signal": 11}),
                    ("thread_create", {"api": "pthread_create", "start_routine": "lib.so+0x10"}),
                ):
                    script.emit(
                        {
                            "type": "send",
                            "payload": {"type": "diagnostic", "event": {"category": cat, "pid": pid, **extra}},
                        }
                    )
                script.emit({"type": "send", "payload": {"type": "frida-hooks-ready", "pid": pid}})
                script.emit(
                    {"type": "send", "payload": {"type": "dex", "index": 1, "tag": "memory_scan"}},
                    b"dex\n035\x00" + b"\x00" * 120,
                )

        dev = FakeFridaDevice(script_factory=rich_script_factory)
        fake_adb = FakeAdbController(
            device=dev,
            processes={9100: ProcessIdentity(9100, PKG, uid=10400, starttime=5555, state="S")},
        )
        fake_frida = MagicMock()
        fake_frida.get_device.return_value = dev

        eng = FridaEngine(wait_seconds=1)
        eng.configure(DumpOptions(timeout=1, anti_detect=True, frida_mode="attach"))
        out_dir = tmp_path / "out_attach"

        fake_waiter = MagicMock()
        fake_waiter.wait.return_value = SimpleNamespace(reason="threads_stable")

        with patch.dict("sys.modules", {"frida": fake_frida}), \
             patch("unpack.engines.frida_engine.AdbProcessController", return_value=fake_adb), \
             patch("unpack.utils.wait.SmartWaiter", return_value=fake_waiter):
            res = eng.dump(PKG, out_dir, device_serial="SER-1")

        assert res.success is True
        assert res.frida_mode_used == "attach"
        assert res.diagnostics_file == out_dir / "frida_diagnostics.jsonl"
        assert res.diagnostics_file.exists()
        persisted = [json.loads(line) for line in res.diagnostics_file.read_text().splitlines()]
        cats = {e.get("category") for e in persisted}
        assert {"signal", "sigaction", "thread_create", "guard"} <= cats

    def test_dispatcher_rejects_invalid_frida_mode(self, tmp_path):
        d = Dispatcher(quiet=True)
        res = d.dispatch(
            tmp_path / "fake.apk",
            ScanResult(protection_level=ProtectionLevel.NONE),
            tmp_path,
            frida_mode="invalid_mode",
        )
        assert res.success is False
        assert res.error and "Unsupported Frida mode" in res.error
