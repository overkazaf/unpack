"""Semantic and structural tests for Stage-1 seccomp-BPF self-kill guard."""

from __future__ import annotations

import json
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SECCOMP_JS_PATH = REPO_ROOT / "src" / "unpack" / "engines" / "frida_seccomp_guard.js"

SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO_0 = 0x00050000

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None,
    reason="Node.js is required to load frida_seccomp_guard.js",
)


def _load_plan(arch: str) -> dict | None:
    script = (
        "const mod = require(process.argv[1]);"
        "const plan = mod.buildSeccompPlan(process.argv[2]);"
        "process.stdout.write(JSON.stringify(plan));"
    )
    out = subprocess.check_output(
        ["node", "-e", script, str(SECCOMP_JS_PATH), arch],
        text=True,
        timeout=10,
    )
    return json.loads(out)


def _pack_seccomp_data(
    nr: int,
    arch: int,
    args: tuple[int, ...] = (),
    ip: int = 0x70001000,
) -> bytes:
    padded = list(args) + [0] * (6 - len(args))
    return struct.pack("<iIQQQQQQQ", nr, arch, ip, *[a & 0xFFFFFFFFFFFFFFFF for a in padded[:6]])


def eval_cbpf(insns: list[dict], seccomp_data: bytes) -> int:
    """Execute classic Linux seccomp BPF bytecode against a 64-byte seccomp_data buffer."""
    assert len(seccomp_data) == 64
    acc = 0
    pc = 0
    steps = 0
    while True:
        assert 0 <= pc < len(insns), f"BPF program counter out of bounds: {pc}"
        steps += 1
        assert steps <= len(insns) + 1, "BPF program did not terminate in DAG order"
        ins = insns[pc]
        code = ins["code"]
        jt = ins["jt"]
        jf = ins["jf"]
        k = ins["k"]

        if code == 0x20:  # BPF_LD | BPF_W | BPF_ABS
            assert 0 <= k <= 60 and k % 4 == 0, f"Unaligned/invalid seccomp_data load offset {k}"
            acc = struct.unpack_from("<I", seccomp_data, k)[0]
            pc += 1
        elif code == 0x15:  # BPF_JMP | BPF_JEQ | BPF_K
            assert 0 <= jt <= 255 and 0 <= jf <= 255
            pc += 1 + (jt if acc == (k & 0xFFFFFFFF) else jf)
        elif code == 0x06:  # BPF_RET | BPF_K
            return k & 0xFFFFFFFF
        else:
            raise AssertionError(f"Unexpected cBPF opcode: {code:#x}")


class TestSeccompBpfStructureAndSemantics:
    @pytest.mark.parametrize("arch", ["arm64", "arm", "x64"])
    def test_layout_and_jump_bounds(self, arch: str):
        plan = _load_plan(arch)
        assert plan is not None
        insns = plan["instructions"]
        assert 16 <= len(insns) < 4096
        assert insns[-1] == {"code": 0x06, "jt": 0, "jf": 0, "k": SECCOMP_RET_ALLOW}

        for idx, ins in enumerate(insns):
            assert 0 <= ins["jt"] <= 255
            assert 0 <= ins["jf"] <= 255
            if ins["code"] == 0x15:
                assert idx + 1 + ins["jt"] < len(insns)
                assert idx + 1 + ins["jf"] < len(insns)

    def test_unsupported_arch_returns_null_plan(self):
        assert _load_plan("mips64") is None

    @pytest.mark.parametrize(
        ("arch", "audit_arch", "kill_syscalls", "sigaction_nrs", "exit_group_nr"),
        [
            (
                "arm64",
                0xC00000B7,
                [(129, 1), (130, 1), (131, 2), (138, 1), (240, 2), (424, 1)],
                [134],
                94,
            ),
            (
                "arm",
                0x40000028,
                [(37, 1), (238, 1), (268, 2), (178, 1), (363, 2), (424, 1)],
                [174, 67],
                248,
            ),
            (
                "x64",
                0xC000003E,
                [(62, 1), (200, 1), (234, 2), (129, 1), (297, 2), (424, 1)],
                [13],
                231,
            ),
        ],
    )
    def test_fatal_signals_suppressed_and_benign_signals_allowed(
        self,
        arch: str,
        audit_arch: int,
        kill_syscalls: list[tuple[int, int]],
        sigaction_nrs: list[int],
        exit_group_nr: int,
    ):
        plan = _load_plan(arch)
        assert plan is not None
        insns = plan["instructions"]

        for nr, sig_arg_idx in kill_syscalls:
            # SIGKILL(9) and SIGABRT(6) must be suppressed with ERRNO(0)
            for fatal_sig in (9, 6):
                args = [1234, 5678, 0, 0]
                args[sig_arg_idx] = fatal_sig
                res = eval_cbpf(insns, _pack_seccomp_data(nr, audit_arch, tuple(args)))
                assert res == SECCOMP_RET_ERRNO_0, f"{arch} nr={nr} sig={fatal_sig} not suppressed"

            # Non-fatal signals — including tricky numbers matching later syscall numbers! — must pass
            for ok_sig in (0, 5, 10, 15, exit_group_nr, sigaction_nrs[0]):
                args = [1234, 5678, 0, 0]
                args[sig_arg_idx] = ok_sig
                res = eval_cbpf(insns, _pack_seccomp_data(nr, audit_arch, tuple(args)))
                assert res == SECCOMP_RET_ALLOW, f"{arch} nr={nr} sig={ok_sig} wrongly blocked"

        # rt_sigaction / sigaction: block overwriting SIGSEGV(11), allow querying (act == NULL)
        for sigact_nr in sigaction_nrs:
            # Non-NULL normal pointer -> suppressed
            assert (
                eval_cbpf(
                    insns,
                    _pack_seccomp_data(sigact_nr, audit_arch, (11, 0x7F12345600, 0x7F00001000, 8)),
                )
                == SECCOMP_RET_ERRNO_0
            )
            # 4GB-aligned 64-bit pointer (low32 == 0, high32 != 0) -> must STILL be suppressed!
            assert (
                eval_cbpf(
                    insns,
                    _pack_seccomp_data(sigact_nr, audit_arch, (11, 0x0000007F00000000, 0, 8)),
                )
                == SECCOMP_RET_ERRNO_0
            )
            # NULL `act` query -> allowed
            assert (
                eval_cbpf(
                    insns,
                    _pack_seccomp_data(sigact_nr, audit_arch, (11, 0, 0x7F00001000, 8)),
                )
                == SECCOMP_RET_ALLOW
            )
            # Other signal (e.g. SIGTERM=15) -> allowed at seccomp layer
            assert (
                eval_cbpf(
                    insns,
                    _pack_seccomp_data(sigact_nr, audit_arch, (15, 0x7F12345600, 0, 8)),
                )
                == SECCOMP_RET_ALLOW
            )

        # exit_group: status 1 and 127 suppressed; status 0 and 2 allowed
        for blocked_code in (1, 127):
            assert (
                eval_cbpf(insns, _pack_seccomp_data(exit_group_nr, audit_arch, (blocked_code,)))
                == SECCOMP_RET_ERRNO_0
            )
        for allowed_code in (0, 2, 42):
            assert (
                eval_cbpf(insns, _pack_seccomp_data(exit_group_nr, audit_arch, (allowed_code,)))
                == SECCOMP_RET_ALLOW
            )

        # Foreign audit arch -> allowed untouched
        assert (
            eval_cbpf(insns, _pack_seccomp_data(kill_syscalls[0][0], 0xDEADBEEF, (1234, 9)))
            == SECCOMP_RET_ALLOW
        )


class TestStage1BootstrapRuntimeSimulation:
    def _run_simulated_frida_agent(
        self,
        *,
        arch: str = "arm64",
        thread_count: int = 4,
        prctl_rc: int = 0,
        seccomp_rc: int = 0,
        errno_val: int = 0,
    ) -> dict:
        harness = r"""
        const fs = require('fs');
        const vm = require('vm');
        const code = fs.readFileSync(process.argv[1], 'utf8');
        const cfg = JSON.parse(process.argv[2]);
        const sent = [];

        function FakePtr(buf, off = 0) {
          this._buf = buf;
          this._off = off;
        }
        FakePtr.prototype.add = function (n) { return new FakePtr(this._buf, this._off + n); };
        FakePtr.prototype.writeByteArray = function (arr) {
          Buffer.from(arr).copy(this._buf, this._off);
        };
        FakePtr.prototype.writeU16 = function (v) { this._buf.writeUInt16LE(v, this._off); };
        FakePtr.prototype.writeU8 = function (v) { this._buf.writeUInt8(v, this._off); };
        FakePtr.prototype.writeU32 = function (v) { this._buf.writeUInt32LE(v >>> 0, this._off); };
        FakePtr.prototype.writePointer = function (p) {
          this._buf.writeBigUInt64LE(0x1000n, this._off);
        };
        FakePtr.prototype.readS32 = function () { return this._buf.readInt32LE(this._off); };

        const errnoBuf = Buffer.alloc(4);
        errnoBuf.writeInt32LE(cfg.errno_val, 0);
        const errnoPtr = new FakePtr(errnoBuf, 0);

        const sandbox = {
          globalThis: {},
          Process: {
            id: 4242,
            arch: cfg.arch,
            pointerSize: cfg.arch === 'arm' ? 4 : 8,
            enumerateThreads: () => Array.from({ length: cfg.thread_count }, (_, i) => ({ id: 4242 + i })),
            getModuleByName: () => ({
              getExportByName: (name) => name,
              findExportByName: (name) => (name === '__errno' ? '__errno' : null),
            }),
          },
          Memory: {
            alloc: (sz) => new FakePtr(Buffer.alloc(sz), 0),
          },
          NativeFunction: function (sym) {
            if (sym === 'prctl') return () => cfg.prctl_rc;
            if (sym === 'syscall') return () => cfg.seccomp_rc;
            if (sym === 'gettid') return () => 4242;
            if (sym === '__errno') return () => errnoPtr;
            throw new Error('unexpected sym ' + sym);
          },
          send: (payload) => sent.push(payload),
        };
        sandbox.globalThis = sandbox;
        vm.runInNewContext(code, sandbox);
        process.stdout.write(JSON.stringify(sent));
        """
        cfg = {
            "arch": arch,
            "thread_count": thread_count,
            "prctl_rc": prctl_rc,
            "seccomp_rc": seccomp_rc,
            "errno_val": errno_val,
        }
        out = subprocess.check_output(
            ["node", "-e", harness, str(SECCOMP_JS_PATH), json.dumps(cfg)],
            text=True,
            timeout=10,
        )
        msgs = json.loads(out)
        assert len(msgs) == 1
        return msgs[0]

    def test_tsync_success_reports_full_thread_coverage(self):
        msg = self._run_simulated_frida_agent(arch="arm64", thread_count=5, prctl_rc=0, seccomp_rc=0)
        assert msg["type"] == "frida-seccomp-ready"
        assert msg["total_threads"] == 5
        assert msg["protected_threads"] == 5
        assert msg["failed_threads"] == 0
        assert msg["filter_result"] == 0
        assert msg["no_new_privs_result"] == 0

    def test_tsync_positive_failing_tid_marks_threads_unprotected(self):
        # Linux seccomp(TSYNC) returns >0 (TID of unsynced thread) when thread sync fails
        msg = self._run_simulated_frida_agent(arch="arm64", thread_count=4, prctl_rc=0, seccomp_rc=4245)
        assert msg["protected_threads"] == 0
        assert msg["failed_threads"] == 4
        assert msg["filter_result"] == 4245

    def test_no_new_privs_failure_reports_unprotected(self):
        msg = self._run_simulated_frida_agent(
            arch="arm64", thread_count=3, prctl_rc=-1, seccomp_rc=0, errno_val=1
        )
        assert msg["protected_threads"] == 0
        assert msg["failed_threads"] == 3
        assert msg["no_new_privs_result"] == -1
        assert msg["filter_errno"] == 1

    def test_unsupported_abi_fails_closed(self):
        msg = self._run_simulated_frida_agent(arch="riscv64", thread_count=2)
        assert msg["protected_threads"] == 0
        assert msg["failed_threads"] == 1
        assert "unsupported ABI" in msg["error"]
