"""Commercial excellence & adversarial resilience tests for Dynamic Unpacking Engines & Utils."""

from __future__ import annotations

import base64
import io
import json
import shutil
import stat
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from unpack.engines.active_invoke import _ACTIVE_INVOKE_SCRIPT, ActiveInvoker
from unpack.engines.ebpf_engine import (
    _DUMP_HELPER_SCRIPT,
    EbpfEngine,
    _generate_bpftrace_script,
    _parse_dump_entries,
    _parse_readelf_symbols,
)
from unpack.engines.frida_engine import _FRIDA_DUMP_BODY, _FRIDA_SCRIPT, FridaEngine
from unpack.engines.frida_guard import AdbProcessController, FridaProtectionError, ProcessIdentity
from unpack.engines.frida_scripts import FRIDA_ANTI_DETECT_JS, FRIDA_DIAGNOSTICS_JS
from unpack.engines.memory_engine import (
    MemoryEngine,
    _discover_package_pids,
    _sliding_dex_scan,
    restore_erased_dex_magic,
    validate_dex_header_bytes,
)
from unpack.engines.rescan import ComponentExtractor, IncrementalRescanner
from unpack.utils.adb import (
    check_root,
    parse_dex_map_regions,
    read_proc_mem,
    validate_device_serial,
)
from unpack.utils.apk import (
    _parse_string_pool,
    get_package_name,
    list_apk_files,
    pull_all_splits,
    validate_component_name,
    validate_intent_action,
)
from unpack.utils.exerciser import AppExerciser, scale_interactions_for_screen
from unpack.utils.fs import (
    ZipSafetyError,
    is_safe_zip_member,
    safe_extract_zip,
    safe_read_zip_entry,
    safe_resolve_child,
)
from unpack.utils.wait import SmartWaiter

REPO_ROOT = Path(__file__).resolve().parents[1]
SECCOMP_JS_PATH = REPO_ROOT / "src" / "unpack" / "engines" / "frida_seccomp_guard.js"
HAS_NODE = shutil.which("node") is not None


def _build_structural_dex(
    *,
    file_size: int = 512,
    erase_magic: bool = False,
    cdex: bool = False,
    fill_byte: int = 0x11,
) -> bytes:
    """Construct a structurally valid 112+ byte DEX (or CDEX / erased-magic DEX) image."""
    buf = bytearray([fill_byte] * file_size)
    buf[:112] = b"\x00" * 112
    if cdex:
        buf[0:8] = b"cdex001\x00"
        header_size = 0x78
    elif erase_magic:
        buf[0:8] = b"\x00" * 8
        header_size = 0x70
    else:
        buf[0:8] = b"dex\n039\x00"
        header_size = 0x70

    struct.pack_into("<I", buf, 32, file_size)
    struct.pack_into("<I", buf, 36, header_size)
    struct.pack_into("<I", buf, 40, 0x12345678)  # endian_tag
    struct.pack_into("<I", buf, 52, 0x100)       # map_off
    struct.pack_into("<II", buf, 56, 4, 0x70)    # string_ids: 4 * 4 = 16 -> 0x70..0x80
    struct.pack_into("<II", buf, 64, 2, 0x80)    # type_ids: 2 * 4 = 8 -> 0x80..0x88
    struct.pack_into("<II", buf, 72, 1, 0x88)    # proto_ids: 1 * 12 = 12 -> 0x88..0x94
    struct.pack_into("<II", buf, 80, 1, 0x94)    # field_ids: 1 * 8 = 8 -> 0x94..0x9C
    struct.pack_into("<II", buf, 88, 2, 0x9C)    # method_ids: 2 * 8 = 16 -> 0x9C..0xAC
    struct.pack_into("<II", buf, 96, 1, 0xAC)    # class_defs: 1 * 32 = 32 -> 0xAC..0xCC
    struct.pack_into("<II", buf, 104, file_size - 0xD0, 0xD0)  # data_size, data_off
    return bytes(buf)


# ── 1. JavaScript Syntax, Seccomp ia32/Retry & Anti-Detection Simulation ──────


@pytest.mark.skipif(not HAS_NODE, reason="Node.js required for JS verification")
class TestFridaJavaScriptExcellence:
    def test_all_js_payloads_pass_node_syntax_check(self):
        subprocess.run(["node", "--check", str(SECCOMP_JS_PATH)], check=True, timeout=10)

        templates = {
            "diagnostics": FRIDA_DIAGNOSTICS_JS,
            "anti_detect": FRIDA_ANTI_DETECT_JS,
            "frida_engine": _FRIDA_SCRIPT.replace("UNPACK_WAIT_PLACEHOLDER", "15"),
            "active_invoke": _ACTIVE_INVOKE_SCRIPT.replace("ACTIVE_INVOKE_WAIT_PLACEHOLDER", "5"),
        }
        for name, js_code in templates.items():
            with tempfile.NamedTemporaryFile("w", suffix=f"_{name}.js", encoding="utf-8") as tmp:
                tmp.write(js_code)
                tmp.flush()
                subprocess.run(["node", "--check", tmp.name], check=True, timeout=10)

    def test_seccomp_ia32_plan_and_tsync_retry_recovery(self):
        harness = r"""
        const fs = require('fs');
        const vm = require('vm');
        const mod = require(process.argv[1]);
        const ia32Plan = mod.buildSeccompPlan('ia32');

        // Simulate transient TSYNC sibling race on attempt 1 (returns tid 5002),
        // followed by clean TSYNC (0) on attempt 2.
        const code = fs.readFileSync(process.argv[1], 'utf8');
        let seccompCalls = 0;
        const sent = [];
        function FakePtr(buf, off = 0) { this._buf = buf; this._off = off; }
        FakePtr.prototype.add = function (n) { return new FakePtr(this._buf, this._off + n); };
        FakePtr.prototype.writeByteArray = function (arr) { Buffer.from(arr).copy(this._buf, this._off); };
        FakePtr.prototype.writeU16 = function (v) { this._buf.writeUInt16LE(v, this._off); };
        FakePtr.prototype.writeU8 = function (v) { this._buf.writeUInt8(v, this._off); };
        FakePtr.prototype.writeU32 = function (v) { this._buf.writeUInt32LE(v >>> 0, this._off); };
        FakePtr.prototype.writePointer = function () { this._buf.writeUInt32LE(0x2000, this._off); };
        FakePtr.prototype.readS32 = function () { return 0; };

        const sandbox = {
          globalThis: {},
          Process: {
            id: 5000,
            arch: 'ia32',
            pointerSize: 4,
            enumerateThreads: () => [{ id: 5000 }, { id: 5001 }, { id: 5002 }],
            getModuleByName: () => ({
              getExportByName: (n) => n,
              findExportByName: () => null,
            }),
          },
          Memory: { alloc: (sz) => new FakePtr(Buffer.alloc(sz), 0) },
          NativeFunction: function (sym) {
            if (sym === 'prctl') return () => 0;
            if (sym === 'gettid') return () => 5000;
            if (sym === 'syscall') return () => {
              seccompCalls++;
              return seccompCalls === 1 ? 5002 : 0;
            };
            throw new Error('unexpected ' + sym);
          },
          send: (msg) => sent.push(msg),
        };
        sandbox.globalThis = sandbox;
        vm.runInNewContext(code, sandbox);
        process.stdout.write(JSON.stringify({ ia32Plan, msg: sent[0] }));
        """
        out = subprocess.check_output(
            ["node", "-e", harness, str(SECCOMP_JS_PATH)], text=True, timeout=10
        )
        parsed = json.loads(out)
        assert parsed["ia32Plan"]["seccompNr"] == 354
        assert parsed["ia32Plan"]["auditArch"] == 0x40000003
        msg = parsed["msg"]
        assert msg["arch"] == "ia32"
        assert msg["protected_threads"] == 3
        assert msg["failed_threads"] == 0
        assert msg["tsync_attempts"] == 2

    def test_anti_detect_proc_filtering_fd_close_readlink_strstr_and_rodata_safety(self):
        harness = r"""
        const vm = require('vm');
        const js = process.argv[1];
        const hooks = {};
        const sent = [];
        let excHandler = null;
        let pthreadExited = false;

        function MemPtr(buf, addr = 0x1000n) {
          this.buf = buf;
          this.val = BigInt(addr);
        }
        MemPtr.prototype.isNull = function () { return this.val === 0n; };
        MemPtr.prototype.toInt32 = function () { return Number(BigInt.asIntN(32, this.val)); };
        MemPtr.prototype.toString = function () { return '0x' + this.val.toString(16); };
        MemPtr.prototype.add = function (n) {
          return new MemPtr(this.buf ? this.buf.subarray(Number(n)) : null, this.val + BigInt(n));
        };
        MemPtr.prototype.sub = function (o) { return new MemPtr(null, this.val - o.val); };
        MemPtr.prototype.readUtf8String = function (len) {
          if (!this.buf) return '';
          if (typeof len === 'number') return this.buf.subarray(0, len).toString('utf8');
          const nul = this.buf.indexOf(0);
          return (nul >= 0 ? this.buf.subarray(0, nul) : this.buf).toString('utf8');
        };
        MemPtr.prototype.writeByteArray = function (arr) {
          if (arr.length > this.buf.length) throw new Error('BUFFER_OVERFLOW');
          Buffer.from(arr).copy(this.buf, 0);
        };
        MemPtr.prototype.readU32 = function () { return this.buf.readUInt32LE(0); };
        MemPtr.prototype.readU16 = function () { return this.buf.readUInt16LE(0); };
        MemPtr.prototype.readU8 = function () { return this.buf.readUInt8(0); };
        MemPtr.prototype.writeU8 = function (v) { this.buf.writeUInt8(v, 0); };
        MemPtr.prototype.readPointer = function () { return new MemPtr(null, 0x70001000n); };

        function makeCString(str, addr = 0x2000n, ro = false) {
          const b = Buffer.from(str + '\0', 'utf8');
          const p = new MemPtr(b, addr);
          if (ro) {
            p.writeUtf8String = () => { throw new Error('RODATA_FAULT'); };
            p.writeByteArray = () => { throw new Error('RODATA_FAULT'); };
          }
          return p;
        }
        function makeRetval(n) {
          return {
            val: BigInt(n),
            isNull() { return this.val === 0n; },
            toInt32() { return Number(BigInt.asIntN(32, this.val)); },
            replace(v) { this.val = v instanceof MemPtr ? v.val : BigInt(v); },
          };
        }

        const exportAddrs = {};
        let nextAddr = 0x5000n;
        let currentArch = 'x64';
        let currentTid = 9000;

        const sandbox = {
          Process: {
            id: 9000,
            get arch() { return currentArch; },
            getCurrentThreadId: () => currentTid,
            findModuleByAddress: () => ({ name: 'libPacker.so', path: '/data/app/libPacker.so', base: new MemPtr(null, 0x70000000n) }),
            setExceptionHandler: (fn) => { excHandler = fn; },
          },
          Memory: {
            allocUtf8String: (s) => makeCString(s, 0x9000n),
          },
          Module: {
            findExportByName: (_m, name) => {
              if (!exportAddrs[name]) {
                exportAddrs[name] = new MemPtr(null, nextAddr);
                nextAddr += 0x10n;
              }
              return exportAddrs[name];
            },
          },
          Interceptor: {
            attach: (fnPtr, cb) => { hooks[fnPtr.toString()] = cb; },
            replace: () => {},
          },
          Thread: { backtrace: () => [] },
          Backtracer: { FUZZY: 1 },
          NativeFunction: function (fnPtr) {
            if (exportAddrs['pthread_exit'] && fnPtr.toString() === exportAddrs['pthread_exit'].toString()) {
              return () => { pthreadExited = true; };
            }
            return () => currentTid;
          },
          NativeCallback: function (fn) { return fn; },
          ptr: (v) => (v instanceof MemPtr ? v : new MemPtr(null, BigInt(v || 0))),
          send: (m) => sent.push(m),
        };

        vm.runInNewContext(js + '\nantiDetect.apply();', sandbox);

        // 1. Open /proc/self/maps on fd=7, filter lines without overflowing exact read size
        const openat = hooks[exportAddrs['openat'].toString()];
        const readHk = hooks[exportAddrs['read'].toString()];
        const closeHk = hooks[exportAddrs['close'].toString()];

        const mapsCtx = {};
        openat.onEnter.call(mapsCtx, [new MemPtr(null, -100n), makeCString('/proc/self/maps')]);
        openat.onLeave.call(mapsCtx, makeRetval(7));

        const mapsRaw = '7000-7100 r-xp /data/app/libapp.so\n7100-7200 r-xp /memfd:frida-agent-64.so\n7200-7300 rw-p [anon:gum-js-loop]\n';
        const mapsBuf = Buffer.from(mapsRaw, 'utf8'); // exact length, no extra NUL slack!
        const readCtx1 = {};
        const readRet1 = makeRetval(mapsBuf.length);
        readHk.onEnter.call(readCtx1, [new MemPtr(null, 7n), new MemPtr(mapsBuf, 0x3000n)]);
        readHk.onLeave.call(readCtx1, readRet1);
        const filteredMaps = mapsBuf.subarray(0, readRet1.toInt32()).toString('utf8');

        // 2. Close fd=7, then read binary blob containing 'frida' on recycled fd=7 -> MUST NOT touch!
        closeHk.onEnter.call({}, [new MemPtr(null, 7n)]);
        const binPayload = Buffer.from('DEX_BINARY_WITH_frida_LITERAL', 'utf8');
        const binCopy = Buffer.from(binPayload);
        const readCtxBin = {};
        const readRetBin = makeRetval(binCopy.length);
        readHk.onEnter.call(readCtxBin, [new MemPtr(null, 7n), new MemPtr(binCopy, 0x3100n)]);
        readHk.onLeave.call(readCtxBin, readRetBin);

        // 3. /proc/self/task/9005/status scrubs both Name: gum-js-loop AND TracerPid: 999
        const stCtx = {};
        openat.onEnter.call(stCtx, [new MemPtr(null, -100n), makeCString('/proc/self/task/9005/status')]);
        openat.onLeave.call(stCtx, makeRetval(8));
        const stRaw = 'Name:\tgum-js-loop\nState:\tS\nTracerPid:\t99999\nUid:\t10234\n';
        const stBuf = Buffer.from(stRaw, 'utf8');
        const stReadCtx = {};
        const stRet = makeRetval(stBuf.length);
        readHk.onEnter.call(stReadCtx, [new MemPtr(null, 8n), new MemPtr(stBuf, 0x3200n)]);
        readHk.onLeave.call(stReadCtx, stRet);
        const scrubbedStatus = stBuf.subarray(0, stRet.toInt32()).toString('utf8');

        // 4. /proc/self/task/9006/comm scrubs gmain -> Binder:exec
        const cmCtx = {};
        openat.onEnter.call(cmCtx, [new MemPtr(null, -100n), makeCString('/proc/self/task/9006/comm')]);
        openat.onLeave.call(cmCtx, makeRetval(9));
        const cmBuf = Buffer.from('pool-frida-1\n', 'utf8');
        const cmReadCtx = {};
        const cmRet = makeRetval(cmBuf.length);
        readHk.onEnter.call(cmReadCtx, [new MemPtr(null, 9n), new MemPtr(cmBuf, 0x3300n)]);
        readHk.onLeave.call(cmReadCtx, cmRet);
        const scrubbedComm = cmBuf.subarray(0, cmRet.toInt32()).toString('utf8');

        // 5. readlink('/proc/self/fd/12') -> '/dev/null'
        const rlHk = hooks[exportAddrs['readlink'].toString()];
        const rlBuf = Buffer.from('/memfd:frida-agent-64.so (deleted)', 'utf8');
        const rlCtx = {};
        const rlRet = makeRetval(rlBuf.length);
        rlHk.onEnter.call(rlCtx, [makeCString('/proc/self/fd/12'), new MemPtr(rlBuf, 0x3400n), new MemPtr(null, BigInt(rlBuf.length))]);
        rlHk.onLeave.call(rlCtx, rlRet);
        const scrubbedLink = rlBuf.subarray(0, rlRet.toInt32()).toString('utf8');

        // 6. strstr match-only cloaking
        const strstrHk = hooks[exportAddrs['strstr'].toString()];
        const ssCtxFrida = {};
        const ssRetFrida = makeRetval(0x70008888n);
        strstrHk.onEnter.call(ssCtxFrida, [makeCString('hay'), makeCString('gum-js-loop')]);
        strstrHk.onLeave.call(ssCtxFrida, ssRetFrida);

        const ssCtxBenign = {};
        const ssRetBenign = makeRetval(0x70008888n);
        strstrHk.onEnter.call(ssCtxBenign, [makeCString('hay'), makeCString('androidx')]);
        strstrHk.onLeave.call(ssCtxBenign, ssRetBenign);

        // 7. prctl(PR_SET_NAME, rodata 'gmain') replaces pointer without faulting .rodata!
        const prctlHk = hooks[exportAddrs['prctl'].toString()];
        const roGmain = makeCString('gmain', 0x4000n, true);
        const prctlArgs = [new MemPtr(null, 15n), roGmain];
        prctlHk.onEnter.call({ returnAddress: new MemPtr(null, 0x70001000n) }, prctlArgs);
        const renamedThread = prctlArgs[1].readUtf8String();

        // 8. Watchdog killer thread calling _exit(1) gets parked via pthread_exit(0)
        currentTid = 9099;
        const exitHk = hooks[exportAddrs['_exit'].toString()];
        exitHk.onEnter.call({ returnAddress: new MemPtr(null, 0x70001200n), context: {} }, [new MemPtr(null, 1n)]);

        // 9. x64 UD2 (0x0f 0x0b) self-trap advances PC by 2
        const ud2Buf = Buffer.from([0x0f, 0x0b, 0x90, 0x90]);
        const excCtx = { pc: new MemPtr(ud2Buf, 0x70005000n) };
        const ud2Handled = excHandler({ type: 'illegal-instruction', address: new MemPtr(ud2Buf, 0x70005000n), context: excCtx });

        process.stdout.write(JSON.stringify({
          filteredMaps,
          binPreserved: binCopy.equals(binPayload),
          scrubbedStatus,
          scrubbedComm,
          scrubbedLink,
          strstrFridaNull: ssRetFrida.isNull(),
          strstrBenignKept: !ssRetBenign.isNull(),
          renamedThread,
          pthreadExited,
          ud2Handled,
          ud2NextPc: excCtx.pc.toString(),
        }));
        """
        out = subprocess.check_output(
            ["node", "-e", harness, FRIDA_ANTI_DETECT_JS], text=True, timeout=10
        )
        res = json.loads(out)
        assert "frida" not in res["filteredMaps"]
        assert "gum-js-loop" not in res["filteredMaps"]
        assert "libapp.so" in res["filteredMaps"]
        assert res["binPreserved"] is True
        assert "TracerPid:\t0\nUid:\t10234" in res["scrubbedStatus"]
        assert "Name:\tBinder:exec" in res["scrubbedStatus"]
        assert "gum-js-loop" not in res["scrubbedStatus"]
        assert res["scrubbedComm"] == "Binder:exec\n"
        assert res["scrubbedLink"] == "/dev/null"
        assert res["strstrFridaNull"] is True
        assert res["strstrBenignKept"] is True
        assert res["renamedThread"] == "Binder:main"
        assert res["pthreadExited"] is True
        assert res["ud2Handled"] is True
        assert res["ud2NextPc"] == "0x70005002"

    def test_frida_dump_js_handles_libdexfile_vtable_dexfile_erased_magic_and_chunking(self):
        erased_dex = _build_structural_dex(file_size=320, erase_magic=True)
        erased_b64 = base64.b64encode(erased_dex).decode("ascii")

        harness = r"""
        const vm = require('vm');
        const dumpJs = process.argv[1].replace('UNPACK_WAIT_PLACEHOLDER', '4');
        const dexBuf = Buffer.from(process.argv[2], 'base64');

        // Build simulated memory:
        // 0x10000: art::DexFile C++ object on 64-bit Android 10-15:
        //   +0: vtable pointer (0x99990000)
        //   +8: begin_ pointer -> 0x20000 (points to erased-magic DEX!)
        const dexObjBuf = Buffer.alloc(32);
        dexObjBuf.writeBigUInt64LE(0x99990000n, 0);
        dexObjBuf.writeBigUInt64LE(0x20000n, 8);

        const memMap = new Map();
        memMap.set(0x10000n, dexObjBuf);
        memMap.set(0x20000n, dexBuf);

        function SimPtr(addr) { this.val = BigInt(addr || 0); }
        SimPtr.prototype.isNull = function () { return this.val === 0n; };
        SimPtr.prototype.toString = function () { return '0x' + this.val.toString(16); };
        SimPtr.prototype.add = function (n) { return new SimPtr(this.val + BigInt(n)); };
        SimPtr.prototype.sub = function (n) { return new SimPtr(this.val - BigInt(n)); };
        SimPtr.prototype.compare = function (o) { return this.val < o.val ? -1 : (this.val > o.val ? 1 : 0); };
        SimPtr.prototype._slice = function (sz) {
          for (const [base, buf] of memMap.entries()) {
            if (this.val >= base && this.val + BigInt(sz) <= base + BigInt(buf.length)) {
              const off = Number(this.val - base);
              return buf.subarray(off, off + sz);
            }
          }
          throw new Error('UNMAPPED ' + this.toString());
        };
        SimPtr.prototype.readU32 = function () { return this._slice(4).readUInt32LE(0); };
        SimPtr.prototype.readPointer = function () { return new SimPtr(this._slice(8).readBigUInt64LE(0)); };
        SimPtr.prototype.readByteArray = function (sz) {
          const s = this._slice(sz);
          return s.buffer.slice(s.byteOffset, s.byteOffset + s.byteLength);
        };

        const attached = {};
        const sent = [];
        const sandbox = {
          antiDetect: { enabled: true },
          Process: {
            id: 7777,
            pointerSize: 8,
            enumerateRanges: () => [],
            findModuleByName: (name) => {
              if (name === 'libdexfile.so') {
                return {
                  enumerateSymbols: () => [{
                    name: '_ZN3art16ArtDexFileLoader10OpenCommonEPKhmS2_m',
                    type: 'function',
                    address: new SimPtr(0x500100n),
                  }],
                };
              }
              if (name === 'libart.so') {
                return {
                  enumerateSymbols: () => [
                    {
                      name: '_ZN3art11ClassLinker11DefineClassEPNS_6ThreadEPKcmNS_6HandleINS_6mirror11ClassLoaderEEERKNS_7DexFileERKNS_3dex8ClassDefE',
                      type: 'function',
                      address: new SimPtr(0x600100n),
                    },
                    {
                      name: '_ZN3art11ClassLinker10LoadMethodERKNS_7DexFileERKNS_21ClassDataItemIteratorENS_6HandleINS_6mirror5ClassEEEPNS_9ArtMethodE',
                      type: 'function',
                      address: new SimPtr(0x600200n),
                    },
                  ],
                };
              }
              return null;
            },
          },
          Module: { findExportByName: () => null },
          Memory: { scan: () => {} },
          Interceptor: {
            attach: (addr, cb) => { attached[addr.toString()] = cb; },
          },
          ptr: (v) => (v instanceof SimPtr ? v : new SimPtr(BigInt(v))),
          setTimeout: () => {},
          send: (payload, data) => {
            sent.push({
              payload,
              magicHex: data ? Buffer.from(data).subarray(0, 8).toString('hex') : null,
              byteLen: data ? data.byteLength : 0,
            });
          },
        };

        vm.runInNewContext(dumpJs, sandbox);

        // Invoke ClassLinker::DefineClass with art::DexFile* (vptr at +0, begin_ at +8 -> erased-magic DEX!)
        const defineHook = attached['0x600100'];
        defineHook.onEnter.call({}, [
          new SimPtr(0),
          new SimPtr(0),
          new SimPtr(0),
          new SimPtr(0),
          new SimPtr(0x10000n), // art::DexFile*
        ]);

        // Verify target app memory at 0x20000 was NOT mutated (first 8 bytes remain zeroed)
        const targetMemStillZeroed = dexBuf.subarray(0, 8).every((b) => b === 0);

        // Now test chunked transfer by lowering CHUNK_THRESHOLD inside sandbox
        sandbox.CHUNK_THRESHOLD = 128;
        sandbox.CHUNK_SIZE = 100;
        sandbox.collected = {};
        defineHook.onEnter.call({}, [new SimPtr(0x10000n), new SimPtr(0), new SimPtr(0), new SimPtr(0), new SimPtr(0)]);

        process.stdout.write(JSON.stringify({
          hookedAddrs: Object.keys(attached),
          sent,
          targetMemStillZeroed,
        }));
        """
        out = subprocess.check_output(
            ["node", "-e", harness, _FRIDA_DUMP_BODY, erased_b64], text=True, timeout=10
        )
        res = json.loads(out)
        # Hooked ArtDexFileLoader::OpenCommon in libdexfile.so + DefineClass & LoadMethod in libart.so
        assert set(res["hookedAddrs"]) == {"0x500100", "0x600100", "0x600200"}
        assert res["targetMemStillZeroed"] is True

        dex_msgs = [m for m in res["sent"] if m["payload"].get("type") == "dex"]
        assert len(dex_msgs) == 1
        assert dex_msgs[0]["payload"]["erasedMagic"] is True
        # Restored "dex\n035\0" == 6465780a30333500 in outgoing copy!
        assert dex_msgs[0]["magicHex"] == "6465780a30333500"
        assert dex_msgs[0]["byteLen"] == 320

        chunk_msgs = [m for m in res["sent"] if m["payload"].get("type") == "dex_chunk"]
        assert len(chunk_msgs) == 4  # ceil(320 / 100) == 4 chunks
        assert chunk_msgs[0]["magicHex"] == "6465780a30333500"
        assert sum(m["byteLen"] for m in chunk_msgs) == 320

    def test_active_invoke_js_bounded_uleb128_rejects_corrupt_infinite_continuation(self):
        harness = r"""
        const vm = require('vm');
        const src = process.argv[1].replace('ACTIVE_INVOKE_WAIT_PLACEHOLDER', '1');
        // 8 bytes of 0x80 continuation bits (invalid 5+ byte ULEB128) + valid 2-byte ULEB128 (0x80, 0x01 = 128)
        const buf = Buffer.from([0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, 0x80, 0x01]);
        function BPtr(off) { this.off = off; }
        BPtr.prototype.add = function (n) { return new BPtr(this.off + n); };
        BPtr.prototype.readU8 = function () { return buf[this.off]; };

        const sandbox = {
          Process: { id: 1, pointerSize: 8 },
          setTimeout: () => {},
          send: () => {},
        };
        vm.runInNewContext(src, sandbox);
        const bad = sandbox.readUleb128(new BPtr(0), 0, buf.length);
        const good = sandbox.readUleb128(new BPtr(0), 7, buf.length);
        process.stdout.write(JSON.stringify({ bad, good }));
        """
        out = subprocess.check_output(
            ["node", "-e", harness, _ACTIVE_INVOKE_SCRIPT], text=True, timeout=10
        )
        res = json.loads(out)
        assert res["bad"]["ok"] is False
        assert res["good"] == {"value": 128, "nextPos": 9, "ok": True}


# ── 2. FridaEngine Host Chunk Reassembly & ActiveInvoker Collision Tests ──────


class TestFridaHostChunkingAndActiveInvoke:
    def test_frida_engine_reassembles_chunked_dex_and_so_and_cleans_partial_chunks(self, tmp_path):
        seccomp_script = MagicMock()
        seccomp_cb: dict[str, object] = {}
        seccomp_script.on.side_effect = lambda evt, fn: seccomp_cb.__setitem__(evt, fn)
        seccomp_script.load.side_effect = lambda: seccomp_cb["message"](
            {
                "type": "send",
                "payload": {
                    "type": "frida-seccomp-ready",
                    "pid": 2222,
                    "total_threads": 2,
                    "protected_threads": 2,
                    "failed_threads": 0,
                    "filter_result": 0,
                    "no_new_privs_result": 0,
                },
            },
            None,
        )

        stage2_script = MagicMock()
        stage2_cb: dict[str, object] = {}
        stage2_script.on.side_effect = lambda evt, fn: stage2_cb.__setitem__(evt, fn)

        full_dex = _build_structural_dex(file_size=400)
        full_so = b"\x7fELF" + b"\xaa" * 200

        def emit_chunks():
            cb = stage2_cb["message"]
            cb({"type": "send", "payload": {"type": "frida-hooks-ready", "pid": 2222}}, None)
            # Complete 2-chunk DEX
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "dex_chunk",
                        "index": 1,
                        "chunkIndex": 0,
                        "totalChunks": 2,
                        "tag": "open_common",
                    },
                },
                full_dex[:200],
            )
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "dex_chunk",
                        "index": 1,
                        "chunkIndex": 1,
                        "totalChunks": 2,
                        "tag": "open_common",
                    },
                },
                full_dex[200:],
            )
            # Incomplete DEX #2 (target died after chunk 0 of 3 -> must be unlinked!)
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "dex_chunk",
                        "index": 2,
                        "chunkIndex": 0,
                        "totalChunks": 3,
                        "tag": "truncated_stream",
                    },
                },
                full_dex[:100],
            )
            # Complete 2-chunk SO
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "so_chunk",
                        "index": 1,
                        "chunkIndex": 0,
                        "totalChunks": 2,
                        "name": "libjiagu_64.so",
                    },
                },
                full_so[:100],
            )
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "so_chunk",
                        "index": 1,
                        "chunkIndex": 1,
                        "totalChunks": 2,
                        "name": "libjiagu_64.so",
                    },
                },
                full_so[100:],
            )

        stage2_script.load.side_effect = emit_chunks
        fake_session = MagicMock()
        fake_session.create_script.side_effect = [seccomp_script, stage2_script]
        fake_dev = MagicMock()
        fake_dev.spawn.return_value = 2222
        fake_dev.attach.return_value = fake_session
        fake_frida = MagicMock()
        fake_frida.get_usb_device.return_value = fake_dev

        out_dir = tmp_path / "chunk_dump"
        eng = FridaEngine(wait_seconds=1)
        with (
            patch.dict("sys.modules", {"frida": fake_frida}),
            patch("unpack.utils.adb.get_device_serial", return_value=None),
            patch("unpack.engines.frida_engine.time.sleep"),
        ):
            res = eng.dump("com.demo.chunked", out_dir)

        assert res.success is True
        assert len(res.dex_files) == 1
        assert res.dex_files[0].read_bytes() == full_dex
        assert not (out_dir / "classes_002_truncated_stream.dex").exists()
        assert len(res.so_files) == 1
        assert res.so_files[0].read_bytes() == full_so

    def test_active_invoker_exits_early_on_done_and_prevents_multidex_method_idx_overwrite(
        self, tmp_path
    ):
        seccomp_script = MagicMock()
        seccomp_cb: dict[str, object] = {}
        seccomp_script.on.side_effect = lambda evt, fn: seccomp_cb.__setitem__(evt, fn)
        seccomp_script.load.side_effect = lambda: seccomp_cb["message"](
            {
                "type": "send",
                "payload": {
                    "type": "frida-seccomp-ready",
                    "pid": 3333,
                    "total_threads": 1,
                    "protected_threads": 1,
                    "failed_threads": 0,
                    "filter_result": 0,
                    "no_new_privs_result": 0,
                },
            },
            None,
        )

        invoke_script = MagicMock()
        invoke_cb: dict[str, object] = {}
        invoke_script.on.side_effect = lambda evt, fn: invoke_cb.__setitem__(evt, fn)

        def emit_harvest():
            cb = invoke_cb["message"]
            cb({"type": "send", "payload": {"type": "frida-hooks-ready", "pid": 3333}}, None)
            # Two different DEX files both reporting method_idx == 7
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "code_item",
                        "dex_seq": 1,
                        "class_name": "Lcom/app/A;",
                        "method_name": "foo",
                        "method_idx": 7,
                        "code_off": 0x200,
                        "insns_size": 2,
                    },
                },
                b"\x0e\x00\x0e\x00",
            )
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "code_item",
                        "dex_seq": 2,
                        "class_name": "Lcom/app/B;",
                        "method_name": "bar",
                        "method_idx": 7,
                        "code_off": 0x340,
                        "insns_size": 2,
                    },
                },
                b"\x12\x00\x0f\x00",
            )
            cb(
                {
                    "type": "send",
                    "payload": {
                        "type": "done",
                        "classesResolved": 2,
                        "methodsResolved": 2,
                        "methodsCaptured": 2,
                        "methodsNopSkipped": 0,
                    },
                },
                None,
            )

        invoke_script.load.side_effect = emit_harvest
        fake_session = MagicMock()
        fake_session.create_script.side_effect = [seccomp_script, invoke_script]
        fake_dev = MagicMock()
        fake_dev.spawn.return_value = 3333
        fake_dev.attach.return_value = fake_session
        fake_frida = MagicMock()
        fake_frida.get_usb_device.return_value = fake_dev

        inv = ActiveInvoker(wait_seconds=30, harvest_delay=10)
        out_dir = tmp_path / "active_out"
        with (
            patch.dict("sys.modules", {"frida": fake_frida}),
            patch("unpack.utils.adb.get_device_serial", return_value=None),
        ):
            res = inv.invoke("com.demo.active", out_dir)

        assert res.success is True
        assert res.duration_ms < 2000  # Returned immediately on "done" instead of sleeping 45s!
        manifest = json.loads((out_dir / "codeitems_manifest.json").read_text(encoding="utf-8"))
        assert len(manifest) == 2
        assert manifest[0]["insns_file"] != manifest[1]["insns_file"]
        assert (out_dir / manifest[0]["insns_file"]).read_bytes() == b"\x0e\x00\x0e\x00"
        assert (out_dir / manifest[1]["insns_file"]).read_bytes() == b"\x12\x00\x0f\x00"


# ── 3. Memory Engine Erased-Magic Carving, CDEX & Multi-Process Tests ─────────


class TestMemoryRescanAndEbpfExcellence:
    def test_validate_dex_header_bytes_accepts_dex_cdex_and_erased_and_rejects_garbage(self):
        std_dex = _build_structural_dex(file_size=512, erase_magic=False)
        cdex = _build_structural_dex(file_size=512, cdex=True)
        erased = _build_structural_dex(file_size=512, erase_magic=True)

        assert validate_dex_header_bytes(std_dex) == (512, "dex")
        assert validate_dex_header_bytes(cdex) == (512, "cdex")
        assert validate_dex_header_bytes(erased) == (512, "erased_dex")

        restored = restore_erased_dex_magic(erased)
        assert restored[:8] == b"dex\n035\x00"
        assert restored[8:] == erased[8:]

        # Adversarial garbage with header_size=0x70 and endian_tag=0x12345678
        # MUST be rejected when section tables are empty, unaligned, or out-of-bounds!
        fake_empty = bytearray(512)
        struct.pack_into("<III", fake_empty, 32, 512, 0x70, 0x12345678)
        assert validate_dex_header_bytes(bytes(fake_empty)) is None

        unaligned = bytearray(erased)
        struct.pack_into("<II", unaligned, 56, 4, 0x71)  # unaligned string_ids_off
        assert validate_dex_header_bytes(bytes(unaligned)) is None

        oob_section = bytearray(erased)
        struct.pack_into("<II", oob_section, 96, 100, 0xAC)  # 0xAC + 3200 > 512
        assert validate_dex_header_bytes(bytes(oob_section)) is None

    def test_sliding_dex_scan_carves_erased_magic_and_cdex_in_anonymous_region(self):
        arena = bytearray(8192)
        erased = _build_structural_dex(file_size=512, erase_magic=True)
        cdex = _build_structural_dex(file_size=512, cdex=True)
        arena[1024 : 1024 + len(erased)] = erased
        arena[4096 : 4096 + len(cdex)] = cdex

        # Default scan finds CDEX; include_erased_magic=True finds both!
        assert _sliding_dex_scan(bytes(arena)) == [4096]
        assert _sliding_dex_scan(bytes(arena), include_erased_magic=True) == [1024, 4096]

    def test_discover_package_pids_combines_zygote_siblings_and_forked_children(self):
        def fake_shell(_serial, cmd, root=True, timeout=5):
            if cmd == "pgrep -P 1000":
                return "1001\n"
            if "/proc/[0-9]*" in cmd:
                return "1000\n2050\n"  # 2050 is Zygote-spawned com.demo.app:remote
            if cmd == "pgrep -P 1001":
                return ""
            if cmd == "pgrep -P 2050":
                return "2055\n1000\n"  # 2055 is grandchild; duplicate 1000 ignored
            return ""

        with patch("unpack.engines.memory_engine.adb_shell", side_effect=fake_shell):
            pids = _discover_package_pids("SER-1", "com.demo.app", "1000")
        assert pids == ["1000", "1001", "2050", "2055"]

    def test_memory_engine_dumps_cdex_and_erased_magic_and_deduplicates_across_pids(
        self, tmp_path
    ):
        cdex_blob = _build_structural_dex(file_size=512, cdex=True, fill_byte=0x22)
        erased_blob = _build_structural_dex(file_size=512, erase_magic=True, fill_byte=0x33)

        maps_pid_100 = (
            "10000000-10001000 r--p 00000000 00:00 0 [anon:dalvik-cdex]\n"
            "20000000-20002000 rw-p 00000000 00:00 0 [anon:libc_malloc]\n"
        )
        # Child PID 101 maps the exact same CDEX -> must be deduplicated by SHA-256!
        maps_pid_101 = "30000000-30001000 r--p 00000000 00:00 0 [anon:dalvik-dup]\n"

        probe_100 = (
            base64.b64encode(cdex_blob[:256]).decode()
            + "\n---PROBE_SEP---\n"
            + base64.b64encode(erased_blob[:256]).decode()
            + "\n---PROBE_SEP---\n"
        )
        probe_101 = base64.b64encode(cdex_blob[:256]).decode() + "\n---PROBE_SEP---\n"
        probe_calls = iter([probe_100, probe_101])

        def fake_shell(_serial, cmd, root=False, timeout=10):
            if cmd.startswith("am force-stop"):
                return ""
            if cmd.startswith("monkey -p"):
                return "No activities found to run"
            if "resolve-activity" in cmd:
                return "com.demo.app/.MainActivity\n"
            if cmd.startswith("am start -n"):
                return "Starting: Intent"
            if cmd.startswith("pidof"):
                return "100\n"
            if cmd == "cat /proc/100/maps":
                return maps_pid_100
            if cmd == "cat /proc/101/maps":
                return maps_pid_101
            if cmd == "sh /data/local/tmp/_probe.sh":
                return next(probe_calls)
            return ""

        def fake_read_mem(_serial, pid, addr, size, **kwargs):
            if addr in (0x10000000, 0x30000000):
                return cdex_blob[:size]
            if addr == 0x20000000:
                return erased_blob[:size]
            return b""

        eng = MemoryEngine(wait_seconds=1)
        fake_waiter = MagicMock()
        fake_waiter.wait.return_value = SimpleNamespace(reason="threads_stable")

        with (
            patch("unpack.engines.memory_engine.adb_shell", side_effect=fake_shell),
            patch("unpack.engines.memory_engine.adb_cmd"),
            patch("unpack.engines.memory_engine.read_proc_mem", side_effect=fake_read_mem),
            patch("unpack.engines.memory_engine._discover_package_pids", return_value=["100", "101"]),
            patch("unpack.engines.memory_engine.time.sleep"),
            patch("unpack.utils.wait.SmartWaiter", return_value=fake_waiter),
        ):
            res = eng.dump("com.demo.app", tmp_path / "mem_out", device_serial="SER-1")

        assert res.success is True
        assert len(res.dex_files) == 2
        dumped_payloads = [p.read_bytes() for p in res.dex_files]
        assert cdex_blob in dumped_payloads
        # Erased-magic DEX had its "dex\n035\x00" header restored automatically!
        assert (b"dex\n035\x00" + erased_blob[8:]) in dumped_payloads

    def test_rescan_recovers_erased_magic_across_multiple_pidof_pids_and_inner_classes(
        self, tmp_path
    ):
        extractor = ComponentExtractor()
        comps = extractor.classify_components(["com.demo.app.Auth$LoginActivity"])
        assert comps == [{"name": "com.demo.app.Auth$LoginActivity", "type": "activity"}]

        erased_blob = _build_structural_dex(file_size=512, erase_magic=True, fill_byte=0x44)
        maps_1 = "10000000-10000400 rw-p 00000000 00:00 0 [anon:dalvik-empty]\n"
        maps_2 = "20000000-20000400 rw-p 00000000 00:00 0 [anon:dalvik-erased]\n"

        rescanner = IncrementalRescanner()
        with (
            patch(
                "unpack.engines.rescan.adb_shell",
                side_effect=["100 200\n", maps_1, maps_2],
            ),
            patch(
                "unpack.engines.rescan.read_proc_mem",
                side_effect=[b"\x00" * 512, erased_blob],
            ),
        ):
            found = rescanner._rescan_pid_memory("SER-1", "com.demo.app", tmp_path, 0, set())

        assert len(found) == 1
        assert found[0].read_bytes()[:8] == b"dex\n035\x00"

    def test_ebpf_android10_15_symbols_uprobe_generation_and_log_dedup(self):
        readelf_dexfile = """
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000028400   512 FUNC    GLOBAL DEFAULT   13 _ZN3art16ArtDexFileLoader10OpenCommonEPKhmS2_mRKNSt3__112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEjPKNS_10OatDexFileEbbPS9_PNS_22DexFileLoaderErrorCodeE@@LIBDEXFILE_1
     2: 0000000000019c10   160 FUNC    GLOBAL DEFAULT   13 _ZN3art15StandardDexFileC2EPKhmRKNSt3__112basic_stringIcNS3_11char_traitsIcEENS3_9allocatorIcEEEEjPKNS_10OatDexFileE
"""
        readelf_art = """
   Num:    Value          Size Type    Bind   Vis      Ndx Name
     1: 0000000000210040   480 FUNC    GLOBAL DEFAULT   14 _ZN3art11ClassLinker10LoadMethodERKNS_7DexFileERKNS_21ClassDataItemIteratorENS_6HandleINS_6mirror5ClassEEEPNS_9ArtMethodE
"""
        syms = _parse_readelf_symbols(
            readelf_dexfile,
            "/apex/com.android.art/lib64/libdexfile.so",
            target_keys=("dexfile_ctor", "dexfile_open"),
        )
        syms.update(
            _parse_readelf_symbols(
                readelf_art,
                "/apex/com.android.art/lib64/libart.so",
                target_keys=("load_method",),
            )
        )
        assert "ArtDexFileLoader" in syms["dexfile_open"].name
        assert "StandardDexFile" in syms["dexfile_ctor"].name
        assert "LoadMethod" in syms["load_method"].name

        for info in syms.values():
            info.probeable = True
            info.probe_target = info.offset

        bt_script = _generate_bpftrace_script("/apex/com.android.art/lib64/libart.so", syms)
        assert "uprobe:/apex/com.android.art/lib64/libdexfile.so:0x28400" in bt_script
        assert "uprobe:/apex/com.android.art/lib64/libdexfile.so:0x19c10" in bt_script
        assert "uprobe:/apex/com.android.art/lib64/libart.so:0x210040" in bt_script
        assert "0x78656463" in bt_script  # CompactDEX magic
        assert "0x12345678" in bt_script  # Erased-magic endian tag
        assert "BS=4096" in _DUMP_HELPER_SCRIPT

        noisy_log = (
            "[12:00:01] INFO EBPF_DUMP: 4444 0x70001000 112\n"
            "EBPF_DUMP: 4444 0x70001000 112\n"  # duplicate -> deduplicated
            "EBPF_DUMP: 4444 0x70002000 4096\n"
            "EBPF_DUMP: 4444 0x0 512\n"  # null base rejected
        )
        assert _parse_dump_entries(noisy_log) == [
            (4444, 0x70001000, 112),
            (4444, 0x70002000, 4096),
        ]

        # Also verify EbpfEngine pulls & restores erased-magic DEX dumps
        erased_dex = _build_structural_dex(file_size=320, erase_magic=True)
        ebpf_eng = EbpfEngine(wait_seconds=1)
        assert ebpf_eng.unavailable_reason is None
        assert restore_erased_dex_magic(erased_dex)[:8] == b"dex\n035\x00"


# ── 4. ADB, APK Zip-Bomb/Traversal, SmartWaiter & AppExerciser Safety ─────────


class TestDeviceAndArchiveSafetyExcellence:
    def test_validate_device_serial_blocks_option_and_shell_injection(self):
        for valid in (
            "R58M123456A",
            "emulator-5554",
            "192.168.1.40:5555",
            "[::1]:5555",
            "adb-serial._adb-tls-connect._tcp",
        ):
            assert validate_device_serial(valid) == valid

        for malicious in (
            "",
            "-H",
            "--help",
            "-s evil",
            "SER;reboot",
            "SER$(id)",
            "SER\n123",
            "SER`id`",
        ):
            with pytest.raises(ValueError, match="Invalid ADB serial"):
                validate_device_serial(malicious)

    def test_check_root_and_read_proc_mem_support_adbd_root_fallback(self):
        # Simulate emulator where `su` fails (exit 127) but `adbd` runs directly as uid=0
        def fake_shell(_serial, cmd, timeout=5, root=False):
            if root:
                raise subprocess.CalledProcessError(127, cmd)
            return "uid=0(root) gid=0(root)"

        with patch("unpack.utils.adb.adb_shell", side_effect=fake_shell):
            assert check_root("emulator-5554") is True

        captured_cmds: list[list[str]] = []

        def fake_co(argv, timeout=30):
            captured_cmds.append(argv)
            return b"_" * 16 + b"PAYLOAD!" + b"_" * 64

        with patch("unpack.utils.adb.subprocess.check_output", side_effect=fake_co):
            chunk = read_proc_mem("emulator-5554", 4321, 16, 8, block_size=64)
        assert chunk == b"PAYLOAD!"
        assert len(captured_cmds) == 1
        assert "su -c '" in captured_cmds[0][-1] and " || dd " in captured_cmds[0][-1]

    def test_parse_dex_map_regions_anonymous_toggle_and_system_filtering(self):
        maps = (
            "1000-3000 rw-p 00000000 00:00 0 [anon:libc_malloc]\n"
            "3000-8000 rw-p 00000000 00:00 0 [stack]\n"
            "8000-d000 r--p 00000000 00:00 0 /system_ext/framework/ext.jar\n"
            "d000-f000 r--p 00000000 00:00 0 /data/app/base.dex\n"
        )
        assert [r.start for r in parse_dex_map_regions(maps)] == [0xD000]
        assert [r.start for r in parse_dex_map_regions(maps, include_anonymous=True)] == [
            0x1000,
            0xD000,
        ]

    def test_zip_bomb_spoofed_header_symlink_and_zip_slip_defenses(self, tmp_path):
        assert is_safe_zip_member("classes.dex") is True
        assert is_safe_zip_member("lib/arm64-v8a/libfoo.so") is True
        for bad in ("", "../evil.dex", "a/../../b", "/etc/passwd", r"a\b.dex", "C:evil", "a\x00b"):
            assert is_safe_zip_member(bad) is False
            with pytest.raises(ZipSafetyError):
                safe_resolve_child(tmp_path, bad)

        # 1. Honest oversized zip-bomb AndroidManifest.xml (3 MiB > 1 MiB custom cap)
        bomb_apk = tmp_path / "bomb.apk"
        with zipfile.ZipFile(bomb_apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"\x00" * (3 * 1024 * 1024))

        with (
            zipfile.ZipFile(bomb_apk, "r") as zf,
            pytest.raises(ZipSafetyError, match="exceeds"),
        ):
            safe_read_zip_entry(zf, "AndroidManifest.xml", max_uncompressed_bytes=512 * 1024)

        # Verify get_package_name & ComponentExtractor block high-ratio bomb BEFORE androguard runs
        with patch("androguard.core.apk.APK") as mock_ag:
            assert get_package_name(bomb_apk) is None
            assert ComponentExtractor().extract_manifest_strings(bomb_apk) == []
        mock_ag.assert_not_called()

        # 2. High-ratio compression bomb (2 MiB of zeros < 16 MiB cap, >1000x ratio > 200x limit)
        ratio_buf = io.BytesIO()
        with zipfile.ZipFile(ratio_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"\x00" * (2 * 1024 * 1024))
        with (
            zipfile.ZipFile(io.BytesIO(ratio_buf.getvalue()), "r") as zf,
            pytest.raises(ZipSafetyError, match="compression ratio"),
        ):
            safe_read_zip_entry(
                zf,
                "AndroidManifest.xml",
                max_uncompressed_bytes=16 * 1024 * 1024,
                max_ratio=200.0,
            )

        # 3. Spoofed-header zip bomb & streaming inflate overrun
        raw_buf = io.BytesIO()
        with zipfile.ZipFile(raw_buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"A" * (256 * 1024))
        spoofed_bytes = bytearray(raw_buf.getvalue())
        spoofed_bytes = spoofed_bytes.replace(struct.pack("<I", 256 * 1024), struct.pack("<I", 64))
        with (
            zipfile.ZipFile(io.BytesIO(bytes(spoofed_bytes)), "r") as zf,
            pytest.raises((ZipSafetyError, zipfile.BadZipFile)),
        ):
            safe_read_zip_entry(zf, "AndroidManifest.xml", max_uncompressed_bytes=4096)

        # Direct streaming overrun guard when open() yields past declared header size
        with zipfile.ZipFile(io.BytesIO(raw_buf.getvalue()), "r") as zf:
            real_info = zf.getinfo("AndroidManifest.xml")
            real_open = zf.open
            fake_info = zipfile.ZipInfo("AndroidManifest.xml")
            fake_info.file_size = 64
            fake_info.compress_size = 64
            with (
                patch.object(zf, "open", side_effect=lambda _i, mode="r": real_open(real_info, mode)),
                pytest.raises(ZipSafetyError, match="inflated past limit"),
            ):
                safe_read_zip_entry(zf, fake_info, max_uncompressed_bytes=4096)

        # 4. Symlink & traversal entries rejected during safe_extract_zip
        sym_zip = tmp_path / "symlink.apk"
        with zipfile.ZipFile(sym_zip, "w") as zf:
            sym_info = zipfile.ZipInfo("assets/link")
            sym_info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(sym_info, "/etc/passwd")
        with (
            zipfile.ZipFile(sym_zip, "r") as zf,
            pytest.raises(ZipSafetyError, match="symlink"),
        ):
            safe_extract_zip(zf, tmp_path / "extracted")

    def test_apk_manifest_axml_adversarial_bounds_and_validators(self, tmp_path):
        # Crafted AXML UTF-8 string pool with NO NUL byte + UTF-16 pool with 0x8000 truncated header
        utf8_pool = bytearray(64)
        struct.pack_into("<HHI", utf8_pool, 0, 0x0001, 0x001C, len(utf8_pool))
        struct.pack_into("<IIII", utf8_pool, 8, 1, 0, 1 << 8, 32)  # 1 UTF-8 string at offset 32
        struct.pack_into("<I", utf8_pool, 28, 0)
        utf8_pool[32:] = b"\x05\x05" + b"X" * 30  # missing trailing NUL!
        parsed_utf8 = _parse_string_pool(bytes(utf8_pool))
        assert parsed_utf8 == ["X" * 30]

        utf16_trunc = bytearray(34)
        struct.pack_into("<HHI", utf16_trunc, 0, 0x0001, 0x001C, len(utf16_trunc))
        struct.pack_into("<IIII", utf16_trunc, 8, 1, 0, 0, 32)  # UTF-16 string at offset 32
        struct.pack_into("<I", utf16_trunc, 28, 0)
        struct.pack_into("<H", utf16_trunc, 32, 0x8001)  # 32-bit length flag, but EOF before +2!
        assert _parse_string_pool(bytes(utf16_trunc)) == [""]

        # Malicious package name from androguard must NOT pass through get_package_name
        evil_apk = tmp_path / "evil.apk"
        with zipfile.ZipFile(evil_apk, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00")
            zf.writestr("../../outside.txt", b"zip-slip")
        assert list_apk_files(evil_apk) == ["classes.dex"]

        fake_ag_apk = MagicMock()
        fake_ag_apk.get_package.return_value = "com.evil;rm -rf /"
        with patch("androguard.core.apk.APK", return_value=fake_ag_apk):
            assert get_package_name(evil_apk) is None

        # Component & Intent Action validators
        assert validate_component_name("com.demo.app/.MainActivity") == "com.demo.app/.MainActivity"
        assert validate_component_name(".ui.Login$InnerActivity") == ".ui.Login$InnerActivity"
        for bad_comp in ("", "/system/bin/sh: cmd: not found", "com.demo/a/b", "com.demo/;id"):
            with pytest.raises(ValueError):
                validate_component_name(bad_comp)

        assert (
            validate_intent_action("android.intent.action.BOOT_COMPLETED")
            == "android.intent.action.BOOT_COMPLETED"
        )
        with pytest.raises(ValueError):
            validate_intent_action("android.intent.action.BOOT;reboot")

        # AdbProcessController.launch_package rejects shell error strings containing '/'
        ctrl = AdbProcessController("SER-1")
        with (
            patch(
                "unpack.engines.frida_guard.adb_shell",
                side_effect=["No activities found to run", "/system/bin/sh: cmd: not found"],
            ),
            pytest.raises(FridaProtectionError, match="could not resolve"),
        ):
            ctrl.launch_package("com.demo.app")

        with pytest.raises(ValueError, match="Unsupported signal"):
            ctrl.send_signal_verified(ProcessIdentity(pid=100, cmdline="com.demo.app"), "9;id")

        # pull_all_splits deduplicates colliding split basenames
        pm_out = "package:/data/app/a/split_config.apk\npackage:/data/app/b/split_config.apk\n"
        pulled_dests: list[Path] = []

        def fake_pull(_serial, op, _remote, local_str, timeout=120):
            assert op == "pull"
            p = Path(local_str)
            p.write_bytes(b"PK\x03\x04")
            pulled_dests.append(p)
            return ""

        with (
            patch("unpack.utils.apk.adb_shell", return_value=pm_out),
            patch("unpack.utils.apk.adb_cmd", side_effect=fake_pull),
        ):
            splits = pull_all_splits("com.demo.app", "SER-1", tmp_path / "splits")
        assert len(splits) == 2
        assert splits[0].name != splits[1].name

    def test_smart_waiter_hidepid2_root_fallback_and_jitter_vs_ramp_discrimination(self):
        # 1. Android 11-15 hidepid=2: unrooted returns "0", rooted returns "18"
        waiter = SmartWaiter(poll_interval=0.01, stable_rounds=3, max_wait=10.0, min_wait=0.0)
        root_flags: list[bool] = []

        def fake_shell(_serial, _cmd, timeout=5, root=False):
            root_flags.append(root)
            return "18\n" if root else "0\n"

        with patch("unpack.utils.wait.adb_shell", side_effect=fake_shell):
            assert waiter._get_thread_count("SER-1", "4321") == 18
        assert root_flags == [False, True]

        # 2. Bounded ±1 jitter plateau ([15, 16, 15, 15]) converges cleanly
        jitter_counts = iter([15, 16, 15, 15])
        with (
            patch.object(waiter, "_get_thread_count", side_effect=jitter_counts),
            patch.object(waiter, "_check_logcat_ready", return_value=False),
            patch("unpack.utils.wait.time") as mock_time,
        ):
            t = [0.0]
            mock_time.monotonic = lambda: (t.__setitem__(0, t[0] + 0.2) or t[0])
            mock_time.sleep = lambda _x: None
            res = waiter.wait("SER-1", "4321")
        assert res.reason == "threads_stable"
        assert res.thread_counts == [15, 16, 15, 15]

        # 3. check_dex_maps=True waits while DEX region count is still growing even if threads flat
        map_waiter = SmartWaiter(
            poll_interval=0.01,
            stable_rounds=2,
            max_wait=10.0,
            min_wait=0.0,
            check_dex_maps=True,
        )
        with (
            patch.object(map_waiter, "_get_thread_count", side_effect=iter([12, 12, 12, 12])),
            patch.object(map_waiter, "_get_dex_region_count", side_effect=iter([1, 2, 3, 3])),
            patch.object(map_waiter, "_check_logcat_ready", return_value=False),
            patch("unpack.utils.wait.time") as mock_time,
        ):
            t = [0.0]
            mock_time.monotonic = lambda: (t.__setitem__(0, t[0] + 0.2) or t[0])
            mock_time.sleep = lambda _x: None
            map_res = map_waiter.wait("SER-1", "4321")
        assert map_res.reason == "threads_stable"
        assert map_res.dex_region_counts == [1, 2, 3, 3]

    def test_app_exerciser_component_broadcast_foreground_and_screen_scaling(self):
        scaled = scale_interactions_for_screen(720, 1280)
        assert len(scaled) == 7
        assert "input tap 360 640" in scaled

        exerciser = AppExerciser(
            rounds=1,
            delay=0.0,
            components=[
                {"type": "activity", "name": ".Auth$LoginActivity"},
                {"type": "activity", "name": "evil;reboot"},  # invalid -> safely skipped
            ],
            broadcast_actions=[
                "android.intent.action.BOOT_COMPLETED",
                "bad action;id",  # invalid -> safely skipped
            ],
            ensure_foreground=True,
            screen_size=(720, 1280),
        )
        run_calls: list[tuple] = []
        with (
            patch(
                "unpack.utils.exerciser.adb_shell",
                return_value="topResumedActivity=ActivityRecord{com.android.launcher3/.Launcher}",
            ),
            patch(
                "unpack.utils.exerciser.adb_run",
                side_effect=lambda *a, **kw: run_calls.append(a),
            ),
        ):
            res = exerciser.exercise("SER-1", "com.demo.app")

        assert res.foreground_recoveries == 1
        assert res.components_triggered == 1
        assert res.broadcasts_sent == 1
        # 1 valid component + 1 valid broadcast + 7 scaled UI interactions = 9 actions
        assert res.actions_performed == 9
        # '$' inner-class component is shell-quoted with single quotes; clean action is passed intact
        assert any("'com.demo.app/.Auth$LoginActivity'" in c for c in run_calls)
        assert any("android.intent.action.BOOT_COMPLETED" in c for c in run_calls)
