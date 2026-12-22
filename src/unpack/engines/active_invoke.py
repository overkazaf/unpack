from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

from unpack.engines.frida_guard import (
    AdbProcessController,
    FridaMode,
    FridaProcessGuard,
)
from unpack.engines.frida_scripts import (
    FRIDA_ANTI_DETECT_JS,
    check_frida_usb_available,
    format_frida_error,
)
from unpack.logging_config import get_logger
from unpack.utils.apk import validate_package_name

log = get_logger(__name__)


@dataclass
class ActiveInvokeResult:
    success: bool = False
    code_items: list[dict] = field(default_factory=list)
    classes_resolved: int = 0
    methods_resolved: int = 0
    methods_captured: int = 0
    methods_nop_skipped: int = 0
    error: str | None = None
    duration_ms: int = 0
    frida_mode_used: str | None = None
    diagnostics: list[dict] = field(default_factory=list)


_ANTI_DETECT_BLOCK = "'use strict';\n" + FRIDA_ANTI_DETECT_JS + "\nantiDetect.apply();\n"
_DIAGNOSTICS_ONLY_BLOCK = (
    "'use strict';\n"
    + FRIDA_ANTI_DETECT_JS
    + "\nantiDetect.enabled = false;\nantiDetect.apply();\n"
)

_ACTIVE_INVOKE_SCRIPT = r"""
// ════════════════════════════════════════════════════════
// FART-style Active Method Invocation (Android 8–15 ART)
//
// Goal: force the packer to decrypt every method's
// CodeItem by resolving all classes and methods, then
// walk the ART runtime to capture the now-decrypted
// bytecode (including erased-magic & vtable DexFile*).
// ════════════════════════════════════════════════════════

var BATCH_SIZE = 100;
var BATCH_DELAY_MS = 30;
var HARVEST_YIELD_EVERY = 250;
var HARVEST_YIELD_MS = 10;
var WAIT_BEFORE_HARVEST = ACTIVE_INVOKE_WAIT_PLACEHOLDER;

var stats = {
    classesResolved: 0,
    methodsResolved: 0,
    methodsCaptured: 0,
    methodsNopSkipped: 0,
    errors: 0
};

var harvestedDexBases = {};
var capturedMethodKeys = {};

// ── Framework class filter ──

var SKIP_PREFIXES = [
    'java.', 'javax.', 'sun.', 'com.sun.',
    'android.', 'androidx.', 'dalvik.',
    'com.android.', 'com.google.android.',
    'org.apache.', 'org.json.', 'org.xml.',
    'kotlin.', 'kotlinx.',
    'org.intellij.', 'org.jetbrains.',
];

function isAppClass(name) {
    for (var i = 0; i < SKIP_PREFIXES.length; i++) {
        if (name.indexOf(SKIP_PREFIXES[i]) === 0) return false;
    }
    return true;
}

// ── DEX Header & Polymorphic DexFile* Validation ──

function isPlausibleDexBase(addr) {
    try {
        if (!addr || addr.isNull()) return false;
        var fileSize = addr.add(32).readU32();
        if (fileSize < 112 || fileSize > 100 * 1024 * 1024) return false;
        var headerSize = addr.add(36).readU32();
        if (headerSize !== 0x70) return false;
        var endianTag = addr.add(40).readU32();
        if (endianTag !== 0x12345678 && endianTag !== 0x78563412) return false;

        var magic = addr.readU32();
        if (magic === 0x0a786564) {
            return true;
        }

        // Erased-magic validation: verify core section offsets & bounds
        var classDefsSize = addr.add(96).readU32();
        var classDefsOff = addr.add(100).readU32();
        var stringIdsSize = addr.add(56).readU32();
        var stringIdsOff = addr.add(60).readU32();
        if (classDefsSize === 0 || classDefsOff < 0x70 || (classDefsOff & 3) !== 0) return false;
        if (classDefsOff + classDefsSize * 32 > fileSize) return false;
        if (stringIdsSize > 0 && (stringIdsOff < 0x70 || stringIdsOff + stringIdsSize * 4 > fileSize)) {
            return false;
        }
        return true;
    } catch (e) {
        return false;
    }
}

function resolveDexBase(candidate) {
    if (!candidate || candidate.isNull()) return null;
    if (isPlausibleDexBase(candidate)) return candidate;

    // On Android 10–15, mCookie entries are art::DexFile* C++ objects with
    // vptr at +0 and begin_ at +pointerSize (or container data_begin_ at +3/+4*pointerSize).
    var ps = Process.pointerSize;
    var offsets = [ps, 0, ps * 3, ps * 4];
    for (var i = 0; i < offsets.length; i++) {
        try {
            var ptrField = candidate.add(offsets[i]).readPointer();
            if (isPlausibleDexBase(ptrField)) {
                return ptrField;
            }
        } catch (e) {}
    }
    return null;
}

// ── Phase 1: Resolve all classes and methods ──

function resolveAllMethods() {
    send({ type: 'status', message: 'Phase 1: enumerating loaded classes...' });

    var appClasses = [];
    Java.enumerateLoadedClasses({
        onMatch: function (name) {
            if (isAppClass(name)) {
                appClasses.push(name);
            }
        },
        onComplete: function () {}
    });

    send({ type: 'status', message: 'Found ' + appClasses.length + ' app classes to resolve' });

    var batch = 0;
    for (var i = 0; i < appClasses.length; i++) {
        try {
            var cls = Java.use(appClasses[i]);
            stats.classesResolved++;

            // getDeclaredMethods forces ART to resolve every method
            // in this class — triggering packer decrypt hooks
            var methods = cls.class.getDeclaredMethods();
            for (var j = 0; j < methods.length; j++) {
                try {
                    methods[j].setAccessible(true);
                    stats.methodsResolved++;
                } catch (e) {}
            }

            // Also resolve constructors
            var ctors = cls.class.getDeclaredConstructors();
            for (var k = 0; k < ctors.length; k++) {
                try {
                    ctors[k].setAccessible(true);
                    stats.methodsResolved++;
                } catch (e) {}
            }
        } catch (e) {
            stats.errors++;
        }

        batch++;
        if (batch >= BATCH_SIZE) {
            batch = 0;
            // Yield to prevent ANR — use a blocking sleep via Thread
            try {
                Java.use('java.lang.Thread').sleep(BATCH_DELAY_MS);
            } catch (e) {}

            if ((i % 500) === 0) {
                send({
                    type: 'progress',
                    phase: 'resolve',
                    current: i,
                    total: appClasses.length,
                    classes: stats.classesResolved,
                    methods: stats.methodsResolved
                });
            }
        }
    }

    send({
        type: 'status',
        message: 'Phase 1 done: ' + stats.classesResolved + ' classes, ' +
                 stats.methodsResolved + ' methods resolved'
    });
}

// ── Phase 2: Harvest CodeItems from ART runtime ──

function harvestCodeItems() {
    send({ type: 'status', message: 'Phase 2: harvesting CodeItems from ART memory...' });

    var libart = Process.findModuleByName('libart.so') || Process.findModuleByName('libdexfile.so');
    if (!libart) {
        send({ type: 'status', message: 'WARNING: libart.so/libdexfile.so not found, skipping ART walk' });
        return;
    }

    var dexCount = 0;

    Java.enumerateClassLoaders({
        onMatch: function (loader) {
            try {
                var pathList = loader.pathList;
                if (!pathList || !pathList.value) return;
                var dexElements = pathList.value.dexElements.value;
                for (var i = 0; i < dexElements.length; i++) {
                    var element = dexElements[i];
                    var dexFile = element.dexFile;
                    if (!dexFile || !dexFile.value) continue;

                    var cookie = dexFile.value.mCookie;
                    if (!cookie || !cookie.value) continue;

                    var cookieArr;
                    try {
                        cookieArr = Java.array('long', cookie.value);
                    } catch (e) {
                        continue;
                    }

                    for (var ci = 0; ci < cookieArr.length; ci++) {
                        var rawVal = cookieArr[ci];
                        if (!rawVal) continue;
                        var candidate = ptr(rawVal.toString());
                        if (candidate.isNull()) continue;

                        var dexBase = resolveDexBase(candidate);
                        if (!dexBase) continue;

                        var baseKey = dexBase.toString();
                        if (harvestedDexBases[baseKey]) continue;
                        harvestedDexBases[baseKey] = true;
                        dexCount++;
                        harvestFromDex(dexBase, dexCount);
                    }
                }
            } catch (e) {}
        },
        onComplete: function () {}
    });

    // Fallback: if hidden-API restrictions hid mCookie, scan readable app memory
    // for standard or erased-magic DEX headers.
    if (dexCount === 0) {
        Process.enumerateRanges('r--').forEach(function (range) {
            if (range.size < 112) return;
            if (range.file && range.file.path) {
                var p = range.file.path;
                if (p.indexOf('/system/') === 0 ||
                    p.indexOf('/apex/') === 0 ||
                    p.indexOf('/vendor/') === 0 ||
                    p.indexOf('/product/') === 0) return;
            }
            try {
                Memory.scan(range.base, range.size, '70 00 00 00 78 56 34 12', {
                    onMatch: function (sigAddr) {
                        if (sigAddr.compare(range.base.add(36)) < 0) return;
                        var dexBase = sigAddr.sub(36);
                        var baseKey = dexBase.toString();
                        if (harvestedDexBases[baseKey]) return;
                        if (isPlausibleDexBase(dexBase)) {
                            harvestedDexBases[baseKey] = true;
                            dexCount++;
                            harvestFromDex(dexBase, dexCount);
                        }
                    },
                    onError: function () {},
                    onComplete: function () {}
                });
            } catch (e) {}
        });
    }

    send({
        type: 'status',
        message: 'Phase 2 done: captured ' + stats.methodsCaptured +
                 ' CodeItems across ' + dexCount + ' DEX region(s), skipped ' +
                 stats.methodsNopSkipped + ' NOP methods'
    });
}

function harvestFromDex(dexBase, dexSeq) {
    try {
        var fileSize = dexBase.add(32).readU32();
        var headerSize = dexBase.add(36).readU32();
        if (headerSize !== 0x70) return;
        if (fileSize < 112 || fileSize > 100 * 1024 * 1024) return;

        var classDefsSize = dexBase.add(96).readU32();
        var classDefsOff = dexBase.add(100).readU32();
        var methodIdsSize = dexBase.add(88).readU32();

        if (classDefsSize === 0 || classDefsOff === 0 || classDefsSize > 500000) return;

        var stringIdsSize = dexBase.add(56).readU32();
        var stringIdsOff = dexBase.add(60).readU32();
        var typeIdsSize = dexBase.add(64).readU32();
        var typeIdsOff = dexBase.add(68).readU32();
        var methodIdsOff = dexBase.add(92).readU32();

        var ThreadCls = null;
        try { ThreadCls = Java.use('java.lang.Thread'); } catch (e) {}

        for (var c = 0; c < classDefsSize; c++) {
            var cdOff = classDefsOff + c * 32;
            if (cdOff + 32 > fileSize) break;

            var classIdx = dexBase.add(cdOff).readU32();
            var classDataOff = dexBase.add(cdOff + 24).readU32();

            if (classDataOff === 0 || classDataOff >= fileSize) continue;

            var className = readTypeName(dexBase, typeIdsOff, typeIdsSize,
                                          stringIdsOff, stringIdsSize, classIdx);
            if (className) {
                var dotName = className;
                if (dotName.charAt(0) === 'L' && dotName.charAt(dotName.length - 1) === ';') {
                    dotName = dotName.slice(1, -1).replace(/\//g, '.');
                }
                if (!isAppClass(dotName)) continue;
            }

            // Parse ClassData (bounded 5-byte ULEB128 encoded)
            var pos = classDataOff;
            var staticFieldsSize = readUleb128(dexBase, pos, fileSize);
            if (!staticFieldsSize.ok) continue;
            pos = staticFieldsSize.nextPos;
            var instanceFieldsSize = readUleb128(dexBase, pos, fileSize);
            if (!instanceFieldsSize.ok) continue;
            pos = instanceFieldsSize.nextPos;
            var directMethodsSize = readUleb128(dexBase, pos, fileSize);
            if (!directMethodsSize.ok) continue;
            pos = directMethodsSize.nextPos;
            var virtualMethodsSize = readUleb128(dexBase, pos, fileSize);
            if (!virtualMethodsSize.ok) continue;
            pos = virtualMethodsSize.nextPos;

            var totalFields = staticFieldsSize.value + instanceFieldsSize.value;
            if (totalFields > 100000) continue;
            var fieldAborted = false;
            for (var sf = 0; sf < totalFields; sf++) {
                var f1 = readUleb128(dexBase, pos, fileSize);
                if (!f1.ok) { fieldAborted = true; break; }
                pos = f1.nextPos;
                var f2 = readUleb128(dexBase, pos, fileSize);
                if (!f2.ok) { fieldAborted = true; break; }
                pos = f2.nextPos;
            }
            if (fieldAborted) continue;

            var sets = [directMethodsSize.value, virtualMethodsSize.value];
            for (var sIdx = 0; sIdx < sets.length; sIdx++) {
                var countInSet = sets[sIdx];
                if (countInSet > 100000) break;
                var methodIdx = 0;
                for (var m = 0; m < countInSet; m++) {
                    var methodIdxDiff = readUleb128(dexBase, pos, fileSize);
                    if (!methodIdxDiff.ok) break;
                    pos = methodIdxDiff.nextPos;
                    var mAccessFlags = readUleb128(dexBase, pos, fileSize);
                    if (!mAccessFlags.ok) break;
                    pos = mAccessFlags.nextPos;
                    var codeOff = readUleb128(dexBase, pos, fileSize);
                    if (!codeOff.ok) break;
                    pos = codeOff.nextPos;

                    methodIdx += methodIdxDiff.value;

                    if (codeOff.value === 0 || codeOff.value + 16 > fileSize) continue;

                    var dedupKey = dexBase.toString() + ':' + methodIdx + ':' + codeOff.value;
                    if (capturedMethodKeys[dedupKey]) continue;

                    var ciBase = dexBase.add(codeOff.value);
                    var registersSize, insSize, outsSize, insnsSize;
                    try {
                        registersSize = ciBase.readU16();
                        insSize = ciBase.add(2).readU16();
                        outsSize = ciBase.add(4).readU16();
                        insnsSize = ciBase.add(12).readU32();
                    } catch (e) {
                        continue;
                    }

                    if (insnsSize === 0) continue;

                    var insnsBytes = insnsSize * 2;
                    if (insnsBytes > 1024 * 1024) continue;

                    var insnsPtr = ciBase.add(16);
                    var isNop = true;
                    var checkLen = Math.min(insnsBytes, 64);
                    try {
                        var sample = insnsPtr.readByteArray(checkLen);
                        if (!sample) continue;
                        var arr = new Uint8Array(sample);
                        for (var b = 0; b < arr.length; b++) {
                            if (arr[b] !== 0) { isNop = false; break; }
                        }
                    } catch (e) {
                        continue;
                    }

                    if (isNop && insnsSize > 1) {
                        stats.methodsNopSkipped++;
                        continue;
                    }

                    var methodName = readMethodName(dexBase, methodIdsOff, methodIdsSize,
                                                     stringIdsOff, stringIdsSize, methodIdx);

                    try {
                        var insnsBuf = insnsPtr.readByteArray(insnsBytes);
                        if (!insnsBuf) continue;
                        capturedMethodKeys[dedupKey] = true;
                        stats.methodsCaptured++;

                        send({
                            type: 'code_item',
                            dex_seq: dexSeq,
                            class_name: className || ('class_' + classIdx),
                            method_name: methodName || ('method_' + methodIdx),
                            method_idx: methodIdx,
                            code_off: codeOff.value,
                            insns_size: insnsSize,
                            registers_size: registersSize,
                            ins_size: insSize,
                            outs_size: outsSize,
                        }, insnsBuf);
                    } catch (e) {
                        stats.errors++;
                    }

                    if (stats.methodsCaptured > 0 && (stats.methodsCaptured % HARVEST_YIELD_EVERY) === 0) {
                        if (ThreadCls) {
                            try { ThreadCls.sleep(HARVEST_YIELD_MS); } catch (e) {}
                        }
                        if ((stats.methodsCaptured % 500) === 0) {
                            send({
                                type: 'progress',
                                phase: 'harvest',
                                captured: stats.methodsCaptured,
                                nopSkipped: stats.methodsNopSkipped
                            });
                        }
                    }
                }
            }
        }
    } catch (e) {
        send({ type: 'error', message: 'harvestFromDex error: ' + e });
    }
}


// ── Bounded 5-byte ULEB128 reader ──

function readUleb128(base, offset, limit) {
    var result = 0;
    var shift = 0;
    var pos = offset;
    for (var step = 0; step < 5; step++) {
        if (limit && pos >= limit) {
            return { value: 0, nextPos: pos, ok: false };
        }
        var b;
        try { b = base.add(pos).readU8(); } catch (e) {
            return { value: 0, nextPos: pos, ok: false };
        }
        pos++;
        result = (result | ((b & 0x7f) << shift)) >>> 0;
        if ((b & 0x80) === 0) {
            return { value: result, nextPos: pos, ok: true };
        }
        shift += 7;
    }
    // 5th byte still had continuation bit set -> malformed ULEB128
    return { value: 0, nextPos: pos, ok: false };
}

// ── String table helpers ──

function readStringByIdx(dexBase, stringIdsOff, stringIdsSize, idx) {
    if (idx >= stringIdsSize) return null;
    try {
        var strDataOff = dexBase.add(stringIdsOff + idx * 4).readU32();
        var r = readUleb128(dexBase, strDataOff, 0);
        if (!r.ok) return null;
        var strStart = dexBase.add(r.nextPos);
        return strStart.readUtf8String();
    } catch (e) {
        return null;
    }
}

function readTypeName(dexBase, typeIdsOff, typeIdsSize, stringIdsOff, stringIdsSize, typeIdx) {
    if (typeIdx >= typeIdsSize) return null;
    try {
        var stringIdx = dexBase.add(typeIdsOff + typeIdx * 4).readU32();
        return readStringByIdx(dexBase, stringIdsOff, stringIdsSize, stringIdx);
    } catch (e) {
        return null;
    }
}

function readMethodName(dexBase, methodIdsOff, methodIdsSize, stringIdsOff, stringIdsSize, methodIdx) {
    if (methodIdx >= methodIdsSize) return null;
    try {
        var nameIdx = dexBase.add(methodIdsOff + methodIdx * 8 + 4).readU32();
        return readStringByIdx(dexBase, stringIdsOff, stringIdsSize, nameIdx);
    } catch (e) {
        return null;
    }
}


// ════════════════════════════════════════════════════════
// Orchestration
// ════════════════════════════════════════════════════════

send({ type: 'frida-hooks-ready', pid: Process.id });

setTimeout(function () {
    send({ type: 'status', message: 'Active invocation starting...' });

    Java.perform(function () {
        // Phase 1: resolve
        resolveAllMethods();

        // Wait for packer to finish decrypting
        send({ type: 'status', message: 'Waiting ' + WAIT_BEFORE_HARVEST + 's for packer to settle...' });
        try {
            Java.use('java.lang.Thread').sleep(WAIT_BEFORE_HARVEST * 1000);
        } catch (e) {}

        // Phase 2: harvest
        harvestCodeItems();

        // Send final stats
        send({
            type: 'done',
            classesResolved: stats.classesResolved,
            methodsResolved: stats.methodsResolved,
            methodsCaptured: stats.methodsCaptured,
            methodsNopSkipped: stats.methodsNopSkipped,
            errors: stats.errors
        });
    });
}, 2000);
"""


class ActiveInvoker:
    def __init__(
        self,
        anti_detect: bool = True,
        wait_seconds: int = 15,
        harvest_delay: int = 5,
        frida_mode: FridaMode = "spawn",
        allow_spawn_fallback: bool = True,
    ):
        self._anti_detect = anti_detect
        self._wait_seconds = wait_seconds
        self._harvest_delay = harvest_delay
        self._frida_mode: FridaMode = frida_mode
        self._allow_spawn_fallback = allow_spawn_fallback
        self._unavailable_reason: str | None = None

    @property
    def unavailable_reason(self) -> str | None:
        return self._unavailable_reason

    def is_available(self) -> bool:
        available, _frida, reason = check_frida_usb_available(timeout=3.0)
        self._unavailable_reason = reason
        return available

    def invoke(
        self,
        package_name: str,
        output_dir: Path,
        device_serial: str | None = None,
    ) -> ActiveInvokeResult:
        result = ActiveInvokeResult()
        t0 = time.monotonic_ns()

        try:
            result = self._do_invoke(package_name, output_dir, device_serial, result)
        except Exception as exc:
            result.error = format_frida_error(exc)
            log.debug("ActiveInvoker.invoke failed for %s: %s", package_name, exc)
        finally:
            result.duration_ms = int((time.monotonic_ns() - t0) / 1_000_000)

        return result

    def _do_invoke(
        self,
        package_name: str,
        output_dir: Path,
        device_serial: str | None,
        result: ActiveInvokeResult,
    ) -> ActiveInvokeResult:
        # package_name originates from untrusted APK metadata -- validate
        # before guarded spawn/attach orchestration runs.
        validate_package_name(package_name)

        try:
            import frida
        except ImportError:
            result.error = "frida not installed"
            return result

        if device_serial:
            device = frida.get_device(device_serial, timeout=5)
        else:
            device = frida.get_usb_device(timeout=5)

        invoke_src = _ACTIVE_INVOKE_SCRIPT.replace(
            "ACTIVE_INVOKE_WAIT_PLACEHOLDER", str(self._harvest_delay)
        )

        if self._anti_detect:
            script_src = _ANTI_DETECT_BLOCK + "\n" + invoke_src
        else:
            script_src = _DIAGNOSTICS_ONLY_BLOCK + "\n" + invoke_src

        output_dir.mkdir(parents=True, exist_ok=True)
        code_items: list[dict] = []
        process_alive = True
        done_event = threading.Event()

        def on_message(message, data):
            nonlocal process_alive
            if message["type"] == "send":
                payload = message["payload"]
                msg_type = payload.get("type")

                if msg_type == "code_item" and data:
                    code_items.append({
                        "dex_seq": int(payload.get("dex_seq", 1)),
                        "class_name": payload.get("class_name", ""),
                        "method_name": payload.get("method_name", ""),
                        "method_idx": payload.get("method_idx", 0),
                        "code_off": payload.get("code_off", 0),
                        "insns": bytes(data),
                        "insns_size": payload.get("insns_size", 0),
                        "registers_size": payload.get("registers_size", 0),
                        "ins_size": payload.get("ins_size", 0),
                        "outs_size": payload.get("outs_size", 0),
                    })

                elif msg_type == "done":
                    result.classes_resolved = payload.get("classesResolved", 0)
                    result.methods_resolved = payload.get("methodsResolved", 0)
                    result.methods_captured = payload.get("methodsCaptured", 0)
                    result.methods_nop_skipped = payload.get("methodsNopSkipped", 0)
                    done_event.set()

            elif message["type"] == "error":
                process_alive = False
                done_event.set()

        from unpack.utils.adb import get_device_serial as _get_serial

        _serial = device_serial or _get_serial()
        adb_ctrl = AdbProcessController(_serial) if _serial else None

        guard_handle = None
        try:
            guard = FridaProcessGuard()
            guard_handle = guard.start(
                device=device,
                package_name=package_name,
                stage2_script_src=script_src,
                on_message=on_message,
                mode=self._frida_mode,
                adb_controller=adb_ctrl,
                allow_spawn_fallback=self._allow_spawn_fallback,
            )
            result.frida_mode_used = guard_handle.mode_used

            # Total wait cap: resolve time + harvest delay + buffer, exiting early on done/error
            total_wait = max(0.05, float(self._wait_seconds + self._harvest_delay + 5))
            done_event.wait(timeout=total_wait)

            result.diagnostics = list(guard_handle.diagnostics)
            guard_handle.write_diagnostics(output_dir)
        finally:
            if guard_handle is not None:
                if not result.diagnostics and guard_handle.diagnostics:
                    result.diagnostics = list(guard_handle.diagnostics)
                    guard_handle.write_diagnostics(output_dir)
                guard_handle.close()

        result.code_items = code_items
        result.success = len(code_items) > 0

        if not result.success and not result.error:
            if not process_alive:
                result.error = (
                    "Target process died — packer detected Frida. "
                    "Active invocation requires the process to survive long enough "
                    "for class/method resolution."
                )
            else:
                result.error = (
                    "No CodeItems captured — methods may already be decrypted "
                    "(dump with Memory engine), or the packer uses a non-standard "
                    "decrypt mechanism."
                )

        # Save captured CodeItems as JSON for the merge step (collision-safe across multi-DEX)
        if code_items:
            manifest = []
            used_filenames: set[str] = set()
            for seq_num, ci in enumerate(code_items):
                method_idx = int(ci["method_idx"])
                base_name = f"codeitem_{method_idx:06d}.bin"
                if base_name in used_filenames:
                    dex_seq = int(ci.get("dex_seq", 1))
                    base_name = f"codeitem_d{dex_seq:02d}_{method_idx:06d}_{seq_num:04d}.bin"
                used_filenames.add(base_name)
                manifest.append({
                    "class_name": ci["class_name"],
                    "method_name": ci["method_name"],
                    "method_idx": method_idx,
                    "code_off": ci["code_off"],
                    "insns_size": ci["insns_size"],
                    "registers_size": ci["registers_size"],
                    "ins_size": ci["ins_size"],
                    "outs_size": ci["outs_size"],
                    "insns_file": base_name,
                })
                bin_path = output_dir / base_name
                bin_path.write_bytes(ci["insns"])

            manifest_path = output_dir / "codeitems_manifest.json"
            manifest_path.write_text(
                json.dumps(manifest, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )

        return result


class MemoryActiveInvoker:
    """Triggers packer decryption without Frida by exercising the app
    and re-scanning memory for newly-decrypted CodeItems."""

    def __init__(self, exercise_rounds: int = 3, exercise_delay: float = 1.5):
        self._exercise_rounds = exercise_rounds
        self._exercise_delay = exercise_delay

    def invoke(
        self,
        serial: str,
        pid: str,
        package_name: str,
        output_dir: Path,
    ) -> ActiveInvokeResult:
        result = ActiveInvokeResult()
        t0 = time.monotonic_ns()

        try:
            if not package_name:
                result.error = "package_name is required for active invocation"
                return result
            validate_package_name(package_name)

            from unpack.utils.exerciser import AppExerciser

            exerciser = AppExerciser(
                rounds=self._exercise_rounds,
                delay=self._exercise_delay,
            )
            exercise_result = exerciser.exercise(serial, package_name)
            result.classes_resolved = exercise_result.actions_performed
            result.success = True

        except Exception as exc:
            result.error = str(exc)
            log.debug("MemoryActiveInvoker.invoke failed for %s: %s", package_name, exc)
        finally:
            result.duration_ms = int((time.monotonic_ns() - t0) / 1_000_000)

        return result
