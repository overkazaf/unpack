from __future__ import annotations

import time
from pathlib import Path

from unpack.engines.base import BaseEngine, DumpResult, EngineType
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
from unpack.utils.fs import sanitize_filename

log = get_logger(__name__)

_FRIDA_DUMP_BODY = r"""
// ════════════════════════════════════════════════
// DEX & SO dump engine (Android 8–15 ART + APEX)
// ════════════════════════════════════════════════

var collected = {};
var seenDexObjects = {};
var dexIndex = 0;
var soIndex = 0;
var collectedSo = {};

var CHUNK_THRESHOLD = 4 * 1024 * 1024; // 4 MiB
var CHUNK_SIZE = 2 * 1024 * 1024;      // 2 MiB
var MAX_DEX_BYTES = 100 * 1024 * 1024;
var MAX_SO_BYTES = 200 * 1024 * 1024;

// Full 8-byte magic patterns (DEX 035–041 + CompactDEX 001)
var dexMagicPatterns = [
    '64 65 78 0a 30 33 35 00',  // dex\n035\0
    '64 65 78 0a 30 33 37 00',  // dex\n037\0
    '64 65 78 0a 30 33 38 00',  // dex\n038\0
    '64 65 78 0a 30 33 39 00',  // dex\n039\0
    '64 65 78 0a 30 34 30 00',  // dex\n040\0
    '64 65 78 0a 30 34 31 00',  // dex\n041\0
    '63 64 65 78 30 30 31 00',  // cdex001\0
];

// Erased-magic signature at offset +0x24: header_size=0x70, endian_tag=0x12345678
var ERASED_MAGIC_SIGNATURE = '70 00 00 00 78 56 34 12';
var RESTORED_DEX_MAGIC = [0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00];

function isSystemPath(p) {
    if (!p) return false;
    return p.indexOf('/system/') === 0 ||
           p.indexOf('/apex/') === 0 ||
           p.indexOf('/vendor/') === 0 ||
           p.indexOf('/product/') === 0 ||
           p.indexOf('/system_ext/') === 0 ||
           p.indexOf('/odm/') === 0;
}

function isDexMagic(addr) {
    try {
        var b = addr.readByteArray(4);
        if (!b) return false;
        var a = new Uint8Array(b);
        return (a[0] === 0x64 && a[1] === 0x65 && a[2] === 0x78 && a[3] === 0x0a) ||
               (a[0] === 0x63 && a[1] === 0x64 && a[2] === 0x65 && a[3] === 0x78);
    } catch (e) {}
    return false;
}

function validateDexSectionsStrict(addr, fileSize) {
    try {
        var mapOff = addr.add(52).readU32();
        if (mapOff !== 0 && (mapOff < 0x70 || mapOff >= fileSize)) return false;

        // [countOffset, offOffset, itemBytes]
        var specs = [
            [56, 60, 4],   // string_ids
            [64, 68, 4],   // type_ids
            [72, 76, 12],  // proto_ids
            [80, 84, 8],   // field_ids
            [88, 92, 8],   // method_ids
            [96, 100, 32]  // class_defs
        ];
        var nonEmpty = 0;
        for (var i = 0; i < specs.length; i++) {
            var count = addr.add(specs[i][0]).readU32();
            var off = addr.add(specs[i][1]).readU32();
            var itemSize = specs[i][2];
            if (count === 0) {
                if (off > fileSize) return false;
            } else {
                if (count > 2000000) return false;
                if (off < 0x70 || (off & 3) !== 0 || off >= fileSize) return false;
                if (off + count * itemSize > fileSize) return false;
                nonEmpty++;
            }
        }
        return nonEmpty > 0;
    } catch (e) {
        return false;
    }
}

function inspectDexHeader(addr, allowErasedMagic) {
    try {
        if (!addr || addr.isNull()) return null;
        var b = addr.readByteArray(4);
        if (!b) return null;
        var a = new Uint8Array(b);
        var hasDexMagic = (a[0] === 0x64 && a[1] === 0x65 && a[2] === 0x78 && a[3] === 0x0a);
        var hasCdexMagic = (a[0] === 0x63 && a[1] === 0x64 && a[2] === 0x65 && a[3] === 0x78);

        var fileSize = addr.add(32).readU32();
        if (fileSize < 112 || fileSize > MAX_DEX_BYTES) return null;
        var headerSize = addr.add(36).readU32();
        var endianTag = addr.add(40).readU32();
        if (endianTag !== 0x12345678 && endianTag !== 0x78563412) return null;

        if (hasDexMagic) {
            if (headerSize !== 0x70) return null;
            var stringIdsOff = addr.add(60).readU32();
            if (stringIdsOff > fileSize) return null;
            return { base: addr, size: fileSize, kind: 'dex', erasedMagic: false };
        }

        if (hasCdexMagic) {
            if (headerSize < 0x70 || headerSize > 0x100) return null;
            return { base: addr, size: fileSize, kind: 'cdex', erasedMagic: false };
        }

        if (allowErasedMagic && headerSize === 0x70 && endianTag === 0x12345678) {
            if (validateDexSectionsStrict(addr, fileSize)) {
                return { base: addr, size: fileSize, kind: 'dex', erasedMagic: true };
            }
        }
    } catch (e) {}
    return null;
}

function validateDexHeader(addr) {
    var info = inspectDexHeader(addr, true);
    return info ? info.size : 0;
}

// Resolve either a direct DEX buffer pointer OR an art::DexFile C++ object pointer.
// On Android 10–15, art::DexFile is polymorphic (`vptr` at +0, `begin_` at +pointerSize,
// and on Android 13–15 container `data_begin_` at +3*pointerSize / +4*pointerSize).
function resolveDexCandidate(candidate) {
    if (!candidate || candidate.isNull()) return null;
    var direct = inspectDexHeader(candidate, true);
    if (direct) return direct;

    var ps = Process.pointerSize;
    var fieldOffsets = [ps, 0, ps * 3, ps * 4];
    for (var i = 0; i < fieldOffsets.length; i++) {
        try {
            var ptrField = candidate.add(fieldOffsets[i]).readPointer();
            if (!ptrField || ptrField.isNull()) continue;
            var info = inspectDexHeader(ptrField, true);
            if (info) return info;
        } catch (e) {}
    }
    return null;
}

function patchMagicCopy(rawBuf, restoreMagic) {
    if (!restoreMagic) return rawBuf;
    var copy = new Uint8Array(rawBuf.byteLength);
    copy.set(new Uint8Array(rawBuf));
    for (var i = 0; i < RESTORED_DEX_MAGIC.length && i < copy.length; i++) {
        copy[i] = RESTORED_DEX_MAGIC[i];
    }
    return copy.buffer;
}

function saveDex(base, size, tag, isErasedMagic) {
    var key = base.toString() + ':' + size;
    if (collected[key]) return false;
    collected[key] = true;
    try {
        dexIndex++;
        var fullTag = isErasedMagic ? (tag + '_erased') : tag;
        if (size <= CHUNK_THRESHOLD) {
            var buf = base.readByteArray(size);
            if (!buf) return false;
            var outBuf = patchMagicCopy(buf, !!isErasedMagic);
            send({
                type: 'dex',
                index: dexIndex,
                size: size,
                tag: fullTag,
                erasedMagic: !!isErasedMagic
            }, outBuf);
        } else {
            var totalChunks = Math.ceil(size / CHUNK_SIZE);
            for (var c = 0; c < totalChunks; c++) {
                var off = c * CHUNK_SIZE;
                var chunkLen = Math.min(CHUNK_SIZE, size - off);
                var slice = base.add(off).readByteArray(chunkLen);
                if (!slice) {
                    throw new Error('null chunk at offset ' + off);
                }
                var outSlice = (c === 0 && isErasedMagic)
                    ? patchMagicCopy(slice, true)
                    : slice;
                send({
                    type: 'dex_chunk',
                    index: dexIndex,
                    chunkIndex: c,
                    totalChunks: totalChunks,
                    totalSize: size,
                    tag: fullTag,
                    erasedMagic: !!isErasedMagic
                }, outSlice);
            }
        }
        return true;
    } catch (e) {
        send({ type: 'error', message: 'Failed to read DEX at ' + base + ': ' + e });
        return false;
    }
}

// ── Strategy 1: Memory scan (standard DEX + CDEX + erased-magic DEX) ──

function scanMemory() {
    var found = 0;
    Process.enumerateRanges('r--').forEach(function (range) {
        if (range.size < 112) return;
        if (range.file && range.file.path && isSystemPath(range.file.path)) {
            return;
        }
        for (var m = 0; m < dexMagicPatterns.length; m++) {
            try {
                Memory.scan(range.base, range.size, dexMagicPatterns[m], {
                    onMatch: function (addr) {
                        var info = inspectDexHeader(addr, false);
                        if (info && saveDex(info.base, info.size, 'memory_scan', false)) {
                            found++;
                        }
                    },
                    onError: function () {},
                    onComplete: function () {}
                });
            } catch (e) {}
        }

        // Scan anonymous / app-private regions for zeroed/erased-magic DEX headers
        if (!range.file || !range.file.path || range.file.path.indexOf('[anon:') === 0) {
            try {
                Memory.scan(range.base, range.size, ERASED_MAGIC_SIGNATURE, {
                    onMatch: function (sigAddr) {
                        if (sigAddr.compare(range.base.add(36)) < 0) return;
                        var candidateBase = sigAddr.sub(36);
                        var info = inspectDexHeader(candidateBase, true);
                        if (info && info.erasedMagic) {
                            if (saveDex(info.base, info.size, 'memory_scan', true)) {
                                found++;
                            }
                        }
                    },
                    onError: function () {},
                    onComplete: function () {}
                });
            } catch (e) {}
        }
    });
    return found;
}

// ── Strategy 2: Hook DexFile loading across libdexfile.so (Android 10–15) & libart.so ──

function enumerateArtModules() {
    var mods = [];
    var names = ['libdexfile.so', 'libart.so'];
    for (var i = 0; i < names.length; i++) {
        var m = Process.findModuleByName(names[i]);
        if (m) mods.push(m);
    }
    return mods;
}

function isDexOpenSymbol(name) {
    if (!name || name.indexOf('__cfi_') !== -1) return false;
    if (name.indexOf('OpenCommon') !== -1 || name.indexOf('OpenMemory') !== -1) {
        return true;
    }
    if ((name.indexOf('ArtDexFileLoader') !== -1 || name.indexOf('DexFileLoader') !== -1) &&
        name.indexOf('Open') !== -1 &&
        name.indexOf('OpenDexFilesFromOat') === -1) {
        return true;
    }
    if (name.indexOf('DexFile') !== -1 &&
        name.indexOf('Open') !== -1 &&
        name.indexOf('OpenDex') === -1) {
        return true;
    }
    return false;
}

function hookDexFileOpen() {
    var mods = enumerateArtModules();
    if (mods.length === 0) return 0;

    var hooked = 0;
    var hookedAddrs = {};

    for (var m = 0; m < mods.length; m++) {
        var symbols;
        try {
            symbols = mods[m].enumerateSymbols();
        } catch (e) {
            continue;
        }
        for (var i = 0; i < symbols.length; i++) {
            var sym = symbols[i];
            if (!sym.address || sym.address.isNull()) continue;
            if (sym.type && sym.type !== 'function') continue;
            if (!isDexOpenSymbol(sym.name)) continue;

            var addrKey = sym.address.toString();
            if (hookedAddrs[addrKey]) continue;

            try {
                (function (symName) {
                    Interceptor.attach(sym.address, {
                        onEnter: function (args) {
                            this._candidates = [];
                            for (var a = 0; a < 6; a++) {
                                try {
                                    var argVal = args[a];
                                    if (!argVal || argVal.isNull()) continue;
                                    this._candidates.push(argVal);
                                    var info = inspectDexHeader(argVal, true);
                                    if (info) {
                                        saveDex(info.base, info.size, 'dexfile_open:' + symName, info.erasedMagic);
                                        break;
                                    }
                                } catch (e) {}
                            }
                        },
                        onLeave: function (retval) {
                            try {
                                if (retval && !retval.isNull()) {
                                    var retInfo = resolveDexCandidate(retval);
                                    if (retInfo) {
                                        saveDex(retInfo.base, retInfo.size, 'dexfile_ret:' + symName, retInfo.erasedMagic);
                                    }
                                }
                            } catch (e) {}
                        }
                    });
                    hookedAddrs[addrKey] = true;
                    hooked++;
                })(sym.name);
            } catch (e) {}
        }
    }
    return hooked;
}

// ── Strategy 5: ClassLinker::DefineClass & ClassLinker::LoadMethod hooks (Android 8–15) ──

function hookClassLinkerDefineClass() {
    var libart = Process.findModuleByName('libart.so');
    if (!libart) return 0;

    var hooked = 0;
    var hookedDefine = false;
    var hookedLoadMethod = false;
    var symbols;
    try {
        symbols = libart.enumerateSymbols();
    } catch (e) {
        return 0;
    }

    for (var i = 0; i < symbols.length; i++) {
        var sym = symbols[i];
        if (!sym.address || sym.address.isNull() || sym.name.indexOf('__cfi_') !== -1) continue;
        if (sym.type && sym.type !== 'function') continue;
        if (sym.name.indexOf('ClassLinker') === -1) continue;

        var isDefine = !hookedDefine && sym.name.indexOf('DefineClass') !== -1;
        var isLoadMethod = !hookedLoadMethod && sym.name.indexOf('LoadMethod') !== -1;
        if (!isDefine && !isLoadMethod) continue;

        try {
            (function (symName, tagPrefix, fastDedup) {
                Interceptor.attach(sym.address, {
                    onEnter: function (args) {
                        for (var a = 0; a < 8; a++) {
                            try {
                                var candidate = args[a];
                                if (!candidate || candidate.isNull()) continue;
                                var cKey = candidate.toString();
                                if (fastDedup && seenDexObjects[cKey]) break;
                                var info = resolveDexCandidate(candidate);
                                if (info) {
                                    seenDexObjects[cKey] = true;
                                    saveDex(info.base, info.size, tagPrefix + ':' + symName, info.erasedMagic);
                                    break;
                                }
                            } catch (e) {}
                        }
                    }
                });
                hooked++;
                if (isDefine) hookedDefine = true;
                if (isLoadMethod) hookedLoadMethod = true;
            })(sym.name, isDefine ? 'define_class' : 'load_method', isLoadMethod);
        } catch (e) {}

        if (hookedDefine && hookedLoadMethod) break;
    }
    return hooked;
}

// ── Strategy 3: ClassLoader enumeration & InMemoryDexClassLoader hook ──

var inMemoryHooked = false;

function hookInMemoryDexClassLoader() {
    if (inMemoryHooked) return;
    try {
        if (typeof Java === 'undefined' || !Java.available) return;
        Java.perform(function () {
            try {
                var IMDCL = Java.use('dalvik.system.InMemoryDexClassLoader');
                var overloads = IMDCL.$init.overloads;
                for (var i = 0; i < overloads.length; i++) {
                    (function (ov) {
                        ov.implementation = function () {
                            try {
                                var firstArg = arguments[0];
                                var buffers = [];
                                if (firstArg && firstArg.$className === 'java.nio.ByteBuffer') {
                                    buffers.push(firstArg);
                                } else if (firstArg && typeof firstArg.length === 'number') {
                                    for (var b = 0; b < firstArg.length; b++) {
                                        if (firstArg[b]) buffers.push(firstArg[b]);
                                    }
                                }
                                for (var k = 0; k < buffers.length; k++) {
                                    try {
                                        var bb = buffers[k].duplicate();
                                        var rem = bb.remaining();
                                        if (rem >= 112 && rem <= CHUNK_THRESHOLD) {
                                            var rawArr = Java.use('[B').$new(rem);
                                            bb.get(rawArr);
                                            var u8 = new Uint8Array(rem);
                                            for (var idx = 0; idx < rem; idx++) {
                                                u8[idx] = rawArr[idx] & 0xff;
                                            }
                                            dexIndex++;
                                            send({
                                                type: 'dex',
                                                index: dexIndex,
                                                size: rem,
                                                tag: 'in_memory_classloader',
                                                erasedMagic: false
                                            }, u8.buffer);
                                        }
                                    } catch (e) {}
                                }
                            } catch (e) {}
                            return ov.apply(this, arguments);
                        };
                    })(overloads[i]);
                }
                inMemoryHooked = true;
            } catch (e) {}
        });
    } catch (e) {}
}

function dumpClassLoaders() {
    var found = 0;
    try {
        if (typeof Java === 'undefined' || !Java.available) return 0;
        Java.perform(function () {
            hookInMemoryDexClassLoader();

            Java.enumerateClassLoaders({
                onMatch: function (loader) {
                    try {
                        var pathList = loader.pathList;
                        if (!pathList || !pathList.value) return;
                        var dexElements = pathList.value.dexElements.value;
                        for (var i = 0; i < dexElements.length; i++) {
                            var element = dexElements[i];
                            var dexFile = element.dexFile ? element.dexFile.value : null;
                            if (!dexFile) continue;
                            var cookie = dexFile.mCookie ? dexFile.mCookie.value : null;
                            if (!cookie) continue;
                            var arr = Java.array('long', cookie);
                            for (var j = 0; j < arr.length; j++) {
                                var rawVal = arr[j];
                                if (!rawVal) continue;
                                var addr = ptr(rawVal.toString());
                                if (addr.isNull()) continue;
                                // mCookie[0] is OatFile* (or 0), mCookie[1..n] are art::DexFile*
                                var info = resolveDexCandidate(addr);
                                if (info && saveDex(info.base, info.size, 'classloader', info.erasedMagic)) {
                                    found++;
                                }
                            }
                        }
                    } catch (e) {}
                },
                onComplete: function () {}
            });

            // Deferred Java-level hideFridaClasses
            if (antiDetect.enabled) {
                try {
                    var CL = Java.use('java.lang.ClassLoader');
                    CL.loadClass.overload('java.lang.String').implementation = function (name) {
                        if (name && (name.indexOf('frida') !== -1 ||
                                     name.indexOf('xposed') !== -1 ||
                                     name.indexOf('de.robv.') !== -1)) {
                            throw Java.use('java.lang.ClassNotFoundException').$new(name);
                        }
                        return this.loadClass(name);
                    };
                } catch (e) {}
            }
        });
    } catch (e) {}
    return found;
}

// ── Strategy 4: SO dump via dlopen / android_dlopen_ext hook (chunked) ──

function hookDlopen() {
    var targets = ['dlopen', 'android_dlopen_ext'];
    targets.forEach(function (fname) {
        var addr = Module.findExportByName(null, fname);
        if (!addr) return;
        Interceptor.attach(addr, {
            onEnter: function (args) {
                try { this._soPath = args[0].readUtf8String(); }
                catch (e) { this._soPath = null; }
            },
            onLeave: function (retval) {
                if (!this._soPath || retval.isNull()) return;
                var p = this._soPath;
                if (isSystemPath(p) ||
                    p.indexOf('libc.so') !== -1 ||
                    p.indexOf('libc++') !== -1 ||
                    p.indexOf('libm.so') !== -1 ||
                    p.indexOf('libdl.so') !== -1 ||
                    p.indexOf('liblog.so') !== -1 ||
                    p.indexOf('libart.so') !== -1 ||
                    p.indexOf('libdexfile.so') !== -1 ||
                    p.indexOf('libandroid') !== -1) return;
                if (collectedSo[p]) return;
                collectedSo[p] = true;
                try {
                    var mod = Process.findModuleByName(p.split('/').pop());
                    if (!mod) return;
                    var size = mod.size;
                    if (size < 64 || size > MAX_SO_BYTES) return;
                    soIndex++;
                    if (size <= CHUNK_THRESHOLD) {
                        var buf = mod.base.readByteArray(size);
                        if (!buf) return;
                        send({ type: 'so', index: soIndex, size: size, name: mod.name, path: p }, buf);
                    } else {
                        var totalChunks = Math.ceil(size / CHUNK_SIZE);
                        for (var c = 0; c < totalChunks; c++) {
                            var off = c * CHUNK_SIZE;
                            var chunkLen = Math.min(CHUNK_SIZE, size - off);
                            var slice = mod.base.add(off).readByteArray(chunkLen);
                            if (!slice) break;
                            send({
                                type: 'so_chunk',
                                index: soIndex,
                                chunkIndex: c,
                                totalChunks: totalChunks,
                                totalSize: size,
                                name: mod.name,
                                path: p
                            }, slice);
                        }
                    }
                } catch (e) {}
            }
        });
    });
}


// ════════════════════════════════════════════════
// Orchestration — polling approach
//
// 1. Arm hooks IMMEDIATELY (before resume)
// 2. On resume, poll memory every 2s
// 3. After WAIT_SECONDS, final sweep + done
// ════════════════════════════════════════════════

var WAIT_SECONDS = UNPACK_WAIT_PLACEHOLDER;
var scanRound = 0;

// Arm all native hooks right now (process is still suspended)
send({ type: 'status', message: 'Arming hooks (process still paused)...' });
var hookedSymbols = hookDexFileOpen();
var classLinkerHooks = hookClassLinkerDefineClass();
hookDlopen();
send({ type: 'status', message: 'Hooks armed: ' + hookedSymbols + ' DexFile + ' + classLinkerHooks + ' ClassLinker + dlopen' });
send({
    type: 'frida-hooks-ready',
    pid: Process.id,
    dexFileHooks: hookedSymbols,
    classLinkerHooks: classLinkerHooks
});

// Polling loop: runs after the process is resumed
function pollScan() {
    scanRound++;
    if (scanRound === 1) {
        hookInMemoryDexClassLoader();
    }
    var found = scanMemory();
    send({ type: 'status', message: 'Scan round ' + scanRound + ': ' + found + ' new DEX (total ' + dexIndex + ')' });

    if (scanRound * 2 < WAIT_SECONDS) {
        setTimeout(pollScan, 2000);
    } else {
        // Final round: ClassLoader enum + last memory scan
        send({ type: 'status', message: 'Final sweep: ClassLoader enum...' });
        var clFound = dumpClassLoaders();
        var memFound = scanMemory();
        send({ type: 'status', message: 'Final sweep: +' + clFound + ' classloader, +' + memFound + ' memory' });
        send({ type: 'done', dexTotal: dexIndex, soTotal: soIndex });
    }
}

// Start polling 1s after resume to let the packer begin unpacking
setTimeout(pollScan, 1000);
"""

_FRIDA_SCRIPT = "'use strict';\n" + FRIDA_ANTI_DETECT_JS + "\nantiDetect.apply();\n" + _FRIDA_DUMP_BODY


class FridaEngine(BaseEngine):
    engine_type = EngineType.FRIDA

    def __init__(
        self,
        anti_detect: bool = True,
        wait_seconds: int = 15,
        frida_mode: FridaMode = "spawn",
        allow_spawn_fallback: bool = True,
    ):
        self._anti_detect = anti_detect
        self._wait_seconds = wait_seconds
        self._frida_mode: FridaMode = frida_mode
        self._allow_spawn_fallback = allow_spawn_fallback
        self._frida = None
        self._unavailable_reason: str | None = None

    def is_available(self) -> bool:
        available, frida_mod, reason = check_frida_usb_available(timeout=3.0)
        self._frida = frida_mod
        self._unavailable_reason = reason
        return available

    def dump(
        self,
        package_name: str,
        output_dir: Path,
        device_serial: str | None = None,
    ) -> DumpResult:
        result = DumpResult(engine=self.engine_type)
        t0 = time.monotonic_ns()
        guard_handle = None

        try:
            # package_name originates from untrusted APK metadata. Validate up
            # front before ADB / Frida process-group orchestration runs.
            validate_package_name(package_name)

            frida = self._frida
            if frida is None:
                import frida as _frida

                frida = _frida

            if device_serial:
                device = frida.get_device(device_serial, timeout=5)
            else:
                device = frida.get_usb_device(timeout=5)

            script_src = _FRIDA_SCRIPT.replace(
                "UNPACK_WAIT_PLACEHOLDER", str(self._wait_seconds)
            )
            if not self._anti_detect:
                # Retain signal/sigaction/thread-creation diagnostics even when
                # anti-detection bypasses are disabled.
                script_src = script_src.replace(
                    "antiDetect.apply();",
                    "antiDetect.enabled = false;\nantiDetect.apply();",
                )

            output_dir.mkdir(parents=True, exist_ok=True)
            dex_files: list[Path] = []
            so_files: list[Path] = []
            pending_dex_chunks: dict[int, tuple[Path, int]] = {}
            pending_so_chunks: dict[int, tuple[Path, int]] = {}
            process_alive = True

            def on_message(message, data):
                nonlocal process_alive
                if message["type"] == "send":
                    payload = message["payload"]
                    mtype = payload.get("type")
                    if mtype == "dex" and data:
                        idx = int(payload.get("index", len(dex_files) + 1))
                        raw_tag = str(payload.get("tag", "unknown"))
                        safe_tag = sanitize_filename(raw_tag, fallback="unknown", max_length=64)
                        out = output_dir / f"classes_{idx:03d}_{safe_tag}.dex"
                        out.write_bytes(data)
                        dex_files.append(out)
                    elif mtype == "dex_chunk" and data:
                        idx = int(payload.get("index", len(dex_files) + 1))
                        chunk_idx = int(payload.get("chunkIndex", 0))
                        total_chunks = max(1, int(payload.get("totalChunks", 1)))
                        raw_tag = str(payload.get("tag", "unknown"))
                        safe_tag = sanitize_filename(raw_tag, fallback="unknown", max_length=64)
                        out = output_dir / f"classes_{idx:03d}_{safe_tag}.dex"
                        mode = "wb" if chunk_idx == 0 else "ab"
                        with out.open(mode) as fh:
                            fh.write(data)
                        received = chunk_idx + 1
                        pending_dex_chunks[idx] = (out, received)
                        if received >= total_chunks:
                            pending_dex_chunks.pop(idx, None)
                            if out not in dex_files:
                                dex_files.append(out)
                    elif mtype == "so" and data:
                        so_dir = output_dir / "so"
                        so_dir.mkdir(parents=True, exist_ok=True)
                        idx = int(payload.get("index", len(so_files) + 1))
                        raw_name = str(payload.get("name", f"lib_{idx:03d}.so"))
                        safe_name = sanitize_filename(raw_name, fallback=f"lib_{idx:03d}.so")
                        out = so_dir / safe_name
                        out.write_bytes(data)
                        so_files.append(out)
                    elif mtype == "so_chunk" and data:
                        so_dir = output_dir / "so"
                        so_dir.mkdir(parents=True, exist_ok=True)
                        idx = int(payload.get("index", len(so_files) + 1))
                        chunk_idx = int(payload.get("chunkIndex", 0))
                        total_chunks = max(1, int(payload.get("totalChunks", 1)))
                        raw_name = str(payload.get("name", f"lib_{idx:03d}.so"))
                        safe_name = sanitize_filename(raw_name, fallback=f"lib_{idx:03d}.so")
                        out = so_dir / safe_name
                        mode = "wb" if chunk_idx == 0 else "ab"
                        with out.open(mode) as fh:
                            fh.write(data)
                        received = chunk_idx + 1
                        pending_so_chunks[idx] = (out, received)
                        if received >= total_chunks:
                            pending_so_chunks.pop(idx, None)
                            if out not in so_files:
                                so_files.append(out)
                elif message["type"] == "error":
                    process_alive = False
                    log.debug("Frida script error message: %s", message.get("description", ""))

            from unpack.utils.adb import get_device_serial as _get_serial
            from unpack.utils.wait import SmartWaiter

            _serial = device_serial or _get_serial()
            adb_ctrl = AdbProcessController(_serial) if _serial else None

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
            pid = guard_handle.primary_pid
            result.frida_mode_used = guard_handle.mode_used

            if _serial:
                waiter = SmartWaiter(
                    max_wait=max(float(self._wait_seconds), 15.0) + 2,
                    min_wait=max(3.0, float(self._wait_seconds) / 3),
                )
                wait_res = waiter.wait(_serial, str(pid))
                if wait_res.reason == "process_died":
                    process_alive = False
            else:
                time.sleep(self._wait_seconds + 2)

            # Remove any incomplete partial chunk files if target died mid-stream
            for partial_path, _ in pending_dex_chunks.values():
                partial_path.unlink(missing_ok=True)
            for partial_path, _ in pending_so_chunks.values():
                partial_path.unlink(missing_ok=True)

            result.diagnostics = list(guard_handle.diagnostics)
            result.diagnostics_file = guard_handle.write_diagnostics(output_dir)
            result.dex_files = dex_files
            result.so_files = so_files
            result.success = len(dex_files) > 0
            if not dex_files:
                if not process_alive:
                    result.error = (
                        "Target process died during dump — packer likely detected "
                        "Frida despite anti-detection. Try --engine memory or --engine ebpf"
                    )
                else:
                    result.error = "No DEX files captured — packer may have blocked injection"

        except Exception as exc:
            result.error = format_frida_error(exc)
            log.debug("FridaEngine.dump failed for %s: %s", package_name, exc)
        finally:
            if guard_handle is not None:
                if not result.diagnostics and guard_handle.diagnostics:
                    result.diagnostics = list(guard_handle.diagnostics)
                    result.diagnostics_file = guard_handle.write_diagnostics(output_dir)
                guard_handle.close()

        result.duration_ms = int((time.monotonic_ns() - t0) / 1_000_000)
        return result
