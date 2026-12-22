"""Shared Frida JavaScript payloads and device/error helpers.

Centralizes the Stage-1 seccomp bootstrap loader, Stage-2 anti-detection +
survival JS block, structured signal/sigaction/thread-creation diagnostics,
and USB/jailed-device verification so :mod:`unpack.engines.frida_engine` and
:mod:`unpack.engines.active_invoke` never drift out of sync.
"""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

from unpack.logging_config import get_logger

log = get_logger(__name__)

_SECCOMP_GUARD_PATH = Path(__file__).with_name("frida_seccomp_guard.js")


@lru_cache(maxsize=1)
def load_seccomp_guard_script() -> str:
    """Return the minimal Stage-1 seccomp-BPF Frida bootstrap script."""
    return _SECCOMP_GUARD_PATH.read_text(encoding="utf-8")


# Structured runtime telemetry for fatal-signal, sigaction, thread-creation,
# and self-trap exception paths. Installed independently of antiDetect.enabled
# so diagnostics are always retained during spawn and attach runs.
FRIDA_DIAGNOSTICS_JS = r"""
var unpackDiagnostics = {
    installed: false,
    maxEvents: 256,
    events: [],
    _gettid: null,

    _tid: function () {
        try {
            if (!this._gettid) {
                var ptr = Module.findExportByName('libc.so', 'gettid');
                if (ptr) this._gettid = new NativeFunction(ptr, 'int', []);
            }
            if (this._gettid) return this._gettid();
        } catch (e) {}
        return Process.getCurrentThreadId();
    },

    _formatAddr: function (addr) {
        if (!addr) return null;
        try {
            var p = ptr(addr);
            if (p.isNull()) return '0x0';
            var mod = Process.findModuleByAddress(p);
            if (mod) {
                return mod.name + '+0x' + p.sub(mod.base).toString(16) + ' (' + p.toString() + ')';
            }
            return p.toString();
        } catch (e) {
            return String(addr);
        }
    },

    _isSystemAddr: function (addr) {
        try {
            if (!addr) return false;
            var mod = Process.findModuleByAddress(ptr(addr));
            if (!mod || !mod.path) return false;
            return mod.path.indexOf('/system/') === 0 ||
                   mod.path.indexOf('/apex/') === 0 ||
                   mod.path.indexOf('/vendor/') === 0;
        } catch (e) {
            return false;
        }
    },

    _shortBacktrace: function (ctx) {
        try {
            if (!ctx) return [];
            return Thread.backtrace(ctx, Backtracer.FUZZY)
                .slice(0, 6)
                .map(function (a) { return unpackDiagnostics._formatAddr(a); });
        } catch (e) {
            return [];
        }
    },

    record: function (category, detail) {
        try {
            var ev = {
                category: category,
                pid: Process.id,
                tid: this._tid(),
                ts_ms: Date.now()
            };
            for (var k in detail) {
                if (Object.prototype.hasOwnProperty.call(detail, k)) {
                    ev[k] = detail[k];
                }
            }
            if (this.events.length < this.maxEvents) {
                this.events.push(ev);
            }
            send({ type: 'diagnostic', event: ev });
        } catch (e) {}
    },

    hookSignalSenders: function () {
        var self = this;
        var libc = 'libc.so';

        var attachKillLike = function (name, sigArgIdx, hasTidArg) {
            var fnPtr = Module.findExportByName(libc, name);
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        var targetPid = args[0].toInt32();
                        var targetTid = hasTidArg ? args[1].toInt32() : null;
                        var sig = args[sigArgIdx].toInt32();
                        var disposition = 'observed';
                        // Neutralize user-space self/group SIGTRAP(5), SIGABRT(6), SIGKILL(9) when antiDetect is active
                        if (typeof antiDetect !== 'undefined' && antiDetect.enabled &&
                            (sig === 5 || sig === 6 || sig === 9)) {
                            if (targetPid === 0 || targetPid === Process.id || !hasTidArg) {
                                args[sigArgIdx] = ptr(0);
                                disposition = 'rewritten_sig0';
                            }
                        }
                        if (sig === 5 || sig === 6 || sig === 9 || sig === 11 || sig === 15 || sig === 31) {
                            self.record('signal', {
                                api: name,
                                target_pid: targetPid,
                                target_tid: targetTid,
                                signal: sig,
                                disposition: disposition,
                                caller: self._formatAddr(this.returnAddress),
                                backtrace: self._shortBacktrace(this.context)
                            });
                        }
                    }
                });
            } catch (e) {}
        };

        attachKillLike('kill', 1, false);
        attachKillLike('tkill', 1, false);
        attachKillLike('tgkill', 2, true);
        attachKillLike('rt_sigqueueinfo', 1, false);
        attachKillLike('rt_tgsigqueueinfo', 2, true);
        attachKillLike('pidfd_send_signal', 1, false);

        var raisePtr = Module.findExportByName(libc, 'raise');
        if (raisePtr) {
            try {
                Interceptor.attach(raisePtr, {
                    onEnter: function (args) {
                        var sig = args[0].toInt32();
                        var disposition = 'observed';
                        if (typeof antiDetect !== 'undefined' && antiDetect.enabled &&
                            (sig === 5 || sig === 6 || sig === 9)) {
                            args[0] = ptr(0);
                            disposition = 'rewritten_sig0';
                        }
                        self.record('signal', {
                            api: 'raise',
                            target_pid: Process.id,
                            target_tid: self._tid(),
                            signal: sig,
                            disposition: disposition,
                            caller: self._formatAddr(this.returnAddress),
                            backtrace: self._shortBacktrace(this.context)
                        });
                    }
                });
            } catch (e) {}
        }
    },

    hookSigaction: function () {
        var self = this;
        var names = ['sigaction', 'sigaction64', '__libc_sigaction'];
        names.forEach(function (name) {
            var fnPtr = Module.findExportByName('libc.so', name);
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        var sig = args[0].toInt32();
                        var actPtr = args[1];
                        var newHandler = null;
                        if (actPtr && !actPtr.isNull()) {
                            try {
                                newHandler = self._formatAddr(actPtr.readPointer());
                            } catch (e) {
                                newHandler = actPtr.toString();
                            }
                        }
                        var block = false;
                        if (typeof antiDetect !== 'undefined' && antiDetect.enabled) {
                            // Block watchdog overrides on SIGTRAP(5), SIGABRT(6), SIGSEGV(11->SIG_DFL), SIGTERM(15)
                            if (actPtr && !actPtr.isNull() &&
                                (sig === 5 || sig === 6 || sig === 15 || sig === 11)) {
                                block = true;
                                args[1] = ptr(0);
                            }
                        }
                        this._blocked = block;
                        if (actPtr && !actPtr.isNull()) {
                            self.record('sigaction', {
                                api: name,
                                signal: sig,
                                act_ptr: actPtr.toString(),
                                new_handler: newHandler,
                                disposition: block ? 'blocked' : 'observed',
                                caller: self._formatAddr(this.returnAddress)
                            });
                        }
                    },
                    onLeave: function (retval) {
                        if (this._blocked) {
                            retval.replace(0);
                            this._blocked = false;
                        }
                    }
                });
            } catch (e) {}
        });
    },

    hookThreadCreation: function () {
        var self = this;
        var pthreadCreatePtr = Module.findExportByName('libc.so', 'pthread_create');
        if (!pthreadCreatePtr) return;
        try {
            Interceptor.attach(pthreadCreatePtr, {
                onEnter: function (args) {
                    this._threadOut = args[0];
                    this._startRoutine = args[2];
                    this._routineArg = args[3];
                    this._caller = self._formatAddr(this.returnAddress);
                    this._bt = self._shortBacktrace(this.context);
                },
                onLeave: function (retval) {
                    var rc = retval.toInt32();
                    var pthreadHandle = null;
                    try {
                        if (rc === 0 && this._threadOut && !this._threadOut.isNull()) {
                            pthreadHandle = this._threadOut.readPointer().toString();
                        }
                    } catch (e) {}
                    self.record('thread_create', {
                        api: 'pthread_create',
                        result: rc,
                        pthread_handle: pthreadHandle,
                        start_routine: self._formatAddr(this._startRoutine),
                        routine_arg: this._routineArg ? this._routineArg.toString() : null,
                        caller: this._caller,
                        backtrace: this._bt
                    });
                }
            });
        } catch (e) {}
    },

    hookExitAndSeccomp: function () {
        var self = this;
        var pthreadExitPtr = Module.findExportByName('libc.so', 'pthread_exit');
        var pthreadExitFn = pthreadExitPtr
            ? new NativeFunction(pthreadExitPtr, 'void', ['pointer'])
            : null;

        ['exit', '_exit', '_Exit'].forEach(function (name) {
            var fnPtr = Module.findExportByName('libc.so', name);
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        var code = args[0].toInt32();
                        var tid = self._tid();
                        var parkKillerThread = (
                            typeof antiDetect !== 'undefined' &&
                            antiDetect.enabled &&
                            tid !== Process.id &&
                            (code === 1 || code === 6 || code === 9 || code === 127)
                        );
                        self.record('exit', {
                            api: name,
                            status: code,
                            disposition: parkKillerThread ? 'terminated_watchdog_thread' : 'observed',
                            caller: self._formatAddr(this.returnAddress),
                            backtrace: self._shortBacktrace(this.context)
                        });
                        if (parkKillerThread && pthreadExitFn) {
                            pthreadExitFn(ptr(0));
                        }
                    }
                });
            } catch (e) {}
        });

        var seccompPtr = Module.findExportByName('libc.so', 'seccomp');
        if (seccompPtr) {
            try {
                Interceptor.attach(seccompPtr, {
                    onEnter: function (args) {
                        var op = args[0].toInt32();
                        var flags = args[1].toInt32();
                        var nonSystem = !self._isSystemAddr(this.returnAddress);
                        this._suppressSeccomp = (
                            typeof antiDetect !== 'undefined' &&
                            antiDetect.enabled &&
                            op === 1 &&
                            nonSystem
                        );
                        if (this._suppressSeccomp) {
                            args[0] = ptr(0x7fffffff);
                        }
                        self.record('seccomp', {
                            api: 'seccomp',
                            op: op,
                            flags: flags,
                            disposition: this._suppressSeccomp ? 'blocked_non_system_filter' : 'observed',
                            caller: self._formatAddr(this.returnAddress)
                        });
                    },
                    onLeave: function (retval) {
                        if (this._suppressSeccomp) {
                            retval.replace(0);
                            this._suppressSeccomp = false;
                        }
                    }
                });
            } catch (e) {}
        }
    },

    install: function () {
        if (this.installed) return;
        this.installed = true;
        this.hookSignalSenders();
        this.hookSigaction();
        this.hookThreadCreation();
        this.hookExitAndSeccomp();
    }
};
"""


# Single source of truth for Frida anti-detection & self-kill survival hooks.
# Runs synchronously on Stage-2 script load before target process resume.
FRIDA_ANTI_DETECT_JS = (
    FRIDA_DIAGNOSTICS_JS
    + r"""
var antiDetect = {
    enabled: true,
    _mapsOpenFds: {},
    _statusFds: {},
    _procFds: {},
    _procHooksInstalled: false,
    _safeThreadNamePtr: null,
    _nonexistentPathPtr: null,

    _fridaTokens: [
        'frida',
        'gadget',
        'linjector',
        'gum-js-loop',
        'pool-frida',
        'pool-spawner',
        'gmain',
        'gdbus',
        'hluda',
        're.frida.server'
    ],

    _containsFridaToken: function (lowerText) {
        if (!lowerText) return false;
        for (var i = 0; i < this._fridaTokens.length; i++) {
            if (lowerText.indexOf(this._fridaTokens[i]) !== -1) return true;
        }
        return false;
    },

    _isMapsPath: function (path) {
        if (!path) return false;
        return path.indexOf('/proc/self/maps') !== -1 ||
               path.indexOf('/proc/self/smaps') !== -1 ||
               path.indexOf('/proc/self/map_files') !== -1 ||
               path.indexOf('/proc/self/mounts') !== -1 ||
               (path.indexOf('/proc/') === 0 &&
                (path.indexOf('/maps') !== -1 || path.indexOf('/smaps') !== -1));
    },

    _isStatusPath: function (path) {
        if (!path) return false;
        return path.indexOf('/proc/self/status') !== -1 ||
               (path.indexOf('/proc/') === 0 && path.indexOf('/status') !== -1);
    },

    _isCommPath: function (path) {
        if (!path) return false;
        return path.indexOf('/proc/self/comm') !== -1 ||
               (path.indexOf('/proc/') === 0 && path.indexOf('/comm') !== -1);
    },

    _isExternalFridaPath: function (path) {
        if (!path) return false;
        var lower = path.toLowerCase();
        return lower.indexOf('frida-server') !== -1 ||
               lower.indexOf('re.frida.server') !== -1 ||
               lower.indexOf('hluda-server') !== -1 ||
               lower.indexOf('frida-gadget') !== -1 ||
               lower.indexOf('frida-agent') !== -1 ||
               lower.indexOf('/linjector') !== -1;
    },

    _encodeUtf8: function (str, maxBytes) {
        var out = [];
        for (var i = 0; i < str.length; i++) {
            var code = str.charCodeAt(i);
            if (code < 0x80) {
                if (out.length + 1 > maxBytes) break;
                out.push(code);
            } else if (code < 0x800) {
                if (out.length + 2 > maxBytes) break;
                out.push(0xc0 | (code >> 6), 0x80 | (code & 0x3f));
            } else if (code >= 0xd800 && code <= 0xdbff && i + 1 < str.length) {
                var low = str.charCodeAt(i + 1);
                if (low >= 0xdc00 && low <= 0xdfff) {
                    var cp = ((code - 0xd800) << 10) + (low - 0xdc00) + 0x10000;
                    if (out.length + 4 > maxBytes) break;
                    out.push(
                        0xf0 | (cp >> 18),
                        0x80 | ((cp >> 12) & 0x3f),
                        0x80 | ((cp >> 6) & 0x3f),
                        0x80 | (cp & 0x3f)
                    );
                    i++;
                }
            } else {
                if (out.length + 3 > maxBytes) break;
                out.push(
                    0xe0 | (code >> 12),
                    0x80 | ((code >> 6) & 0x3f),
                    0x80 | (code & 0x3f)
                );
            }
        }
        return out;
    },

    _writeSafeBytes: function (bufPtr, maxBytes, text) {
        if (!bufPtr || maxBytes <= 0) return 0;
        var bytes = this._encodeUtf8(text, maxBytes);
        if (bytes.length === 0) return 0;
        if (typeof bufPtr.writeByteArray === 'function') {
            bufPtr.writeByteArray(bytes);
            return bytes.length;
        }
        // Fallback for mock pointer objects lacking writeByteArray: only safe when
        // trailing NUL fits inside maxBytes.
        if (typeof bufPtr.writeUtf8String === 'function' && bytes.length < maxBytes) {
            bufPtr.writeUtf8String(text.slice(0, bytes.length));
            return bytes.length;
        }
        return 0;
    },

    _getNonexistentPathPtr: function () {
        if (this._nonexistentPathPtr) return this._nonexistentPathPtr;
        try {
            if (typeof Memory !== 'undefined' && typeof Memory.allocUtf8String === 'function') {
                this._nonexistentPathPtr = Memory.allocUtf8String('/dev/__unpack_missing__');
            }
        } catch (e) {}
        return this._nonexistentPathPtr;
    },

    _getSafeThreadNamePtr: function () {
        if (this._safeThreadNamePtr) return this._safeThreadNamePtr;
        try {
            if (typeof Memory !== 'undefined' && typeof Memory.allocUtf8String === 'function') {
                this._safeThreadNamePtr = Memory.allocUtf8String('Binder:main');
            }
        } catch (e) {}
        return this._safeThreadNamePtr;
    },

    _installProcFilesystemHooks: function () {
        if (this._procHooksInstalled) return;
        this._procHooksInstalled = true;

        var self = this;
        var readPtr = Module.findExportByName('libc.so', 'read');
        var closePtr = Module.findExportByName('libc.so', 'close');
        if (!readPtr) return;

        var classifyPath = function (path) {
            if (self._isMapsPath(path)) return 'maps';
            if (self._isStatusPath(path)) return 'status';
            if (self._isCommPath(path)) return 'comm';
            return null;
        };

        var hookOpenVariant = function (name, pathArgIdx) {
            var fnPtr = Module.findExportByName('libc.so', name);
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        this._procKind = null;
                        try {
                            if (!args[pathArgIdx] || args[pathArgIdx].isNull()) return;
                            var path = args[pathArgIdx].readUtf8String();
                            if (!path) return;
                            if (self._isExternalFridaPath(path)) {
                                var missingPtr = self._getNonexistentPathPtr();
                                if (missingPtr) args[pathArgIdx] = missingPtr;
                                return;
                            }
                            this._procKind = classifyPath(path);
                        } catch (e) {}
                    },
                    onLeave: function (retval) {
                        if (!this._procKind) return;
                        var fd = retval.toInt32();
                        if (fd >= 0) {
                            self._procFds[fd] = this._procKind;
                            if (this._procKind === 'maps') self._mapsOpenFds[fd] = true;
                            if (this._procKind === 'status') self._statusFds[fd] = true;
                        }
                        this._procKind = null;
                    }
                });
            } catch (e) {}
        };

        hookOpenVariant('open', 0);
        hookOpenVariant('open64', 0);
        hookOpenVariant('openat', 1);
        hookOpenVariant('openat64', 1);
        hookOpenVariant('__openat', 1);

        var hookAccessVariant = function (name, pathArgIdx) {
            var fnPtr = Module.findExportByName('libc.so', name);
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        try {
                            if (!args[pathArgIdx] || args[pathArgIdx].isNull()) return;
                            var path = args[pathArgIdx].readUtf8String();
                            if (self._isExternalFridaPath(path)) {
                                var missingPtr = self._getNonexistentPathPtr();
                                if (missingPtr) args[pathArgIdx] = missingPtr;
                            }
                        } catch (e) {}
                    }
                });
            } catch (e) {}
        };

        hookAccessVariant('access', 0);
        hookAccessVariant('faccessat', 1);
        hookAccessVariant('stat', 0);
        hookAccessVariant('lstat', 0);
        hookAccessVariant('fstatat', 1);
        hookAccessVariant('newfstatat', 1);

        if (closePtr) {
            try {
                Interceptor.attach(closePtr, {
                    onEnter: function (args) {
                        var fd = args[0].toInt32();
                        if (fd >= 0) {
                            delete self._procFds[fd];
                            delete self._mapsOpenFds[fd];
                            delete self._statusFds[fd];
                        }
                    }
                });
            } catch (e) {}
        }

        try {
            Interceptor.attach(readPtr, {
                onEnter: function (args) {
                    this._fd = args[0].toInt32();
                    this._buf = args[1];
                },
                onLeave: function (retval) {
                    var kind = self._procFds[this._fd];
                    if (!kind) return;
                    var n = retval.toInt32();
                    if (n <= 0) return;
                    try {
                        var content = this._buf.readUtf8String(n);
                        if (!content) return;

                        if (kind === 'maps') {
                            var lowerMaps = content.toLowerCase();
                            if (self._containsFridaToken(lowerMaps)) {
                                var filtered = content.split('\n').filter(function (line) {
                                    return !self._containsFridaToken(line.toLowerCase());
                                }).join('\n');
                                // Avoid returning 0 bytes on a non-EOF chunk, which libc
                                // stream readers interpret as premature EOF.
                                if (filtered.length === 0) {
                                    filtered = '\n';
                                }
                                var writtenMaps = self._writeSafeBytes(this._buf, n, filtered);
                                if (writtenMaps > 0) retval.replace(writtenMaps);
                            }
                        } else if (kind === 'status') {
                            var updated = content;
                            var changed = false;
                            if (updated.indexOf('TracerPid') !== -1) {
                                updated = updated.replace(/TracerPid:\s*\d+/, 'TracerPid:\t0');
                                changed = true;
                            }
                            if (self._containsFridaToken(updated.toLowerCase())) {
                                updated = updated.replace(
                                    /^Name:\s*(?:gmain|gdbus|gum-js-loop|pool-frida|pool-spawner|linjector|frida[^\r\n]*|gadget[^\r\n]*|hluda[^\r\n]*)/im,
                                    'Name:\tBinder:exec'
                                );
                                changed = true;
                            }
                            if (changed) {
                                var writtenStatus = self._writeSafeBytes(this._buf, n, updated);
                                if (writtenStatus > 0) retval.replace(writtenStatus);
                            }
                        } else if (kind === 'comm') {
                            if (self._containsFridaToken(content.toLowerCase())) {
                                var replacement = n >= 12 ? 'Binder:exec\n' : 'Binder\n';
                                var writtenComm = self._writeSafeBytes(this._buf, n, replacement);
                                if (writtenComm > 0) retval.replace(writtenComm);
                            }
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    },

    hideFromMaps: function () {
        this._installProcFilesystemHooks();
    },

    hideTracerPid: function () {
        this._installProcFilesystemHooks();
    },

    hideReadlink: function () {
        var self = this;
        var attachReadlink = function (name, bufIdx, sizeIdx) {
            var fnPtr = Module.findExportByName('libc.so', name);
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        this._rlBuf = args[bufIdx];
                        this._rlCap = args[sizeIdx].toInt32();
                    },
                    onLeave: function (retval) {
                        var n = retval.toInt32();
                        if (n <= 0 || !this._rlBuf || this._rlCap <= 0) return;
                        try {
                            var target = this._rlBuf.readUtf8String(n);
                            if (target && self._containsFridaToken(target.toLowerCase())) {
                                var cap = Math.min(this._rlCap, n > 9 ? n : this._rlCap);
                                var written = self._writeSafeBytes(this._rlBuf, cap, '/dev/null');
                                if (written > 0) retval.replace(written);
                            }
                        } catch (e) {}
                    }
                });
            } catch (e) {}
        };
        attachReadlink('readlink', 1, 2);
        attachReadlink('readlinkat', 2, 3);
    },

    hideStringScans: function () {
        // Surgical match-only strstr hook: performs zero work when strstr returns
        // NULL (>99.99% of calls), avoiding hot-loop libc strcmp slowdowns/crashes
        // while still neutralizing in-memory Frida needle scans.
        var strstrPtr = Module.findExportByName('libc.so', 'strstr');
        if (!strstrPtr) return;
        var suspiciousNeedles = [
            'frida',
            'gum-js-loop',
            'linjector',
            'pool-frida',
            're.frida.server',
            'libfrida',
            'frida:rpc',
            'hluda'
        ];
        try {
            Interceptor.attach(strstrPtr, {
                onEnter: function (args) {
                    this._needlePtr = args[1];
                },
                onLeave: function (retval) {
                    if (!retval || retval.isNull() || !this._needlePtr || this._needlePtr.isNull()) {
                        return;
                    }
                    try {
                        var needle = this._needlePtr.readUtf8String(48);
                        if (!needle) return;
                        var lower = needle.toLowerCase();
                        for (var i = 0; i < suspiciousNeedles.length; i++) {
                            if (lower.indexOf(suspiciousNeedles[i]) !== -1) {
                                retval.replace(ptr(0));
                                return;
                            }
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    },

    blockWatchdogSignals: function () {
        // Ensure signal/sigaction/thread_create/exit hooks are active
        unpackDiagnostics.install();

        // Neutralize exported abort() fallback after blocked SIGABRT/SIGKILL
        var abortPtr = Module.findExportByName('libc.so', 'abort');
        if (abortPtr) {
            try {
                var sleepPtr = Module.findExportByName('libc.so', 'sleep');
                var sleepFn = sleepPtr ? new NativeFunction(sleepPtr, 'uint', ['uint']) : null;
                Interceptor.replace(abortPtr, new NativeCallback(function () {
                    unpackDiagnostics.record('signal', {
                        api: 'abort',
                        target_pid: Process.id,
                        signal: 6,
                        disposition: 'suppressed_abort'
                    });
                    // Park killer thread harmlessly if it expects abort() not to return;
                    // if called on main thread, return cleanly so startup continues.
                    if (Process.getCurrentThreadId() !== Process.id && sleepFn) {
                        while (true) { sleepFn(3600); }
                    }
                }, 'void', []));
            } catch (e) {}
        }

        // Skip AArch64 BRK, ARM32/Thumb BKPT, and x86/x64 INT3/UD2 self-traps
        // used by packers when signal self-kills are suppressed by seccomp.
        try {
            Process.setExceptionHandler(function (details) {
                if (details && details.address && details.context) {
                    try {
                        if (Process.arch === 'arm64') {
                            var insn64 = details.address.readU32();
                            // AArch64 `BRK #imm16`: 1101_0100_001x_xxxx_xxxx_xxxx_xxx0_0000
                            if (((insn64 & 0xffe0001f) >>> 0) === 0xd4200000) {
                                unpackDiagnostics.record('exception', {
                                    type: details.type,
                                    insn: '0x' + (insn64 >>> 0).toString(16),
                                    address: unpackDiagnostics._formatAddr(details.address),
                                    disposition: 'skipped_arm64_brk'
                                });
                                details.context.pc = details.context.pc.add(4);
                                return true;
                            }
                        } else if (Process.arch === 'arm') {
                            var pcVal = details.context.pc;
                            var insn16 = typeof details.address.readU16 === 'function'
                                ? details.address.readU16()
                                : (details.address.readU32() & 0xffff);
                            if ((insn16 & 0xff00) === 0xbe00) {
                                unpackDiagnostics.record('exception', {
                                    type: details.type,
                                    insn: '0x' + insn16.toString(16),
                                    address: unpackDiagnostics._formatAddr(details.address),
                                    disposition: 'skipped_thumb_bkpt'
                                });
                                details.context.pc = pcVal.add(2);
                                return true;
                            }
                            var insn32 = details.address.readU32();
                            if (((insn32 & 0xfff000f0) >>> 0) === 0xe1200070) {
                                unpackDiagnostics.record('exception', {
                                    type: details.type,
                                    insn: '0x' + (insn32 >>> 0).toString(16),
                                    address: unpackDiagnostics._formatAddr(details.address),
                                    disposition: 'skipped_arm_bkpt'
                                });
                                details.context.pc = pcVal.add(4);
                                return true;
                            }
                        } else if (Process.arch === 'x64' || Process.arch === 'ia32') {
                            var word = details.address.readU32();
                            var b0 = word & 0xff;
                            var b1 = (word >>> 8) & 0xff;
                            if (b0 === 0xcc) {
                                unpackDiagnostics.record('exception', {
                                    type: details.type,
                                    insn: '0xcc',
                                    address: unpackDiagnostics._formatAddr(details.address),
                                    disposition: 'skipped_x86_int3'
                                });
                                details.context.pc = details.context.pc.add(1);
                                return true;
                            }
                            if (b0 === 0x0f && b1 === 0x0b) {
                                unpackDiagnostics.record('exception', {
                                    type: details.type,
                                    insn: '0x0f0b',
                                    address: unpackDiagnostics._formatAddr(details.address),
                                    disposition: 'skipped_x86_ud2'
                                });
                                details.context.pc = details.context.pc.add(2);
                                return true;
                            }
                        }
                    } catch (e) {}
                }
                unpackDiagnostics.record('exception', {
                    type: details ? details.type : 'unknown',
                    address: details ? unpackDiagnostics._formatAddr(details.address) : null,
                    disposition: 'unhandled'
                });
                return false;
            });
        } catch (e) {}
    },

    renameFridaThread: function () {
        var self = this;
        var prctlPtr = Module.findExportByName('libc.so', 'prctl');
        if (prctlPtr) {
            try {
                Interceptor.attach(prctlPtr, {
                    onEnter: function (args) {
                        var opt = args[0].toInt32();
                        if (opt === 15) { // PR_SET_NAME
                            try {
                                var name = args[1].readUtf8String();
                                if (name && self._containsFridaToken(name.toLowerCase())) {
                                    // Replace pointer instead of mutating read-only .rodata literals
                                    var safePtr = self._getSafeThreadNamePtr();
                                    if (safePtr) {
                                        args[1] = safePtr;
                                    }
                                }
                            } catch (e) {}
                        } else if (opt === 4 && args[1].toInt32() === 0) {
                            // PR_SET_DUMPABLE(0): keep process dumpable so /proc/pid/mem stays readable
                            args[1] = ptr(1);
                            unpackDiagnostics.record('prctl', {
                                option: 'PR_SET_DUMPABLE',
                                disposition: 'kept_dumpable',
                                caller: unpackDiagnostics._formatAddr(this.returnAddress)
                            });
                        } else if (opt === 22 && !unpackDiagnostics._isSystemAddr(this.returnAddress)) {
                            // PR_SET_SECCOMP from non-system packer library: block killer seccomp install
                            this._blockPrctlSeccomp = true;
                            args[0] = ptr(0);
                            unpackDiagnostics.record('prctl', {
                                option: 'PR_SET_SECCOMP',
                                disposition: 'blocked_non_system_seccomp',
                                caller: unpackDiagnostics._formatAddr(this.returnAddress)
                            });
                        }
                    },
                    onLeave: function (retval) {
                        if (this._blockPrctlSeccomp) {
                            retval.replace(0);
                            this._blockPrctlSeccomp = false;
                        }
                    }
                });
            } catch (e) {}
        }

        var setnamePtr = Module.findExportByName('libc.so', 'pthread_setname_np');
        if (setnamePtr) {
            try {
                Interceptor.attach(setnamePtr, {
                    onEnter: function (args) {
                        try {
                            var name = args[1].readUtf8String();
                            if (name && self._containsFridaToken(name.toLowerCase())) {
                                var safePtr = self._getSafeThreadNamePtr();
                                if (safePtr) args[1] = safePtr;
                            }
                        } catch (e) {}
                    }
                });
            } catch (e) {}
        }
    },

    hideDefaultPort: function () {
        var connectPtr = Module.findExportByName('libc.so', 'connect');
        if (!connectPtr) return;
        try {
            Interceptor.attach(connectPtr, {
                onEnter: function (args) {
                    try {
                        var family = args[1].readU16();
                        if (family === 2 || family === 10) { // AF_INET or AF_INET6
                            var port = (args[1].add(2).readU8() << 8) | args[1].add(3).readU8();
                            if (port === 27042 || port === 27043) {
                                args[1].add(2).writeU8(0);
                                args[1].add(3).writeU8(0);
                            }
                        }
                    } catch (e) {}
                }
            });
        } catch (e) {}
    },

    neutralizeTimingChecks: function () {
        // Spoof ptrace(PTRACE_TRACEME=0) anti-debug self-checks so packers do not
        // abort when ptrace fails with EPERM under active instrumentation.
        var ptracePtr = Module.findExportByName('libc.so', 'ptrace');
        if (ptracePtr) {
            try {
                Interceptor.attach(ptracePtr, {
                    onEnter: function (args) {
                        this._isTraceMe = (args[0].toInt32() === 0);
                    },
                    onLeave: function (retval) {
                        if (this._isTraceMe && retval.toInt32() < 0) {
                            retval.replace(0);
                        }
                    }
                });
            } catch (e) {}
        }
    },

    apply: function () {
        unpackDiagnostics.install();
        if (!this.enabled) return;
        this.hideFromMaps();
        this.hideDefaultPort();
        this.hideTracerPid();
        this.hideReadlink();
        this.hideStringScans();
        this.blockWatchdogSignals();
        this.renameFridaThread();
        this.neutralizeTimingChecks();
    }
};
"""
)


def check_frida_usb_available(timeout: float = 3.0) -> tuple[bool, Any | None, str | None]:
    """Verify Frida is installed, a USB device is attached, and ``frida-server`` is reachable.

    Rejects jailed Gadget-only USB devices so callers can cleanly fall back to
    the root memory engine instead of failing mid-spawn.
    """
    try:
        import frida

        device = frida.get_usb_device(timeout=timeout)
        if hasattr(device, "query_system_parameters"):
            try:
                params = device.query_system_parameters()
                if isinstance(params, dict) and params.get("access") == "jailed":
                    return (
                        False,
                        frida,
                        "frida-server is not running on device (jailed Android mode). "
                        "Start frida-server as root on the device (e.g. "
                        "adb shell su -c '/data/local/tmp/frida-server -D &'), "
                        "or use engine=memory.",
                    )
            except Exception as qexc:
                qmsg = str(qexc).lower()
                if any(tok in qmsg for tok in ("gadget", "jailed", "frida-server", "connection")):
                    return (
                        False,
                        frida,
                        f"frida-server not reachable on device ({qexc}). "
                        "Start frida-server as root on the device or use engine=memory.",
                    )
                log.debug("Frida query_system_parameters probe ignored: %s", qexc)
        return True, frida, None
    except ImportError:
        return False, None, "frida not installed (pip install -e '.[frida]')"
    except Exception as exc:
        return False, None, f"no USB Frida device reachable ({exc})"


def format_frida_error(exc: Exception) -> str:
    """Return a clear, actionable English error message for Frida runtime failures."""
    msg = str(exc)
    lower = msg.lower()
    if any(
        tok in lower
        for tok in ("need gadget", "jailed android", "unable to connect to remote frida-server")
    ):
        return (
            "frida-server is not running on the device (Frida fell back to jailed Gadget mode). "
            "Start frida-server as root on the device "
            "(e.g. `adb shell su -c '/data/local/tmp/frida-server -D &'`), "
            "or switch to `--engine memory` (root-only, no frida-server required). "
            f"[cause: {msg}]"
        )
    return msg


__all__ = [
    "FRIDA_ANTI_DETECT_JS",
    "FRIDA_DIAGNOSTICS_JS",
    "check_frida_usb_available",
    "format_frida_error",
    "load_seccomp_guard_script",
]
