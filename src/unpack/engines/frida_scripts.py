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
                        // Neutralize user-space self/group SIGTRAP(5) sends when antiDetect is active
                        if (typeof antiDetect !== 'undefined' && antiDetect.enabled && sig === 5) {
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

    install: function () {
        if (this.installed) return;
        this.installed = true;
        this.hookSignalSenders();
        this.hookSigaction();
        this.hookThreadCreation();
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

    _isMapsPath: function (path) {
        if (!path) return false;
        return path.indexOf('/proc/self/maps') !== -1 ||
               path.indexOf('/proc/self/smaps') !== -1 ||
               path.indexOf('/proc/self/map_files') !== -1 ||
               (path.indexOf('/proc/') === 0 && path.indexOf('/maps') !== -1);
    },

    _isStatusPath: function (path) {
        if (!path) return false;
        return path.indexOf('/proc/self/status') !== -1 ||
               (path.indexOf('/proc/') === 0 && path.indexOf('/status') !== -1);
    },

    hideFromMaps: function () {
        var self = this;
        var openPtr = Module.findExportByName('libc.so', 'open');
        var open64Ptr = Module.findExportByName('libc.so', 'open64');
        var openatPtr = Module.findExportByName('libc.so', 'openat');
        var readPtr = Module.findExportByName('libc.so', 'read');
        if (!readPtr) return;

        var hookOpen = function (fnPtr, pathArgIdx) {
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        try {
                            var path = args[pathArgIdx].readUtf8String();
                            if (self._isMapsPath(path)) {
                                this._isMaps = true;
                            }
                        } catch (e) {}
                    },
                    onLeave: function (retval) {
                        if (this._isMaps) {
                            this._isMaps = false;
                            var fd = retval.toInt32();
                            if (fd >= 0) self._mapsOpenFds[fd] = true;
                        }
                    }
                });
            } catch (e) {}
        };
        hookOpen(openPtr, 0);
        hookOpen(open64Ptr, 0);
        hookOpen(openatPtr, 1);

        Interceptor.attach(readPtr, {
            onEnter: function (args) {
                this._fd = args[0].toInt32();
                this._buf = args[1];
            },
            onLeave: function (retval) {
                if (!self._mapsOpenFds[this._fd]) return;
                var n = retval.toInt32();
                if (n <= 0) return;
                try {
                    var content = this._buf.readUtf8String(n);
                    if (!content) return;
                    var lowerContent = content.toLowerCase();
                    if (lowerContent.indexOf('frida') !== -1 ||
                        lowerContent.indexOf('gadget') !== -1 ||
                        lowerContent.indexOf('linjector') !== -1) {
                        var filtered = content.split('\n').filter(function (line) {
                            var lower = line.toLowerCase();
                            return lower.indexOf('frida') === -1 &&
                                   lower.indexOf('gadget') === -1 &&
                                   lower.indexOf('linjector') === -1;
                        }).join('\n');
                        this._buf.writeUtf8String(filtered);
                        retval.replace(filtered.length);
                    }
                } catch (e) {}
            }
        });
    },

    blockWatchdogSignals: function () {
        // Ensure signal/sigaction/thread_create hooks are active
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

        // Skip AArch64 BRK self-trap instructions used when signal self-kills fail
        try {
            Process.setExceptionHandler(function (details) {
                if (Process.arch === 'arm64' && details && details.address && details.context) {
                    try {
                        var insn = details.address.readU32();
                        // AArch64 `BRK #imm16`: 1101_0100_001x_xxxx_xxxx_xxxx_xxx0_0000
                        // Note: `>>> 0` converts JS signed 32-bit bitwise result to uint32!
                        if (((insn & 0xffe0001f) >>> 0) === 0xd4200000) {
                            unpackDiagnostics.record('exception', {
                                type: details.type,
                                insn: '0x' + (insn >>> 0).toString(16),
                                address: unpackDiagnostics._formatAddr(details.address),
                                disposition: 'skipped_arm64_brk'
                            });
                            details.context.pc = details.context.pc.add(4);
                            return true;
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
        var prctlPtr = Module.findExportByName('libc.so', 'prctl');
        if (!prctlPtr) return;
        Interceptor.attach(prctlPtr, {
            onEnter: function (args) {
                if (args[0].toInt32() === 15) { // PR_SET_NAME
                    try {
                        var name = args[1].readUtf8String();
                        if (name && (name.indexOf('gmain') !== -1 ||
                                     name.indexOf('gdbus') !== -1 ||
                                     name.indexOf('frida') !== -1 ||
                                     name.indexOf('gadget') !== -1 ||
                                     name.indexOf('linjector') !== -1 ||
                                     name.indexOf('pool-frida') !== -1)) {
                            args[1].writeUtf8String('Binder:main');
                        }
                    } catch (e) {}
                }
            }
        });
    },

    hideDefaultPort: function () {
        var connectPtr = Module.findExportByName('libc.so', 'connect');
        if (!connectPtr) return;
        Interceptor.attach(connectPtr, {
            onEnter: function (args) {
                try {
                    var family = args[1].readU16();
                    if (family === 2) { // AF_INET
                        var port = (args[1].add(2).readU8() << 8) | args[1].add(3).readU8();
                        if (port === 27042 || port === 27043) {
                            args[1].add(2).writeU8(0);
                            args[1].add(3).writeU8(0);
                        }
                    }
                } catch (e) {}
            }
        });
    },

    hideTracerPid: function () {
        var self = this;
        var openPtr = Module.findExportByName('libc.so', 'open');
        var openatPtr = Module.findExportByName('libc.so', 'openat');
        var readPtr = Module.findExportByName('libc.so', 'read');
        if (!readPtr) return;

        var hookStatusOpen = function (fnPtr, pathArgIdx) {
            if (!fnPtr) return;
            try {
                Interceptor.attach(fnPtr, {
                    onEnter: function (args) {
                        try {
                            var path = args[pathArgIdx].readUtf8String();
                            if (self._isStatusPath(path)) {
                                this._isStatus = true;
                            }
                        } catch (e) {}
                    },
                    onLeave: function (retval) {
                        if (this._isStatus) {
                            this._isStatus = false;
                            var fd = retval.toInt32();
                            if (fd >= 0) self._statusFds[fd] = true;
                        }
                    }
                });
            } catch (e) {}
        };
        hookStatusOpen(openPtr, 0);
        hookStatusOpen(openatPtr, 1);

        Interceptor.attach(readPtr, {
            onEnter: function (args) {
                this._statusFd = args[0].toInt32();
                this._statusBuf = args[1];
            },
            onLeave: function (retval) {
                if (!self._statusFds[this._statusFd]) return;
                var n = retval.toInt32();
                if (n <= 0) return;
                try {
                    var content = this._statusBuf.readUtf8String(n);
                    if (content && content.indexOf('TracerPid') !== -1) {
                        var fixed = content.replace(/TracerPid:\s*\d+/, 'TracerPid:\t0');
                        this._statusBuf.writeUtf8String(fixed);
                    }
                } catch (e) {}
            }
        });
    },

    neutralizeTimingChecks: function () {
        var gettimeofdayPtr = Module.findExportByName('libc.so', 'gettimeofday');
        if (!gettimeofdayPtr) return;
        Interceptor.attach(gettimeofdayPtr, {
            onLeave: function () {}
        });
    },

    apply: function () {
        unpackDiagnostics.install();
        if (!this.enabled) return;
        this.hideFromMaps();
        this.hideDefaultPort();
        this.hideTracerPid();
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
