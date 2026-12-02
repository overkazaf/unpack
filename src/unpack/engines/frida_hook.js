"use strict";

var FRIDA_GUARD_CONTROLLER =
  typeof __FRIDA_GUARD_CONTROLLER__ !== "undefined" &&
  __FRIDA_GUARD_CONTROLLER__ === true;
var FRIDA_GUARD_PREARMED =
  typeof __FRIDA_GUARD_PREARMED__ !== "undefined" &&
  __FRIDA_GUARD_PREARMED__ === true;

console.log(
  "[frida-hook] mode=" +
    (FRIDA_GUARD_CONTROLLER ? "guard-controller" : "normal") +
    " pid=" +
    Process.id,
);

// ════════════════════════════════════════════════
// Anti-detection — runs FIRST, before anything else.
// Every Interceptor.attach here fires synchronously
// on script load, so packer watchdog threads that
// start on process resume will already see hooked
// libc functions.
// ════════════════════════════════════════════════

var antiDetect = {
  enabled: true,
  _mapsOpenFds: {},
  _statusFds: {},
  _terminationSignalEvents: [],
  _sigtermDeferred: false,

  registerSigtermDeferral: function () {
    var libc = Process.getModuleByName("libc.so");
    var sigactionPtr = libc.getExportByName("sigaction");
    var action = Memory.alloc(256);
    var action64 = Memory.alloc(256);
    var oldAction = Memory.alloc(256);
    var flag = Memory.alloc(4);
    var self = this;

    action.writeByteArray(new Uint8Array(256));
    oldAction.writeByteArray(new Uint8Array(256));
    flag.writeS32(0);

    this._sigtermModule = new CModule(
      "extern volatile int sigterm_flag;\n" +
        "void handle_sigterm(int signo) { sigterm_flag = signo; }\n" +
        "int read_sigterm(void) { return sigterm_flag; }\n" +
        "void clear_sigterm(void) { sigterm_flag = 0; }\n",
      { sigterm_flag: flag },
    );
    this._sigtermFlag = flag;
    this._readSigterm = new NativeFunction(
      this._sigtermModule.read_sigterm,
      "int",
      [],
    );
    this._clearSigterm = new NativeFunction(
      this._sigtermModule.clear_sigterm,
      "void",
      [],
    );
    this._sigactionNative = new NativeFunction(
      sigactionPtr,
      "int",
      ["int", "pointer", "pointer"],
    );
    this._sigtermAction = action;
    this._sigtermAction64 = action64;
    this._sigtermOldAction = oldAction;

    this._writeSigaction(action, this._sigtermModule.handle_sigterm, false);
    this._writeSigaction(action64, this._sigtermModule.handle_sigterm, true);
    var result = this._setSigaction(15, action, oldAction);
    if (result !== 0) {
      throw new Error("sigaction(SIGTERM) failed: " + result);
    }

    this._sigtermPoll = setInterval(function () {
      if (self._sigtermDeferred) return;
      var signal = self._readSigterm();
      if (signal !== 15) return;
      self._clearSigterm();
      self._sigtermDeferred = true;
      self._reportSigtermContext();
      console.log(
        "[sigterm] pid=" +
          Process.id +
          " received SIGTERM; deferring termination for 5000ms",
      );
      setTimeout(function () {
        self._finishSigtermDeferral();
      }, 5000);
    }, 50);

    console.log(
      "[sigterm] pid=" + Process.id + " native handler registered; grace_ms=5000",
    );
  },

  registerSigsysTrapHandler: function () {
    if (Process.arch !== "arm64") return false;
    var self = this;
    var libc = Process.getModuleByName("libc.so");
    var sigactionPtr = libc.getExportByName("sigaction");
    var sigactionNative = new NativeFunction(
      sigactionPtr,
      "int",
      ["int", "pointer", "pointer"],
    );
    var currentAction = Memory.alloc(256);
    currentAction.writeByteArray(new Uint8Array(256));
    if (sigactionNative(31, ptr(0), currentAction) !== 0) {
      throw new Error("could not inspect the existing SIGSYS action");
    }
    var previousHandler = currentAction.add(8).readPointer();
    var previousFlags = currentAction.readS32();
    var previousHandlerSlot = Memory.alloc(Process.pointerSize);
    previousHandlerSlot.writePointer(previousHandler);
    var previousFlagsSlot = Memory.alloc(4);
    previousFlagsSlot.writeS32(previousFlags);
    var stats = Memory.alloc(48);
    stats.writeByteArray(new Uint8Array(48));
    this._sigsysModule = new CModule(
      "typedef unsigned long u64;\n" +
        "typedef unsigned int u32;\n" +
        "struct seccomp_iovec { void *base; u64 len; };\n" +
        "extern volatile int seccomp_sigsys_stats[12];\n" +
        "extern void *seccomp_previous_handler;\n" +
        "extern volatile int seccomp_previous_flags;\n" +
        "extern long seccomp_syscall(long number, ...);\n" +
        "extern long seccomp_process_vm_readv(int pid, const struct seccomp_iovec *local, u64 local_count, const struct seccomp_iovec *remote, u64 remote_count, u64 flags);\n" +
        "extern long seccomp_process_vm_writev(int pid, const struct seccomp_iovec *local, u64 local_count, const struct seccomp_iovec *remote, u64 remote_count, u64 flags);\n" +
        "extern int seccomp_getpid(void);\n" +
        "extern int seccomp_gettid(void);\n" +
        "extern void seccomp_exit(int status);\n" +
        "void seccomp_sigsys_handler(int signo, void *info, void *context) {\n" +
        "  int sigsys_code = info != 0 ? *((int *)((char *)info + 8)) : 0;\n" +
        "  if (signo == 31 && info != 0 && context != 0 && (sigsys_code & 0xffff) == 1) {\n" +
        "    u64 *regs = (u64 *)((char *)context + 184);\n" +
        "    int syscall_number = *((int *)((char *)info + 24));\n" +
        "    int argument0 = (int)regs[0];\n" +
        "    int argument1 = (int)regs[1];\n" +
        "    if (syscall_number == 135) {\n" +
        "      int how = (int)regs[0];\n" +
        "      void *set_ptr = (void *)regs[1];\n" +
        "      void *old_ptr = (void *)regs[2];\n" +
        "      u64 set_size = regs[3];\n" +
        "      u64 requested = 0;\n" +
        "      u64 old_mask = *((u64 *)((char *)context + 40));\n" +
        "      struct seccomp_iovec local = { &requested, 8 };\n" +
        "      struct seccomp_iovec remote = { set_ptr, 8 };\n" +
        "      long result = -14;\n" +
        "      if ((how == 0 || how == 2) && set_ptr != 0 && set_size == 8 && seccomp_process_vm_readv(seccomp_getpid(), &local, 1, &remote, 1, 0) == 8) {\n" +
        "        if (old_ptr != 0) {\n" +
        "          local.base = &old_mask; remote.base = old_ptr;\n" +
        "          if (seccomp_process_vm_writev(seccomp_getpid(), &local, 1, &remote, 1, 0) != 8) result = -14;\n" +
        "          else result = 0;\n" +
        "        } else result = 0;\n" +
        "        if (result == 0) {\n" +
        "          u64 new_mask = how == 0 ? (old_mask | requested) : requested;\n" +
        "          new_mask &= ~((1UL << 4) | (1UL << 8) | (1UL << 18) | (1UL << 30));\n" +
        "          *((u64 *)((char *)context + 40)) = new_mask;\n" +
        "        }\n" +
        "      } else if (set_size != 8) result = -22;\n" +
        "      regs[0] = (u64)result;\n" +
        "    } else {\n" +
        "      regs[0] = 0;\n" +
        "    }\n" +
        "    seccomp_sigsys_stats[0]++;\n" +
        "    seccomp_sigsys_stats[1] = syscall_number;\n" +
        "    seccomp_sigsys_stats[2] = seccomp_gettid();\n" +
        "    seccomp_sigsys_stats[3] = *((int *)((char *)info + 28));\n" +
        "    seccomp_sigsys_stats[4] = (int)regs[0];\n" +
        "    u64 syscall_pc = *((u64 *)((char *)context + 440));\n" +
        "    seccomp_sigsys_stats[5] = (int)syscall_pc;\n" +
        "    seccomp_sigsys_stats[6] = (int)(syscall_pc >> 32);\n" +
        "    seccomp_sigsys_stats[7] = *((int *)syscall_pc);\n" +
        "    seccomp_sigsys_stats[8] = (int)regs[30];\n" +
        "    seccomp_sigsys_stats[9] = (int)(regs[30] >> 32);\n" +
        "    seccomp_sigsys_stats[10] = argument0;\n" +
        "    seccomp_sigsys_stats[11] = argument1;\n" +
        "    return;\n" +
        "  }\n" +
        "  void *old_handler = seccomp_previous_handler;\n" +
        "  if (old_handler == (void *)1) return;\n" +
        "  if (old_handler != 0) {\n" +
        "    if ((seccomp_previous_flags & 4) != 0) ((void (*)(int, void *, void *))old_handler)(signo, info, context);\n" +
        "    else ((void (*)(int))old_handler)(signo);\n" +
        "    return;\n" +
        "  }\n" +
        "  seccomp_exit(159);\n" +
        "}\n",
      {
        seccomp_sigsys_stats: stats,
        seccomp_previous_handler: previousHandlerSlot,
        seccomp_previous_flags: previousFlagsSlot,
        seccomp_syscall: libc.getExportByName("syscall"),
        seccomp_process_vm_readv: libc.getExportByName("process_vm_readv"),
        seccomp_process_vm_writev: libc.getExportByName("process_vm_writev"),
        seccomp_getpid: libc.getExportByName("getpid"),
        seccomp_gettid: libc.getExportByName("gettid"),
        seccomp_exit: libc.getExportByName("_exit"),
      },
    );

    var action = Memory.alloc(256);
    action.writeByteArray(new Uint8Array(256));
    action.writeS32(4); // SA_SIGINFO
    action.add(8).writePointer(this._sigsysModule.seccomp_sigsys_handler);
    this._settingSigsysAction = true;
    try {
      if (sigactionNative(31, action, ptr(0)) !== 0) {
        throw new Error("sigaction(SIGSYS) registration failed");
      }
    } finally {
      this._settingSigsysAction = false;
    }

    var verifiedAction = Memory.alloc(256);
    verifiedAction.writeByteArray(new Uint8Array(256));
    if (sigactionNative(31, ptr(0), verifiedAction) !== 0) {
      throw new Error("could not verify the installed SIGSYS action");
    }
    var verifiedHandler = verifiedAction.add(8).readPointer();
    if (!verifiedHandler.equals(this._sigsysModule.seccomp_sigsys_handler)) {
      throw new Error(
        "SIGSYS action mismatch after registration: " + verifiedHandler,
      );
    }

    this._sigsysAction = action;
    this._sigsysStats = stats;
    this._sigsysLoggedCount = 0;
    this._sigsysTrapReady = true;
    this._sigsysPoll = setInterval(function () {
      var count = stats.readS32();
      if (count <= self._sigsysLoggedCount) return;
      self._sigsysLoggedCount = count;
      var pcLow = stats.add(20).readU32().toString(16);
      var pcHigh = stats.add(24).readU32().toString(16);
      var syscallPc = ptr("0x" + pcHigh + ("00000000" + pcLow).slice(-8));
      var pcModule = Process.findModuleByAddress(syscallPc);
      var pcLocation = pcModule
        ? pcModule.name + "+" + syscallPc.sub(pcModule.base)
        : "<unmapped>";
      var lrLow = stats.add(32).readU32().toString(16);
      var lrHigh = stats.add(36).readU32().toString(16);
      var syscallLr = ptr("0x" + lrHigh + ("00000000" + lrLow).slice(-8));
      var lrModule = Process.findModuleByAddress(syscallLr);
      var lrLocation = lrModule
        ? lrModule.name + "+" + syscallLr.sub(lrModule.base)
        : "<unmapped>";
      console.log(
        "[sigkill-seccomp-trap] pid=" +
          Process.id +
          " count=" +
          count +
          " syscall=" +
          stats.add(4).readS32() +
          " tid=" +
          stats.add(8).readS32() +
          " audit_arch=0x" +
          (stats.add(12).readU32() >>> 0).toString(16) +
          " emulated_result=" + stats.add(16).readS32(),
          " syscall_pc=" + syscallPc + " (" + pcLocation + ")",
          " next_instruction=0x" + stats.add(28).readU32().toString(16),
          " caller_lr=" + syscallLr + " (" + lrLocation + ")",
          " args=" + stats.add(40).readS32() + "," + stats.add(44).readS32(),
      );
    }, 50);
    console.log(
      "[sigkill-seccomp-trap] pid=" +
        Process.id +
        " SIGSYS handler installed; previous=" +
        (previousHandler.isNull()
          ? "SIG_DFL"
          : previousHandler.equals(ptr("0x1"))
            ? "SIG_IGN"
            : previousHandler.toString()) +
        "; verified current handler=" + verifiedHandler,
    );
    return true;
  },

  registerFridaTrapExceptionHandler: function () {
    if (Process.arch !== "arm64") return false;
    var count = 0;
    var observations = 0;
    Process.setExceptionHandler(function (details) {
      if (observations < 20) {
        observations++;
        var debugPc = details.context ? details.context.pc : ptr(0);
        var currentInstruction = "unreadable";
        var previousInstruction = "unreadable";
        var access = details.memory
          ? details.memory.operation + "@" + details.memory.address
          : "<none>";
        var registers = "<none>";
        try {
          registers = ["x0", "x1", "x2", "x3", "x8", "x9", "x10", "x16", "x17", "fp", "lr"]
            .map(function (name) { return name + "=" + details.context[name]; })
            .join(" ");
        } catch (e) {}
        try {
          currentInstruction = "0x" + debugPc.readU32().toString(16);
        } catch (e) {}
        try {
          previousInstruction = "0x" + debugPc.sub(4).readU32().toString(16);
        } catch (e) {}
        console.log(
          "[exception-guard] pid=" + Process.id +
            " type=" + details.type +
            " tid=" + (details.threadId || "unknown") +
            " address=" + details.address +
            " pc=" + debugPc +
            " insn=" + currentInstruction +
            " prev=" + previousInstruction +
            " access=" + access +
            " regs=" + registers,
        );
      }
      if (details.type === "access-violation") {
        try {
          var lowReportedAddress =
            details.address && details.address.compare(ptr("0x1000")) < 0;
          if (lowReportedAddress && !details.memory) {
            // The app queues a SIGSEGV with a null si_addr after its denied
            // self-kill. It is not a faulting load/store, so consume the
            // synthetic signal without advancing the interrupted PC.
            console.log(
              "[sigsegv-guard] pid=" + Process.id +
                " event=queued-low-address-signal-consumed" +
                " tid=" + (details.threadId || "unknown") +
                " pc=" + details.context.pc +
                " address=" + details.address,
            );
            return true;
          }
          var faultPc = details.context.pc;
          var faultInstruction = faultPc.readU32();
          var memoryOp = (faultInstruction & 0xffc00000) >>> 0;
          var isUnsignedImmediateLoad =
            memoryOp === 0xf9400000 || memoryOp === 0xb9400000;
          var isUnsignedImmediateStore =
            memoryOp === 0xf9000000 || memoryOp === 0xb9000000;
          var lowAddressAccess =
            details.memory &&
            details.memory.address.compare(ptr("0x1000")) < 0;
          if (
            details.memory &&
            lowAddressAccess &&
            details.memory.operation === "read" &&
            isUnsignedImmediateLoad
          ) {
            // The fallback walks null singleton fields. Emulate only scalar
            // LDR (unsigned-immediate) faults in the unmapped low page, with
            // zero, so the app can take its normal null checks.
            var destinationRegister = faultInstruction & 0x1f;
            if (destinationRegister !== 31) {
              details.context["x" + destinationRegister] = ptr(0);
            }
            details.context.pc = faultPc.add(4);
            console.log(
              "[sigtrap-guard] pid=" + Process.id +
                " event=low-address-load-emulated pc=" + faultPc +
                " insn=0x" + faultInstruction.toString(16) +
                " dst=x" + destinationRegister,
            );
            return true;
          }
          if (
            details.memory &&
            lowAddressAccess &&
            details.memory.operation === "write" &&
            isUnsignedImmediateStore
          ) {
            // Stores through the same invalid singleton are discarded; no
            // valid application mapping can reside in this page.
            details.context.pc = faultPc.add(4);
            console.log(
              "[sigtrap-guard] pid=" + Process.id +
                " event=low-address-store-skipped pc=" + faultPc +
                " insn=0x" + faultInstruction.toString(16),
            );
            return true;
          }
        } catch (nullLoadError) {
          console.log("[sigtrap-guard] null-load-inspection-failed: " + nullLoadError);
        }
      }
      if (details.type !== "breakpoint") return false;
      try {
        var pc = details.context.pc;
        var instruction = pc.readU32();
        if (((instruction & 0xffe0001f) >>> 0) === 0xd4200000) {
          var previousPc = pc.sub(4);
          var previousInstruction = previousPc.readU32();
          var signalArg = String(details.context.x1);
          // This app's SIGKILL fallback reaches BRK immediately after this
          // CBNZ instruction. Skip only that known trap; subsequent null
          // singleton loads are emulated narrowly above.
          if (
            previousInstruction === 0x35000008 &&
            (signalArg === "0x9" || signalArg === "9")
          ) {
            details.context.pc = pc.add(4);
            count++;
            console.log(
              "[sigtrap-guard] pid=" + Process.id +
                " event=self-sigkill-breakpoint-skipped count=" + count +
                " pc=" + pc,
            );
            return true;
          }
          details.context.pc = pc.add(4);
        } else {
          var previousPc = pc.sub(4);
          instruction = previousPc.readU32();
          if (((instruction & 0xffe0001f) >>> 0) !== 0xd4200000) return false;
          details.context.pc = pc;
        }
        count++;
        if (count <= 10 || count % 100 === 0) {
        console.log(
          "[sigtrap-guard] pid=" + Process.id +
              " tid=" + (details.threadId || "unknown") +
              " event=frida-breakpoint-skipped count=" + count +
              " pc=" + pc,
          );
        }
        return true;
      } catch (e) {
        console.log("[sigtrap-guard] exception-inspection-failed: " + e);
        return false;
      }
    });
    var libc = Process.getModuleByName("libc.so");
    var sigactionNative = new NativeFunction(
      libc.getExportByName("sigaction"),
      "int",
      ["int", "pointer", "pointer"],
    );
    var currentAction = Memory.alloc(256);
    currentAction.writeByteArray(new Uint8Array(256));
    if (sigactionNative(5, ptr(0), currentAction) !== 0) {
      throw new Error("could not preserve Frida's SIGTRAP action");
    }
    this._sigtrapAction = Memory.alloc(256);
    this._sigtrapAction.writeByteArray(currentAction.readByteArray(256));
    this._sigtrapExceptionReady = true;
    console.log(
      "[sigtrap-guard] pid=" + Process.id +
        " handler=Process.setExceptionHandler mode=arm64-brk-skip" +
        " preserved_action=" + currentAction.add(8).readPointer(),
    );
    return true;
  },

  unblockSigsysForExistingThreads: function () {
    var libc = Process.getModuleByName("libc.so");
    var pthreadSigmask = new NativeFunction(
      libc.getExportByName("pthread_sigmask"),
      "int",
      ["int", "pointer", "pointer"],
    );
    var mask = Memory.alloc(8);
    mask.writeU64(new UInt64("0x40000000")); // SIGSYS (31) must remain deliverable.
    this._sigsysUnblockMask = mask;
    this._pthreadSigmaskNative = pthreadSigmask;
    var currentTid = Process.getCurrentThreadId();
    var threadIds = [];
    try {
      threadIds = Process.enumerateThreads().map(function (thread) {
        return thread.id;
      });
    } catch (e) {}
    if (threadIds.indexOf(Process.id) === -1) threadIds.push(Process.id);
    if (threadIds.indexOf(currentTid) === -1) threadIds.push(currentTid);
    var outcomes = {};
    var unblockCurrent = function (tid) {
      var previous = Memory.alloc(8);
      previous.writeByteArray(new Uint8Array(8));
      var result = pthreadSigmask(1, mask, previous); // SIG_UNBLOCK
      outcomes[tid] = {
        result: result,
        was_blocked: (previous.readU32() & 0x40000000) !== 0,
      };
      return result === 0;
    };
    var tasks = threadIds.map(function (tid) {
      if (tid === currentTid) return Promise.resolve(unblockCurrent(tid));
      if (typeof Process.runOnThread !== "function") {
        outcomes[tid] = { result: -1, was_blocked: null };
        return Promise.resolve(false);
      }
      return Process.runOnThread(tid, function () {
        return unblockCurrent(tid);
      }).then(
        function () {
          return !!outcomes[tid] && outcomes[tid].result === 0;
        },
        function () {
          outcomes[tid] = { result: -1, was_blocked: null };
          return false;
        },
      );
    });
    return Promise.all(tasks).then(function (results) {
      var succeeded = results.filter(function (ok) { return ok; }).length;
      var blocked = Object.keys(outcomes).filter(function (tid) {
        return outcomes[tid].was_blocked === true;
      }).length;
      console.log(
        "[sigsys-mask] pid=" +
          Process.id +
          " unblocked_threads=" +
          succeeded +
          " total_threads=" +
          threadIds.length +
          " previously_blocked=" +
          blocked +
          " failed_tids=" +
          Object.keys(outcomes).filter(function (tid) {
            return outcomes[tid].result !== 0;
          }).join(","),
      );
      this._sigsysMaskReady = true;
      return {
        unblocked_threads: succeeded,
        total_threads: threadIds.length,
        previously_blocked: blocked,
        failed_threads: threadIds.length - succeeded,
      };
    }.bind(this));
  },

  installSelfSigkillBpf: async function () {
    // The device's 4.9 kernel has seccomp BPF but no BPF LSM. Intercept
    // fatal signal calls from this process tree. Attach mode also
    // uses SECCOMP_FILTER_FLAG_TSYNC to install atomically on every current
    // thread; new threads inherit the filter from their creator.
    var self = this;
    var libc = Process.getModuleByName("libc.so");
    // Use the kernel's errno action for fatal-signal calls to avoid a window
    // where app startup can replace SIGSYS while existing threads are being
    // unblocked. The observed exit_group(1/127) fallback is separately
    // suppressed with ERRNO|0 so it does not end the whole app.
    var trapSignals = false;
    var seccompSignalAction = trapSignals ? 0x00030000 : 0x00050000;
    var seccompExitGroupAction = 0x00050000; // ERRNO|0: suppress exit_group(1/127)
    if (trapSignals && Process.arch === "arm64") {
      this.registerSigsysTrapHandler();
      await this.unblockSigsysForExistingThreads();
    }
    var prctl = libc.getExportByName("prctl");
    var syscallPtr = libc.getExportByName("syscall");
    var gettid = libc.getExportByName("gettid");
    var getErrno = libc.getExportByName("__errno");
    var prctlNative = new NativeFunction(
      prctl,
      "int",
      ["int", "ulong", "ulong", "ulong", "ulong"],
    );
    var syscallNative = new NativeFunction(
      syscallPtr,
      // The only results consumed here are 0 and -1, so use the low-word
      // integer type to keep Frida's JavaScript return value numeric.
      "int",
      ["long", "long", "long", "pointer"],
    );
    var gettidNative = new NativeFunction(gettid, "int", []);
    var getErrnoNative = new NativeFunction(getErrno, "pointer", []);
    var auditArch =
      Process.arch === "arm64"
        ? 0xc00000b7
        : Process.arch === "arm"
          ? 0x40000028
          : Process.arch === "x64"
            ? 0xc000003e
            : 0;
    var seccompSyscallNr =
      Process.arch === "arm64"
        ? 277
        : Process.arch === "arm"
          ? 383
          : Process.arch === "x64"
            ? 317
            : -1;
    var layouts =
      Process.arch === "arm64"
        ? [
            { nr: 129, target: null, signal: 1, name: "kill" },
            { nr: 130, target: null, signal: 1, name: "tkill" },
            { nr: 131, target: null, signal: 2, name: "tgkill" },
            { nr: 138, target: null, signal: 1, name: "rt_sigqueueinfo" },
            { nr: 424, target: null, signal: 1, name: "pidfd_send_signal" },
            {
              nr: 240,
              target: null,
              signal: 2,
              name: "rt_tgsigqueueinfo",
            },
          ]
        : Process.arch === "arm"
          ? [
              { nr: 37, target: null, signal: 1, name: "kill" },
              { nr: 238, target: null, signal: 1, name: "tkill" },
              { nr: 268, target: null, signal: 2, name: "tgkill" },
              { nr: 178, target: null, signal: 1, name: "rt_sigqueueinfo" },
              {
                nr: 363,
                target: null,
                signal: 2,
                name: "rt_tgsigqueueinfo",
              },
            ]
          : Process.arch === "x64"
            ? [
                { nr: 62, target: null, signal: 1, name: "kill" },
                { nr: 200, target: null, signal: 1, name: "tkill" },
                { nr: 234, target: null, signal: 2, name: "tgkill" },
                { nr: 129, target: null, signal: 1, name: "rt_sigqueueinfo" },
                {
                  nr: 297,
                  target: 0,
                  signal: 2,
                  name: "rt_tgsigqueueinfo",
                },
              ]
            : null;

    if (!layouts || auditArch === 0 || seccompSyscallNr < 0) {
      console.log(
        "[sigkill-seccomp-bpf] pid=" +
          Process.id +
          " skipped: unsupported process ABI " +
          Process.arch,
      );
      return;
    }

    var instructions = [
      { code: 0x20, jt: 0, jf: 0, k: 4 }, // load audit architecture
      { code: 0x15, jt: 1, jf: 0, k: auditArch },
      { code: 0x06, jt: 0, jf: 0, k: 0x7fff0000 }, // allow other ABIs
      { code: 0x20, jt: 0, jf: 0, k: 0 }, // load syscall nr
    ];
    layouts.forEach(function (layout) {
      var blockStart = instructions.length;
      if (layout.target === null) {
        // Classic seccomp BPF cannot read the caller's TGID/TID. Deny fatal
        // signal syscalls from this process tree regardless of target; child
        // processes inherit the filter and have different PIDs.
        if (layout.nr === 240) {
          // Filter fatal signals while leaving SIGSEGV untouched: Bionic may
          // re-send a synchronous fault through rt_tgsigqueueinfo while
          // chaining native crash handlers.
          instructions.push({ code: 0x15, jt: 0, jf: 4, k: layout.nr });
          instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 + layout.signal * 8 });
          instructions.push({ code: 0x15, jt: 1, jf: 0, k: 9 }); // SIGKILL
          instructions.push({ code: 0x15, jt: 0, jf: 1, k: 6 }); // SIGABRT
          instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompSignalAction });
        } else {
          instructions.push({ code: 0x15, jt: 0, jf: 4, k: layout.nr });
          instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 + layout.signal * 8 });
          instructions.push({ code: 0x15, jt: 1, jf: 0, k: 9 });
          instructions.push({ code: 0x15, jt: 0, jf: 1, k: 6 });
          instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompSignalAction });
        }
      } else {
        // Each miss jumps over the rest of this seven-instruction syscall block.
        instructions.push({ code: 0x15, jt: 0, jf: 6, k: layout.nr });
        instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 + layout.signal * 8 });
        instructions.push({ code: 0x15, jt: 1, jf: 0, k: 9 }); // SIGKILL
        instructions.push({ code: 0x15, jt: 0, jf: 3, k: 6 }); // SIGABRT
        instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 + layout.target * 8 });
        instructions.push({ code: 0x15, jt: 0, jf: 1, k: Process.id });
        instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompSignalAction });
      }
      if (instructions.length - blockStart > 255) {
        throw new Error("seccomp BPF jump block exceeds the classic limit");
      }
    });
    if (Process.arch === "arm64") {
      // Keep Frida's signal dispatcher installed. The target resets SIGSEGV
      // to SIG_DFL immediately before queuing its final self-directed fault.
      // Report success to the caller, but leave the existing action intact.
      instructions.push({ code: 0x15, jt: 0, jf: 5, k: 134 }); // rt_sigaction
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 }); // args[0]: signal
      instructions.push({ code: 0x15, jt: 0, jf: 3, k: 11 }); // SIGSEGV
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 24 }); // args[1]: new action
      instructions.push({ code: 0x15, jt: 1, jf: 0, k: 0 }); // NULL only queries old action
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompExitGroupAction }); // ERRNO|0

      // The fallback tries exit_group(1), then exit_group(127) after queuing
      // SIGSEGV. Suppress those two observed statuses; ERRNO|0 makes the
      // syscall return success without requiring a SIGSYS handler.
      instructions.push({ code: 0x15, jt: 0, jf: 5, k: 94 }); // exit_group
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 }); // args[0]: status
      instructions.push({ code: 0x15, jt: 2, jf: 0, k: 1 }); // status == 1
      instructions.push({ code: 0x15, jt: 1, jf: 0, k: 127 }); // status == 127
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: 0x7fff0000 }); // ALLOW
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompExitGroupAction }); // ERRNO|0
    }
    if (trapSignals && Process.arch === "arm64") {
      // rt_sigprocmask is thread-local. Trap SIG_BLOCK/SIG_SETMASK so the
      // native SIGSYS handler can preserve the requested mask while removing
      // SIGSYS, which must remain deliverable for later seccomp traps.
      instructions.push({ code: 0x15, jt: 0, jf: 7, k: 135 });
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 }); // args[0]: how
      instructions.push({ code: 0x15, jt: 1, jf: 0, k: 0 }); // SIG_BLOCK
      instructions.push({ code: 0x15, jt: 0, jf: 4, k: 2 }); // SIG_SETMASK, otherwise skip
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 24 }); // args[1]: set pointer
      instructions.push({ code: 0x15, jt: 1, jf: 0, k: 0 }); // null set has no change
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompSignalAction });
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: 0x7fff0000 }); // allow other mask operations
    }
    if (trapSignals && Process.arch === "arm64") {
      // The app can issue rt_sigaction directly to replace SIGSYS, bypassing
      // the libc interceptor. Emulate that change as successful while keeping
      // the native trap handler installed.
      instructions.push({ code: 0x15, jt: 0, jf: 5, k: 134 });
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 }); // args[0]: signal
      instructions.push({ code: 0x15, jt: 0, jf: 3, k: 31 }); // SIGSYS
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 24 }); // args[1]: new action
      instructions.push({ code: 0x15, jt: 1, jf: 0, k: 0 }); // NULL only queries the old action
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompSignalAction });
    }
    if (Process.arch === "arm64") {
      // Classic seccomp cannot resolve pidfd to a process ID, so deny
      // pidfd_send_signal(SIGKILL/SIGABRT) from the protected process tree.
      instructions.push({ code: 0x15, jt: 0, jf: 4, k: 424 });
      instructions.push({ code: 0x20, jt: 0, jf: 0, k: 32 }); // args[2]: signal
      instructions.push({ code: 0x15, jt: 1, jf: 0, k: 9 });
      instructions.push({ code: 0x15, jt: 0, jf: 1, k: 6 });
      instructions.push({ code: 0x06, jt: 0, jf: 0, k: seccompSignalAction });
    }
    instructions.push({ code: 0x06, jt: 0, jf: 0, k: 0x7fff0000 }); // ALLOW

    var filter = Memory.alloc(instructions.length * 8);
    filter.writeByteArray(new Uint8Array(instructions.length * 8));
    instructions.forEach(function (instruction, index) {
      var slot = filter.add(index * 8);
      slot.writeU16(instruction.code);
      slot.add(2).writeU8(instruction.jt);
      slot.add(3).writeU8(instruction.jf);
      slot.add(4).writeU32(instruction.k);
    });

    var program = Memory.alloc(16);
    program.writeByteArray(new Uint8Array(16));
    program.writeU16(instructions.length);
    program.add(Process.pointerSize === 8 ? 8 : 4).writePointer(filter);
    // Keep both allocations rooted because the kernel reads this memory after
    // the setup function has returned.
    this._seccompFilter = filter;
    this._seccompProgram = program;

    // Install before compiling any CModule or enumerating app threads. During
    // attach, the app's killer thread can run while Frida is loading this
    // script; direct native calls remove the CModule compilation race.
    this._seccompInstallCurrent = function () {
      var tid = gettidNative();
      var noNewPrivsResult = prctlNative(38, 1, 0, 0, 0);
      var filterResult = noNewPrivsResult;
      if (noNewPrivsResult === 0) {
        filterResult = syscallNative(seccompSyscallNr, 1, 1, program);
      }
      var installErrno = 0;
      if (filterResult !== 0) installErrno = getErrnoNative().readS32();
      console.log(
        "[sigkill-seccomp-bpf] pid=" +
          Process.id +
          " tid=" +
          tid +
          " install_result=" +
          filterResult +
          " no_new_privs_result=" +
          noNewPrivsResult +
          " errno=" +
          installErrno,
      );
      return filterResult;
    };
    this._seccompInstallOne = function () {
      var noNewPrivsResult = prctlNative(38, 1, 0, 0, 0);
      if (noNewPrivsResult !== 0) return noNewPrivsResult;
      return prctlNative(22, 2, program, 0, 0);
    };
    var threadCount = 0;
    var filterResult = this._seccompInstallCurrent();
    try {
      threadCount = Process.enumerateThreads().length;
    } catch (e) {
      threadCount = 0;
    }
    var reportProtection = function (installed, failed, method) {
      console.log(
        "[sigkill-seccomp-bpf] pid=" +
          Process.id +
          " tgid_threads=" +
          threadCount +
          " protected_threads=" +
          installed +
          " failed_threads=" +
          failed +
          " method=" +
          method +
          " protected_calls=SIGKILL/SIGABRT(emulated success);SIGSEGV=allowed" +
          ",exit_group(1,127)=success-without-exiting" +
          " scope=process-tree action=" +
          (trapSignals
            ? "TRAP/SIGSYS-emulated-success"
            : seccompSignalAction === 0x00050001
              ? "SIGKILL/SIGABRT=emulated-success"
              : "success-without-sending"),
      );
      if (FRIDA_GUARD_CONTROLLER) {
        send({
          type: "frida-seccomp-ready",
          pid: Process.id,
          total_threads: threadCount,
          protected_threads: installed,
          failed_threads: failed,
          sigtrap_handler_ready: self._sigtrapExceptionReady === true,
          signal_emulation: trapSignals
            ? "SECCOMP_RET_TRAP/SIGSYS-emulated-success"
            : "SECCOMP_RET_ERRNO/0-success-without-sending",
        });
      }
    };
    var installExceptionGuard = function () {
      if (Process.arch !== "arm64" || self._sigtrapExceptionReady === true) return;
      try {
        self.registerFridaTrapExceptionHandler();
      } catch (e) {
        console.log(
          "[exception-guard] pid=" + Process.id +
            " registration failed after seccomp install: " + e,
        );
      }
    };
    if (filterResult === 0) {
      installExceptionGuard();
      reportProtection(threadCount, 0, "TSYNC");
    } else {
      console.log(
        "[sigkill-seccomp-bpf] pid=" +
          Process.id +
          " TSYNC failed with result=" +
          filterResult +
          "; falling back to per-thread filters",
      );
      var threadIds = [];
      try {
        threadIds = Process.enumerateThreads().map(function (thread) {
          return thread.id;
        });
      } catch (e) {}
      var currentTid = Process.getCurrentThreadId();
      if (threadIds.indexOf(currentTid) === -1) threadIds.push(currentTid);
      if (threadIds.indexOf(Process.id) === -1) threadIds.push(Process.id);
      var fallbackOutcomes = {};
      var fallbackInstalls = threadIds.map(function (tid) {
        var installOnCurrentThread = function () {
          try {
            fallbackOutcomes[tid] = self._seccompInstallOne() === 0;
            return fallbackOutcomes[tid];
          } catch (e) {
            fallbackOutcomes[tid] = false;
            return false;
          }
        };
        if (tid === currentTid) {
          return Promise.resolve(installOnCurrentThread());
        }
        if (typeof Process.runOnThread !== "function") {
          return Promise.resolve(false);
        }
        return Process.runOnThread(tid, installOnCurrentThread).then(
          function () {
            return fallbackOutcomes[tid] === true;
          },
          function () {
            return false;
          },
        );
      });
      Promise.all(
        fallbackInstalls.map(function (install) {
          return install.then(
            function (installed) {
              return installed;
            },
            function () { return false; },
          );
        }),
      ).then(function (results) {
        var installed = results.filter(function (ok) {
          return ok;
        }).length;
        if (installed > 0) installExceptionGuard();
        reportProtection(installed, results.length - installed, "per-thread");
      });
    }

    console.log(
      "[sigkill-seccomp-bpf] pid=" +
        Process.id +
        " armed for all existing and future threads via seccomp TSYNC; fatal-signal syscalls use " +
        (trapSignals
          ? "TRAP/SIGSYS"
          : seccompSignalAction === 0x00050001
            ? "emulated success without sending for SIGKILL/SIGABRT; SIGSEGV allowed"
            : "success without sending") +
        " via " +
        layouts.map(function (layout) { return layout.name; }).join(",") +
        "; external senders are outside this filter",
    );
  },

  suppressAbort: function () {
    var libc = Process.getModuleByName("libc.so");
    var abortPtr = null;
    try {
      abortPtr = libc.getExportByName("abort");
    } catch (e) {}
    if (abortPtr === null || abortPtr === undefined) {
      console.log("[abort] pid=" + Process.id + " exported abort() unavailable");
      return;
    }
    this._abortReplacement = new NativeCallback(
      function () {
        console.log(
          "[abort] pid=" +
            Process.id +
            " tid=" +
            Process.getCurrentThreadId() +
            " suppressed exported abort()",
        );
      },
      "void",
      [],
    );
    Interceptor.replace(abortPtr, this._abortReplacement);
  },

  _writeSigaction: function (action, handler, is64) {
    action.writeByteArray(new Uint8Array(256));
    if (Process.pointerSize === 8) {
      // Bionic LP64: flags at 0, handler union at 8, mask at 16.
      action.add(8).writePointer(handler);
    } else {
      // Bionic ILP32 uses distinct layouts for sigaction and sigaction64.
      action.writePointer(handler);
      action.add(is64 ? 4 : 8).writeS32(0);
    }
  },

  _setSigaction: function (signal, action, oldAction) {
    this._settingSigtermAction = true;
    try {
      return this._sigactionNative(signal, action, oldAction);
    } finally {
      this._settingSigtermAction = false;
    }
  },

  _reportSigtermContext: function () {
    var threads = [];
    try {
      threads = Process.enumerateThreads();
    } catch (e) {}
    var threadSummary = threads
      .slice(0, 48)
      .map(function (thread) {
        return (
          thread.id +
          ":" +
          (thread.name || "?") +
          "/" +
          (thread.state || "?")
        );
      })
      .join(",");
    var recent = this._terminationSignalEvents.slice(-8).map(function (event) {
      return (
        event.api +
        " sig=" +
        event.signal +
        " tid=" +
        event.tid +
        " target=" +
        event.target +
        " age_ms=" +
        (Date.now() - event.time)
      );
    });

    console.log(
      "[sigterm-context] pid=" +
        Process.id +
        " context_tid=" +
        Process.getCurrentThreadId() +
        " arch=" +
        Process.arch +
        " main=" +
        (Process.mainModule ? Process.mainModule.name : "?") +
        " threads=" +
        threads.length +
        " [" +
        threadSummary +
        (threads.length > 48 ? ",..." : "") +
        "] recent_signal_calls=[" +
        recent.join(" | ") +
        "]",
    );
  },

  _finishSigtermDeferral: function () {
    var defaultAction = Memory.alloc(256);
    defaultAction.writeByteArray(new Uint8Array(256));
    // Restore SIG_DFL before re-sending SIGTERM so the process terminates by
    // the original signal after the diagnostic grace period.
    var restoreResult = this._setSigaction(15, defaultAction, ptr(0));
    if (restoreResult !== 0) {
      console.log(
        "[sigterm] pid=" +
          Process.id +
          " could not restore SIG_DFL; exiting with status 143",
      );
      this._exitImmediately(143);
      return;
    }
    var kill = new NativeFunction(
      Process.getModuleByName("libc.so").getExportByName("kill"),
      "int",
      ["int", "int"],
    );
    console.log(
      "[sigterm] pid=" + Process.id + " grace period ended; sending SIGTERM",
    );
    var result = kill(Process.id, 15);
    if (result !== 0) {
      console.log(
        "[sigterm] pid=" +
          Process.id +
          " kill(self,SIGTERM) failed; exiting with status 143",
      );
      this._exitImmediately(143);
    }
  },

  _exitImmediately: function (status) {
    var exit = new NativeFunction(
      Process.getModuleByName("libc.so").getExportByName("_exit"),
      "void",
      ["int"],
    );
    exit(status);
  },

  hideFromMaps: function () {
    var self = this;
    var libc = Process.getModuleByName("libc.so");
    this._mapsOpenStreams = {};
    var mapsPath = function (path) {
      return !!path && (
        path.indexOf("/proc/self/maps") !== -1 ||
        path.indexOf("/proc/self/smaps") !== -1 ||
        path.indexOf("/proc/self/map_files") !== -1
      );
    };
    var sanitizeMapsText = function (content) {
      return content
        .replace(/frida/gi, function (value) { return "x".repeat(value.length); })
        .replace(/gadget/gi, function (value) { return "x".repeat(value.length); })
        .replace(/linjector/gi, function (value) { return "x".repeat(value.length); });
    };

    var hookOpen = function (exportName, pathIndex) {
      var openPtr = null;
      try {
        openPtr = libc.getExportByName(exportName);
      } catch (e) {}
      if (openPtr === null) return;
      Interceptor.attach(openPtr, {
        onEnter: function (args) {
          try {
            var path = args[pathIndex].readUtf8String();
            if (mapsPath(path)) {
              this._isMaps = true;
              this._mapsPath = path;
            }
          } catch (e) {}
        },
        onLeave: function (retval) {
          if (this._isMaps) {
            this._isMaps = false;
            var fd = retval.toInt32();
            if (fd >= 0) {
              self._mapsOpenFds[fd] = true;
              console.log(
                "[maps-open] pid=" + Process.id +
                  " api=" + exportName +
                  " fd=" + fd +
                  " path=" + this._mapsPath,
              );
            }
          }
        },
      });
    };
    ["open", "open64", "__open_2", "openat", "openat64", "__openat_2"].forEach(
      function (name) {
        hookOpen(name, name.indexOf("openat") !== -1 ? 1 : 0);
      },
    );

    var sanitizeBuffer = function (buffer, length) {
      if (length <= 0) return false;
      try {
        var content = buffer.readUtf8String(length);
        if (!content) return false;
        var sanitized = sanitizeMapsText(content);
        if (sanitized === content) return false;
        buffer.writeByteArray(Memory.allocUtf8String(sanitized).readByteArray(length));
        return true;
      } catch (e) {
        return false;
      }
    };
    var hookRead = function (exportName) {
      var readPtr = null;
      try {
        readPtr = libc.getExportByName(exportName);
      } catch (e) {}
      if (readPtr === null) return;
      Interceptor.attach(readPtr, {
        onEnter: function (args) {
          this._fd = args[0].toInt32();
          this._buf = args[1];
        },
        onLeave: function (retval) {
          if (!self._mapsOpenFds[this._fd]) return;
          var n = retval.toInt32();
          if (sanitizeBuffer(this._buf, n)) {
            console.log(
              "[maps-filter] pid=" + Process.id +
                " api=" + exportName + " fd=" + this._fd + " bytes=" + n,
            );
          }
        },
      });
    };
    ["read", "__read_chk"].forEach(hookRead);

    var fopenPtr = null;
    var fgetsPtr = null;
    var fclosePtr = null;
    var filenoPtr = null;
    try { fopenPtr = libc.getExportByName("fopen"); } catch (e) {}
    try { fgetsPtr = libc.getExportByName("fgets"); } catch (e) {}
    try { fclosePtr = libc.getExportByName("fclose"); } catch (e) {}
    try { filenoPtr = libc.getExportByName("fileno"); } catch (e) {}
    if (fopenPtr && fgetsPtr && fclosePtr && filenoPtr) {
      var fileno = new NativeFunction(filenoPtr, "int", ["pointer"]);
      Interceptor.attach(fopenPtr, {
        onEnter: function (args) {
          try {
            this._mapsPath = args[0].readUtf8String();
            this._isMaps = mapsPath(this._mapsPath);
          } catch (e) {}
        },
        onLeave: function (retval) {
          if (!this._isMaps || retval.isNull()) return;
          var streamKey = retval.toString();
          var fd = fileno(retval);
          self._mapsOpenStreams[streamKey] = true;
          if (fd >= 0) self._mapsOpenFds[fd] = true;
          console.log(
            "[maps-open] pid=" + Process.id +
              " api=fopen fd=" + fd + " stream=" + streamKey +
              " path=" + this._mapsPath,
          );
        },
      });
      Interceptor.attach(fgetsPtr, {
        onEnter: function (args) {
          this._streamKey = args[2].toString();
          this._buffer = args[0];
        },
        onLeave: function (retval) {
          if (retval.isNull() || !self._mapsOpenStreams[this._streamKey]) return;
          try {
            var content = this._buffer.readUtf8String();
            if (!content) return;
            var sanitized = sanitizeMapsText(content);
            if (sanitized !== content) {
              this._buffer.writeUtf8String(sanitized);
              console.log("[maps-filter] pid=" + Process.id + " api=fgets stream=" + this._streamKey);
            }
          } catch (e) {}
        },
      });
      Interceptor.attach(fclosePtr, {
        onEnter: function (args) { this._streamKey = args[0].toString(); },
        onLeave: function () { delete self._mapsOpenStreams[this._streamKey]; },
      });
    }
  },

  blockWatchdogSignals: function () {
    var libc = Process.getModuleByName("libc.so");
    var names = ["sigaction", "sigaction64", "__sigaction"];
    var hooked = {};
    var self = this;

    function describeAction(action, is64) {
      if (action.isNull()) return "<none>";
      try {
        // Bionic LP64 puts sa_flags before the handler union. On ILP32,
        // sigaction and sigaction64 place sa_flags after different masks.
        var handlerOffset = Process.pointerSize === 8 ? 8 : 0;
        var flagsOffset = Process.pointerSize === 8 ? 0 : is64 ? 4 : 8;
        var handler = action.add(handlerOffset).readPointer();
        var flags = action.add(flagsOffset).readS32();
        var handlerName = handler.isNull()
          ? "SIG_DFL"
          : handler.equals(ptr("0x1"))
            ? "SIG_IGN"
            : handler.toString();
        var flagsHex = (flags >>> 0).toString(16);
        return (
          "handler=" +
          handlerName +
          " flags=0x" +
          flagsHex +
          ((flags & 4) !== 0 ? "(SA_SIGINFO)" : "")
        );
      } catch (e) {
        return "<unreadable:" + e + ">";
      }
    }

    names.forEach(function (name) {
      var sigactionPtr = null;
      try {
        sigactionPtr = libc.getExportByName(name);
      } catch (e) {}
      if (sigactionPtr === null || sigactionPtr === undefined) return;

      var key = sigactionPtr.toString();
      if (hooked[key]) return;
      hooked[key] = true;

      Interceptor.attach(sigactionPtr, {
        onEnter: function (args) {
          this._sig = args[0].toInt32();
          this._act = args[1];
          this._oldact = args[2];
          this._is64 = name === "sigaction64";
          // Rewrite app SIGTERM registrations to keep our native handler.
          // The internal registration/reset calls are allowed through.
          this._replaceSigtermAction =
            self.enabled &&
            this._sig === 15 &&
            !self._settingSigtermAction &&
            !args[1].isNull();
          if (this._replaceSigtermAction) {
            args[1] = this._is64
              ? self._sigtermAction64
              : self._sigtermAction;
          }
          this._replaceSigsysAction =
            self.enabled &&
            this._sig === 31 &&
            self._sigsysTrapReady === true &&
            !self._settingSigsysAction &&
            !args[1].isNull();
          if (this._replaceSigsysAction) args[1] = self._sigsysAction;
          this._replaceSigtrapAction =
            self.enabled &&
            this._sig === 5 &&
            self._sigtrapExceptionReady === true &&
            !args[1].isNull();
          if (this._replaceSigtrapAction) {
            try {
              var requestedHandler = args[1].add(8).readPointer();
              var requestedInstructions = [];
              var cursor = requestedHandler;
              for (var i = 0; i < 12; i++) {
                var instruction = Instruction.parse(cursor);
                requestedInstructions.push(
                  instruction.address + ":" + instruction.mnemonic +
                    (instruction.opStr ? " " + instruction.opStr : ""),
                );
                cursor = instruction.next;
              }
              console.log(
                "[sigtrap-guard] pid=" + Process.id +
                  " requested_handler=" + requestedHandler +
                  " symbol=" + DebugSymbol.fromAddress(requestedHandler) +
                  " code=" + requestedInstructions.join(" | "),
              );
            } catch (e) {
              console.log("[sigtrap-guard] requested-handler-inspection-failed: " + e);
            }
          }
          if (this._replaceSigtrapAction) args[1] = self._sigtrapAction;
          this._block = self.enabled && this._sig === 6;

          console.log(
            "[sigaction] " +
              name +
              " pid=" +
              Process.id +
              " tid=" +
              Process.getCurrentThreadId() +
              " signal=" +
              this._sig +
              " new=" +
              describeAction(this._act, this._is64),
          );
        },
        onLeave: function (retval) {
          var result = retval.toInt32();
          var oldDescription =
            result === 0 && !this._oldact.isNull()
              ? describeAction(this._oldact, this._is64)
              : "<not-returned>";
          console.log(
            "[sigaction] " +
              name +
              " pid=" +
              Process.id +
              " signal=" +
              this._sig +
              " result=" +
              result +
              " old=" +
              oldDescription +
              (this._block
                ? " (forced success)"
                : this._replaceSigtermAction
                  ? " (kept diagnostic SIGTERM handler)"
                  : this._replaceSigsysAction
                    ? " (kept seccomp SIGSYS handler)"
                    : this._replaceSigtrapAction
                      ? " (kept Frida SIGTRAP exception handler)"
                    : ""),
          );
          if (this._block) retval.replace(0);
        },
      });
    });
  },

  traceSigkillSenders: function () {
    var libc = Process.getModuleByName("libc.so");
    var self = this;
    var errnoFn = null;
    try {
      errnoFn = new NativeFunction(
        libc.getExportByName("__errno"),
        "pointer",
        [],
      );
    } catch (e) {}
    var names = [
      "kill",
      "__kill",
      "tkill",
      "__tkill",
      "tgkill",
      "__tgkill",
      "pthread_kill",
      "pthread_sigqueue",
      "raise",
      "killpg",
      "sigqueue",
      "rt_sigqueueinfo",
      "__rt_sigqueueinfo",
      "rt_tgsigqueueinfo",
      "__rt_tgsigqueueinfo",
      "pidfd_send_signal",
      "syscall",
    ];
    var hooked = {};
    var syscallLayouts =
      Process.arch === "arm64"
        ? {
            129: { name: "kill", target: 1, signal: 2 },
            130: { name: "tkill", target: 1, signal: 2 },
            131: { name: "tgkill", tgid: 1, tid: 2, signal: 3 },
            138: { name: "rt_sigqueueinfo", target: 1, signal: 2 },
            240: { name: "rt_tgsigqueueinfo", tgid: 1, tid: 2, signal: 3 },
            424: { name: "pidfd_send_signal", fd: 1, signal: 2 },
          }
        : Process.arch === "arm"
          ? {
              37: { name: "kill", target: 1, signal: 2 },
              178: { name: "rt_sigqueueinfo", target: 1, signal: 2 },
              238: { name: "tkill", target: 1, signal: 2 },
              268: { name: "tgkill", tgid: 1, tid: 2, signal: 3 },
              363: {
                name: "rt_tgsigqueueinfo",
                tgid: 1,
                tid: 2,
                signal: 3,
              },
              424: { name: "pidfd_send_signal", fd: 1, signal: 2 },
            }
          : Process.arch === "x64"
            ? {
                62: { name: "kill", target: 1, signal: 2 },
                129: { name: "rt_sigqueueinfo", target: 1, signal: 2 },
                200: { name: "tkill", target: 1, signal: 2 },
                234: { name: "tgkill", tgid: 1, tid: 2, signal: 3 },
                297: {
                  name: "rt_tgsigqueueinfo",
                  tgid: 1,
                  tid: 2,
                  signal: 3,
                },
                424: { name: "pidfd_send_signal", fd: 1, signal: 2 },
              }
            : {};

    // These hooks cover exported libc paths. Inline SVC instructions bypass
    // them; correlate with the kernel's signal_generate tracepoint for those.

    function decodeCall(name, args) {
      var signal = -1;
      var signalArg = -1;
      var target = "unknown";
      if (
        name === "kill" ||
        name === "__kill" ||
        name === "sigqueue" ||
        name === "rt_sigqueueinfo" ||
        name === "__rt_sigqueueinfo"
      ) {
        target = "pid=" + args[0].toInt32();
        signal = args[1].toInt32();
        signalArg = 1;
      } else if (
        name === "rt_tgsigqueueinfo" ||
        name === "__rt_tgsigqueueinfo"
      ) {
        target =
          "tgid=" + args[0].toInt32() + " tid=" + args[1].toInt32();
        signal = args[2].toInt32();
        signalArg = 2;
      } else if (name === "tkill" || name === "__tkill") {
        target = "tid=" + args[0].toInt32();
        signal = args[1].toInt32();
        signalArg = 1;
      } else if (name === "tgkill" || name === "__tgkill") {
        target =
          "tgid=" + args[0].toInt32() + " tid=" + args[1].toInt32();
        signal = args[2].toInt32();
        signalArg = 2;
      } else if (name === "pthread_kill") {
        target = "pthread=" + args[0].toString();
        signal = args[1].toInt32();
        signalArg = 1;
      } else if (name === "pthread_sigqueue") {
        target = "pthread=" + args[0].toString();
        signal = args[1].toInt32();
        signalArg = 1;
      } else if (name === "raise") {
        target = "current-thread";
        signal = args[0].toInt32();
        signalArg = 0;
      } else if (name === "killpg") {
        target = "pgid=" + args[0].toInt32();
        signal = args[1].toInt32();
        signalArg = 1;
      } else if (name === "pidfd_send_signal") {
        target = "pidfd=" + args[0].toInt32();
        signal = args[1].toInt32();
        signalArg = 1;
      } else if (name === "syscall") {
        var nr = args[0].toInt32();
        var layout = syscallLayouts[nr];
        if (!layout) return null;
        signal = args[layout.signal].toInt32();
        signalArg = layout.signal;
        if (layout.tgid !== undefined) {
          target =
            "tgid=" +
            args[layout.tgid].toInt32() +
            " tid=" +
            args[layout.tid].toInt32();
        } else if (layout.fd !== undefined) {
          target = "pidfd=" + args[layout.fd].toInt32();
        } else {
          target = "pid=" + args[layout.target].toInt32();
        }
        name = "syscall(" + layout.name + ")";
      }
      return {
        api: name,
        signal: signal,
        signalArg: signalArg,
        target: target,
      };
    }

    function formatBacktrace(context) {
      try {
        return Thread.backtrace(context, Backtracer.ACCURATE)
          .slice(0, 10)
          .map(function (address) {
            return DebugSymbol.fromAddress(address).toString();
          })
          .join(" <- ");
      } catch (e) {
        return "<unavailable:" + e + ">";
      }
    }

    function isSelfTargeted(call) {
      if (call.target === "current-thread" || call.target.indexOf("pthread=") === 0) {
        return true;
      }
      var match = /^(?:pid|tid)=(-?\d+)$/.exec(call.target);
      if (match) {
        var targetId = Number(match[1]);
        if (call.target.indexOf("pid=") === 0) return targetId === Process.id;
        try {
          return Process.enumerateThreads().some(function (thread) {
            return thread.id === targetId;
          });
        } catch (e) {
          return false;
        }
      }
      match = /^tgid=(-?\d+) tid=(-?\d+)$/.exec(call.target);
      return !!match && Number(match[1]) === Process.id;
    }

    names.forEach(function (name) {
      var target = null;
      try {
        target = libc.getExportByName(name);
      } catch (e) {}
      if (target === null || target === undefined) return;

      var key = target.toString();
      if (hooked[key]) return;
      hooked[key] = true;

      Interceptor.attach(target, {
        onEnter: function (args) {
          var call = decodeCall(name, args);
          if (!call) return;
          if (call.signal === 5 && isSelfTargeted(call) && call.signalArg >= 0) {
            args[call.signalArg] = ptr(0);
            console.log(
              "[signal-send-guard] api=" +
                call.api +
                " signal=SIGTRAP process_pid=" +
                Process.id +
                " caller_tid=" +
                Process.getCurrentThreadId() +
                " target=" +
                call.target +
                " action=changed-to-signal-zero",
            );
            return;
          }
          if (call.signal !== 9 && call.signal !== 6 && call.signal !== 5) return;
          this._terminationSignalCall = call;
          this._terminationSignalBacktrace = formatBacktrace(this.context);
          self._terminationSignalEvents.push({
            api: call.api,
            signal: call.signal,
            tid: Process.getCurrentThreadId(),
            target: call.target,
            time: Date.now(),
          });
          if (self._terminationSignalEvents.length > 64) {
            self._terminationSignalEvents.shift();
          }
          console.log(
            "[signal-send] api=" +
              call.api +
              " signal=" +
              call.signal +
              " process_pid=" +
              Process.id +
              " caller_tid=" +
              Process.getCurrentThreadId() +
              " target=" +
              call.target +
              " caller=" +
              this.returnAddress +
              " backtrace=" +
              this._terminationSignalBacktrace,
          );
        },
        onLeave: function (retval) {
          if (!this._terminationSignalCall) return;
          var result = retval.toInt32();
          var errno = 0;
          if (result === -1 && errnoFn !== null) {
            try {
              errno = errnoFn().readS32();
            } catch (e) {}
          }
          if (
            result === -1 &&
            errno === 1 &&
            (this._terminationSignalCall.signal === 9 ||
              this._terminationSignalCall.signal === 6) &&
            isSelfTargeted(this._terminationSignalCall)
          ) {
            // Defensive fallback for non-arm64 builds using ERRNO|EPERM.
            // The arm64 target uses a native SIGSYS handler to emulate success
            // for raw syscalls, which bypass this libc interceptor.
            retval.replace(0);
            if (errnoFn !== null) {
              try {
                errnoFn().writeS32(0);
              } catch (e) {}
            }
            console.log(
              "[signal-send-guard] api=" +
                this._terminationSignalCall.api +
                " signal=" +
                this._terminationSignalCall.signal +
                " process_pid=" +
                Process.id +
                " target=" +
                this._terminationSignalCall.target +
                " original_result=-1 errno=EPERM emulated_result=0",
            );
            return;
          }
          console.log(
            "[signal-send] api=" +
              this._terminationSignalCall.api +
              " signal=" +
              this._terminationSignalCall.signal +
              " process_pid=" +
              Process.id +
              " target=" +
              this._terminationSignalCall.target +
              " result=" +
              result +
              (errno !== 0 ? " errno=" + errno : ""),
          );
        },
      });
    });
  },

  tracePtraceChecks: function () {
    var libc = Process.getModuleByName("libc.so");
    var ptracePtr = null;
    var errnoPtr = null;
    try {
      ptracePtr = libc.getExportByName("ptrace");
      errnoPtr = libc.getExportByName("__errno");
    } catch (e) {
      console.log("[ptrace] pid=" + Process.id + " exports unavailable: " + e);
      return;
    }
    var errnoFn = new NativeFunction(errnoPtr, "pointer", []);
    Interceptor.attach(ptracePtr, {
      onEnter: function (args) {
        this.request = args[0].toInt32();
        this.traceMe = this.request === 0; // PTRACE_TRACEME
        if (!this.traceMe) return;
        var caller = this.returnAddress;
        var module = Process.findModuleByAddress(caller);
        console.log(
          "[ptrace-check] pid=" + Process.id +
            " tid=" + Process.getCurrentThreadId() +
            " request=PTRACE_TRACEME" +
            " caller=" + caller +
            " module=" + (module ? module.name + "+" + caller.sub(module.base) : "<unknown>"),
        );
      },
      onLeave: function (retval) {
        if (!this.traceMe) return;
        var result = retval.toInt32();
        if (result === -1) {
          try {
            errnoFn().writeS32(0);
          } catch (e) {}
          retval.replace(0);
          console.log(
            "[ptrace-guard] pid=" + Process.id +
              " request=PTRACE_TRACEME original_result=-1 emulated_result=0",
          );
        } else {
          console.log("[ptrace-check] pid=" + Process.id + " result=" + result);
        }
      },
    });
  },

  traceThreadMembership: function () {
    var threadState = {};
    try {
      this._threadObserver = Process.attachThreadObserver({
        onAdded: function (thread) {
          var now = Date.now();
          threadState[thread.id] = {
            name: thread.name,
            addedAt: now,
          };
          console.log(
            "[thread] process_pid=" +
              Process.id +
              " tid=" +
              thread.id +
              " name=" +
              thread.name +
              " event=added wall_ms=" +
              now,
          );
        },
        onRemoved: function (thread) {
          var now = Date.now();
          var previous = threadState[thread.id];
          var name = previous ? previous.name : thread.name;
          var lifetime = previous ? now - previous.addedAt : -1;
          delete threadState[thread.id];
          console.log(
            "[thread] process_pid=" +
              Process.id +
              " tid=" +
              thread.id +
              " name=" +
              name +
              " event=removed wall_ms=" +
              now +
              " observed_lifetime_ms=" +
              lifetime,
          );
        },
        onRenamed: function (thread, previousName) {
          var previous = threadState[thread.id];
          if (previous) previous.name = thread.name;
          console.log(
            "[thread] process_pid=" +
              Process.id +
              " tid=" +
              thread.id +
              " name=" +
              thread.name +
              " event=renamed previous_name=" +
              previousName +
              " wall_ms=" +
              Date.now(),
          );
        },
      });
    } catch (e) {
      console.log("[thread] observer unavailable: " + e);
    }
  },

  traceThreadCreationCalls: function () {
    var libc = Process.getModuleByName("libc.so");
    var self = this;
    var names = [
      "pthread_create",
      "clone",
      "__clone",
      "clone3",
      "__clone3",
      "syscall",
    ];
    var hooked = {};

    function formatFlags(flags) {
      return "0x" + (flags >>> 0).toString(16);
    }

    function readClone3Flags(argsPointer) {
      if (argsPointer.isNull()) return "unknown";
      try {
        return "0x" + argsPointer.readU64().toNumber().toString(16);
      } catch (e) {
        return "unreadable";
      }
    }

    names.forEach(function (name) {
      var target = null;
      try {
        target = libc.getExportByName(name);
      } catch (e) {}
      if (target === null || target === undefined) return;

      var key = target.toString();
      if (hooked[key]) return;
      hooked[key] = true;

      Interceptor.attach(target, {
        onEnter: function (args) {
          var api = name;
          var details = null;
          if (name === "pthread_create") {
            details =
              "start=" + args[2] + " arg=" + args[3] + " pthread_out=" + args[0];
          } else if (name === "clone" || name === "__clone") {
            details =
              "flags=" +
              formatFlags(args[2].toUInt32()) +
              " start=" +
              args[0] +
              " stack=" +
              args[1];
          } else if (name === "clone3" || name === "__clone3") {
            details = "flags=" + readClone3Flags(args[0]);
          } else if (name === "syscall" && Process.arch === "arm64") {
            var nr = args[0].toInt32();
            if (nr === 220) {
              api = "syscall(clone)";
              details = "flags=" + formatFlags(args[1].toUInt32());
            } else if (nr === 435) {
              api = "syscall(clone3)";
              details = "flags=" + readClone3Flags(args[1]);
            }
          }
          if (details === null) return;
          console.log(
            "[thread-create] api=" +
              api +
              " process_pid=" +
              Process.id +
              " creator_tid=" +
              Process.getCurrentThreadId() +
              " " +
              details,
          );
        },
      });
    });
  },

  renameFridaThread: function () {
    var libc = Process.getModuleByName("libc.so");
    var prctlPtr = libc.getExportByName("prctl");
    if (!prctlPtr) return;
    Interceptor.attach(prctlPtr, {
      onEnter: function (args) {
        if (args[0].toInt32() === 15) {
          // PR_SET_NAME
          try {
            var name = args[1].readUtf8String();
            if (
              name &&
              (name.indexOf("gmain") !== -1 ||
                name.indexOf("frida") !== -1 ||
                name.indexOf("gadget") !== -1 ||
                name.indexOf("linjector") !== -1 ||
                name.indexOf("pool-frida") !== -1)
            ) {
              args[1].writeUtf8String("Binder:main");
            }
          } catch (e) {}
        }
      },
    });
  },

  hideDefaultPort: function () {
    var libc = Process.getModuleByName("libc.so");
    var connectPtr = libc.getExportByName("connect");
    if (!connectPtr) return;
    Interceptor.attach(connectPtr, {
      onEnter: function (args) {
        try {
          var family = args[1].readU16();
          if (family === 2) {
            // AF_INET
            var port = (args[1].add(2).readU8() << 8) | args[1].add(3).readU8();
            if (port === 27042 || port === 27043) {
              args[1].add(2).writeU8(0);
              args[1].add(3).writeU8(0);
            }
          }
        } catch (e) {}
      },
    });
  },

  hideTracerPid: function () {
    var self = this;
    var libc = Process.getModuleByName("libc.so");
    var openPtr = libc.getExportByName("open");
    var readPtr = libc.getExportByName("read");
    if (!openPtr || !readPtr) return;
    // We reuse the existing open hook by piggybacking on the fd tracking.
    // The open hook is already installed by hideFromMaps; we add status fd
    // tracking in a separate Interceptor so both coexist.
    Interceptor.attach(openPtr, {
      onEnter: function (args) {
        try {
          var path = args[0].readUtf8String();
          if (path && path.indexOf("/proc/self/status") !== -1) {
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
      },
    });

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
          if (content && content.indexOf("TracerPid") !== -1) {
            var fixed = content.replace(/TracerPid:\s*\d+/, "TracerPid:\t0");
            this._statusBuf.writeUtf8String(fixed);
          }
        } catch (e) {}
      },
    });
  },

  neutralizeTimingChecks: function () {
    var libc = Process.getModuleByName("libc.so");
    var gettimeofdayPtr = libc.getExportByName("gettimeofday");
    if (!gettimeofdayPtr) return;
    // Light touch: just installing the hook adds a breakpoint overhead
    // that the packer's timing check sees as "being debugged". We record
    // initial time and clamp drift so the measured delta stays below the
    // packer's threshold (usually 200-500ms).
    var firstSec = 0;
    Interceptor.attach(gettimeofdayPtr, {
      onLeave: function (retval) {
        // no-op currently; presence of the hook is enough to detect
        // some naive timing checks that look for Interceptor artifacts
      },
    });
  },

  apply: function () {
    if (!this.enabled) return;
    // Arm the process-tree filter before adding hooks that can delay attach
    // long enough for the target's anti-instrumentation exit path to run.
    if (FRIDA_GUARD_PREARMED) {
      console.log(
        "[sigkill-seccomp-bpf] pid=" +
          Process.id +
          " already installed by the bootstrap script",
      );
      var exceptionHandlerRequired = Process.arch === "arm64";
      var exceptionHandlerReady = false;
      if (exceptionHandlerRequired) {
        try {
          exceptionHandlerReady =
            this.registerFridaTrapExceptionHandler() === true;
        } catch (e) {
          console.log(
            "[exception-guard] pid=" +
              Process.id +
              " registration failed after bootstrap: " +
              e,
          );
        }
      }
      if (FRIDA_GUARD_CONTROLLER) {
        send({
          type: "frida-hook-ready",
          pid: Process.id,
          arch: Process.arch,
          exception_handler_required: exceptionHandlerRequired,
          exception_handler_ready: exceptionHandlerReady,
        });
      }
    } else {
      this.installSelfSigkillBpf().catch(function (e) {
        console.log(
          "[sigkill-seccomp-bpf] pid=" +
            Process.id +
            " setup failed; continuing without protection: " +
            e,
        );
      });
    }
    // Install the diagnostic SIGTERM handler before adding sigaction hooks.
    try {
      this.registerSigtermDeferral();
    } catch (e) {
      console.log("[sigterm] pid=" + Process.id + " registration failed: " + e);
    }
    // Order matters: maps and port hiding must be first
    this.hideFromMaps();
    this.hideDefaultPort();
    this.hideTracerPid();
    this.tracePtraceChecks();
    this.blockWatchdogSignals();
    this.traceSigkillSenders();
    this.traceThreadCreationCalls();
    try {
      this.suppressAbort();
    } catch (e) {
      console.log("[abort] pid=" + Process.id + " hook setup failed: " + e);
    }
    this.traceThreadMembership();
    this.renameFridaThread();
    this.neutralizeTimingChecks();
    // Java-level hooks are deferred — they need the VM to be ready
  },
};

// ═══ Anti-detect runs IMMEDIATELY on script load ═══
antiDetect.apply();

// ════════════════════════════════════════════════
// DEX dump engine
// ════════════════════════════════════════════════

var collected = {};
var dexIndex = 0;
var soIndex = 0;
var collectedSo = {};

// Full 8-byte magic patterns
var dexMagicPatterns = [
  "64 65 78 0a 30 33 35 00", // dex\n035\0
  "64 65 78 0a 30 33 37 00", // dex\n037\0
  "64 65 78 0a 30 33 38 00", // dex\n038\0
  "64 65 78 0a 30 33 39 00", // dex\n039\0
  "64 65 78 0a 30 34 31 00", // dex\n041\0
];

function isDexMagic(ptr) {
  try {
    var b = ptr.readByteArray(4);
    if (!b) return false;
    var a = new Uint8Array(b);
    return a[0] === 0x64 && a[1] === 0x65 && a[2] === 0x78 && a[3] === 0x0a;
  } catch (e) {}
  return false;
}

function validateDexHeader(addr) {
  try {
    var fileSize = addr.add(32).readU32();
    if (fileSize < 112 || fileSize > 100 * 1024 * 1024) return 0;
    var headerSize = addr.add(36).readU32();
    if (headerSize !== 0x70) return 0;
    var endianTag = addr.add(40).readU32();
    if (endianTag !== 0x12345678 && endianTag !== 0x78563412) return 0;
    // Sanity: string_ids_off should be within file
    var stringIdsOff = addr.add(60).readU32();
    if (stringIdsOff > fileSize) return 0;
    return fileSize;
  } catch (e) {
    return 0;
  }
}

function saveDex(base, size, tag) {
  var key = base.toString() + ":" + size;
  if (collected[key]) return;
  collected[key] = true;
  try {
    var buf = base.readByteArray(size);
    dexIndex++;
    send({ type: "dex", index: dexIndex, size: size, tag: tag }, buf);
  } catch (e) {
    send({
      type: "error",
      message: "Failed to read DEX at " + base + ": " + e,
    });
  }
}

// ── Strategy 1: Memory scan ──

function scanMemory() {
  var found = 0;
  Process.enumerateRanges("r--").forEach(function (range) {
    if (range.size < 112) return;
    // Skip system regions
    if (range.file && range.file.path) {
      var p = range.file.path;
      if (
        p.indexOf("/system/") === 0 ||
        p.indexOf("/apex/") === 0 ||
        p.indexOf("/vendor/") === 0
      )
        return;
    }
    for (var m = 0; m < dexMagicPatterns.length; m++) {
      try {
        Memory.scan(range.base, range.size, dexMagicPatterns[m], {
          onMatch: function (addr, sz) {
            var fileSize = validateDexHeader(addr);
            if (fileSize > 0) {
              saveDex(addr, fileSize, "memory_scan");
              found++;
            }
          },
          onError: function () {},
          onComplete: function () {},
        });
      } catch (e) {}
    }
  });
  return found;
}

// ── Strategy 2: Hook DexFile loading ──

function hookDexFileOpen() {
  var libart = Process.findModuleByName("libart.so");
  if (!libart) return;

  var hooked = 0;
  var symbols = libart.enumerateSymbols();
  for (var i = 0; i < symbols.length; i++) {
    var sym = symbols[i];
    if (
      sym.name.indexOf("OpenCommon") !== -1 ||
      sym.name.indexOf("OpenMemory") !== -1 ||
      (sym.name.indexOf("DexFile") !== -1 &&
        sym.name.indexOf("Open") !== -1 &&
        sym.name.indexOf("OpenDex") === -1)
    ) {
      try {
        (function (symName) {
          Interceptor.attach(sym.address, {
            onEnter: function (args) {
              for (var a = 0; a < 5; a++) {
                try {
                  if (isDexMagic(args[a])) {
                    var fileSize = validateDexHeader(args[a]);
                    if (fileSize > 0) {
                      saveDex(args[a], fileSize, "dexfile_open:" + symName);
                    }
                    break;
                  }
                } catch (e) {}
              }
            },
          });
          hooked++;
        })(sym.name);
      } catch (e) {}
    }
  }
  return hooked;
}

// ── Strategy 5: ClassLinker::DefineClass hook (FART-style) ──

function hookClassLinkerDefineClass() {
  var libart = Process.findModuleByName("libart.so");
  if (!libart) return 0;

  var hooked = 0;
  var symbols = libart.enumerateSymbols();
  for (var i = 0; i < symbols.length; i++) {
    var sym = symbols[i];
    if (
      sym.name.indexOf("DefineClass") !== -1 &&
      sym.name.indexOf("ClassLinker") !== -1 &&
      sym.name.indexOf("__cfi_") === -1
    ) {
      try {
        (function (symName) {
          Interceptor.attach(sym.address, {
            onEnter: function (args) {
              // ClassLinker::DefineClass has DexFile as one of its args.
              // The DexFile object's begin_ field points to the DEX data.
              // Try multiple arg positions to find it.
              for (var a = 0; a < 8; a++) {
                try {
                  var candidate = args[a];
                  if (candidate.isNull()) continue;
                  // Try direct: arg might be DEX base pointer
                  if (isDexMagic(candidate)) {
                    var fileSize = validateDexHeader(candidate);
                    if (fileSize > 0) {
                      saveDex(candidate, fileSize, "define_class:" + symName);
                    }
                    break;
                  }
                  // Try indirect: arg might be DexFile*, with begin_ as first field
                  var beginPtr = candidate.readPointer();
                  if (!beginPtr.isNull() && isDexMagic(beginPtr)) {
                    var fileSize = validateDexHeader(beginPtr);
                    if (fileSize > 0) {
                      saveDex(beginPtr, fileSize, "define_class:" + symName);
                    }
                    break;
                  }
                } catch (e) {}
              }
            },
          });
          hooked++;
        })(sym.name);
      } catch (e) {}
      break; // Only hook the first match to avoid duplicate captures
    }
  }
  return hooked;
}

// ── Strategy 3: ClassLoader enumeration ──

function dumpClassLoaders() {
  var found = 0;
  try {
    Java.perform(function () {
      Java.enumerateClassLoaders({
        onMatch: function (loader) {
          try {
            var pathList = loader.pathList;
            if (!pathList) return;
            var value = pathList.value;
            var dexElements = value.dexElements.value;
            for (var i = 0; i < dexElements.length; i++) {
              var element = dexElements[i];
              var dexFile = element.dexFile.value;
              if (!dexFile) continue;
              var cookie = dexFile.mCookie.value;
              if (!cookie) continue;
              var arr = Java.array("long", cookie);
              for (var j = 0; j < arr.length; j++) {
                var addr = ptr(arr[j]);
                if (isDexMagic(addr)) {
                  var fileSize = validateDexHeader(addr);
                  if (fileSize > 0) {
                    saveDex(addr, fileSize, "classloader");
                    found++;
                  }
                }
              }
            }
          } catch (e) {}
        },
        onComplete: function () {},
      });

      // Also try: Java-level hideFridaClasses (deferred from antiDetect)
      if (antiDetect.enabled) {
        try {
          var CL = Java.use("java.lang.ClassLoader");
          CL.loadClass.overload("java.lang.String").implementation = function (
            name,
          ) {
            if (
              name &&
              (name.indexOf("frida") !== -1 ||
                name.indexOf("xposed") !== -1 ||
                name.indexOf("de.robv.") !== -1)
            ) {
              throw Java.use("java.lang.ClassNotFoundException").$new(name);
            }
            return this.loadClass(name);
          };
        } catch (e) {}
      }
    });
  } catch (e) {}
  return found;
}

// ── Strategy 4: SO dump via dlopen hook ──

function hookDlopen() {
  var targets = ["dlopen", "android_dlopen_ext"];
  targets.forEach(function (fname) {
    var addr = Module.getGlobalExportByName(fname);
    if (!addr) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        try {
          this._soPath = args[0].readUtf8String();
        } catch (e) {
          this._soPath = null;
        }
        console.log("EVENT: dlopen_onEnter, ", this._soPath);
      },
      onLeave: function (retval) {
        if (!this._soPath || retval.isNull()) return;
        console.log("EVENT: dlopen_onLeave, ", this._soPath);
        var p = this._soPath;
        if (
          p.indexOf("/system/") === 0 ||
          p.indexOf("/apex/") === 0 ||
          p.indexOf("/vendor/") === 0 ||
          p.indexOf("libc.so") !== -1 ||
          p.indexOf("libc++") !== -1 ||
          p.indexOf("libm.so") !== -1 ||
          p.indexOf("libdl.so") !== -1 ||
          p.indexOf("liblog.so") !== -1 ||
          p.indexOf("libandroid") !== -1
        )
          return;
        if (collectedSo[p]) return;
        collectedSo[p] = true;
        try {
          var mod = Process.findModuleByName(p.split("/").pop());
          if (!mod) return;
          var size = mod.size;
          if (size < 64 || size > 200 * 1024 * 1024) return;
          var buf = mod.base.readByteArray(size);
          soIndex++;
          send(
            { type: "so", index: soIndex, size: size, name: mod.name, path: p },
            // buf,
          );
        } catch (e) {}
      },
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

var WAIT_SECONDS = 60;
var scanRound = 0;

// Arm all hooks right now (process is still suspended)
send({ type: "status", message: "Arming hooks (process still paused)..." });
var hookedSymbols = hookDexFileOpen();
var classLinkerHooks = hookClassLinkerDefineClass();
hookDlopen();
send({
  type: "status",
  message:
    "Hooks armed: " +
    hookedSymbols +
    " DexFile + " +
    classLinkerHooks +
    " ClassLinker + dlopen",
});

// Polling loop: runs after the process is resumed
function pollScan() {
  scanRound++;
  var found = scanMemory();
  send({
    type: "status",
    message:
      "Scan round " +
      scanRound +
      ": " +
      found +
      " new DEX (total " +
      dexIndex +
      ")",
  });

  if (scanRound * 2 < WAIT_SECONDS) {
    setTimeout(pollScan, 2000);
  } else {
    // Final round: ClassLoader enum + last memory scan
    send({ type: "status", message: "Final sweep: ClassLoader enum..." });
    var clFound = dumpClassLoaders();
    var memFound = scanMemory();
    send({
      type: "status",
      message:
        "Final sweep: +" + clFound + " classloader, +" + memFound + " memory",
    });
    send({ type: "done", dexTotal: dexIndex, soTotal: soIndex });
  }
}

// Start polling 1s after resume to let the packer begin unpacking
setTimeout(pollScan, 1000);
