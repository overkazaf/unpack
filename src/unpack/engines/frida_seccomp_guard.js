"use strict";

// Minimal Stage-1 Frida bootstrap agent.
// Installs a classic seccomp-BPF filter with SECCOMP_FILTER_FLAG_TSYNC before
// any heavy Stage-2 extraction hooks are parsed or loaded, ensuring:
//   1. Every thread in the target thread group is atomically covered (TSYNC),
//      and later child threads/processes inherit the filter across clone/fork.
//   2. Self/sibling fatal signal syscalls (SIGKILL=9, SIGABRT=6) issued by
//      protected package processes — including raw inline SVC instructions —
//      are suppressed in-kernel with SECCOMP_RET_ERRNO(0) while external
//      SIGKILL sources (ActivityManager, lmkd/OOM, adb) remain unaffected.
//   3. Attempts to reset Frida's SIGSEGV handler via rt_sigaction/sigaction
//      and fallback exit_group(1|127) self-terminations are neutralized.

var FILTER_ACTIONS = {
  ALLOW: 0x7fff0000,
  ERRNO_SUCCESS: 0x00050000, // SECCOMP_RET_ERRNO | 0
};

var ARCH_SPECS = {
  arm64: {
    seccompNr: 277,
    auditArch: 0xc00000b7, // AUDIT_ARCH_AARCH64
    signalSyscalls: [
      { nr: 129, signalArg: 1, name: "kill" },
      { nr: 130, signalArg: 1, name: "tkill" },
      { nr: 131, signalArg: 2, name: "tgkill" },
      { nr: 138, signalArg: 1, name: "rt_sigqueueinfo" },
      { nr: 240, signalArg: 2, name: "rt_tgsigqueueinfo" },
      { nr: 424, signalArg: 1, name: "pidfd_send_signal" },
    ],
    sigactionSyscalls: [134], // rt_sigaction
    exitGroupNr: 94,
  },
  arm: {
    seccompNr: 383,
    auditArch: 0x40000028, // AUDIT_ARCH_ARM
    signalSyscalls: [
      { nr: 37, signalArg: 1, name: "kill" },
      { nr: 238, signalArg: 1, name: "tkill" },
      { nr: 268, signalArg: 2, name: "tgkill" },
      { nr: 178, signalArg: 1, name: "rt_sigqueueinfo" },
      { nr: 363, signalArg: 2, name: "rt_tgsigqueueinfo" },
      { nr: 424, signalArg: 1, name: "pidfd_send_signal" },
    ],
    sigactionSyscalls: [174, 67], // rt_sigaction, sigaction
    exitGroupNr: 248,
  },
  x64: {
    seccompNr: 317,
    auditArch: 0xc000003e, // AUDIT_ARCH_X86_64
    signalSyscalls: [
      { nr: 62, signalArg: 1, name: "kill" },
      { nr: 200, signalArg: 1, name: "tkill" },
      { nr: 234, signalArg: 2, name: "tgkill" },
      { nr: 129, signalArg: 1, name: "rt_sigqueueinfo" },
      { nr: 297, signalArg: 2, name: "rt_tgsigqueueinfo" },
      { nr: 424, signalArg: 1, name: "pidfd_send_signal" },
    ],
    sigactionSyscalls: [13], // rt_sigaction
    exitGroupNr: 231,
  },
  ia32: {
    seccompNr: 354,
    auditArch: 0x40000003, // AUDIT_ARCH_I386
    signalSyscalls: [
      { nr: 37, signalArg: 1, name: "kill" },
      { nr: 238, signalArg: 1, name: "tkill" },
      { nr: 270, signalArg: 2, name: "tgkill" },
      { nr: 178, signalArg: 1, name: "rt_sigqueueinfo" },
      { nr: 335, signalArg: 2, name: "rt_tgsigqueueinfo" },
      { nr: 424, signalArg: 1, name: "pidfd_send_signal" },
    ],
    sigactionSyscalls: [174, 67], // rt_sigaction, sigaction
    exitGroupNr: 252,
  },
};

function buildSeccompPlan(arch) {
  var spec = ARCH_SPECS[arch];
  if (!spec) {
    return null;
  }

  var insns = [
    // [0] Load seccomp_data.arch (offset 4)
    { code: 0x20, jt: 0, jf: 0, k: 4 },
    // [1] Verify ABI matches; allow foreign ABI syscalls untouched
    { code: 0x15, jt: 1, jf: 0, k: spec.auditArch },
    // [2] Foreign ABI -> ALLOW
    { code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ALLOW },
    // [3] Load seccomp_data.nr (offset 0). Every rule block below keeps `nr`
    //     in accumulator A along its non-matching (jf) branch.
    { code: 0x20, jt: 0, jf: 0, k: 0 },
  ];

  // 1. Fatal signal sender syscalls (SIGKILL=9, SIGABRT=6)
  for (var i = 0; i < spec.signalSyscalls.length; i++) {
    var sc = spec.signalSyscalls[i];
    var blockStart = insns.length;
    insns.push({ code: 0x15, jt: 0, jf: 5, k: sc.nr });
    insns.push({ code: 0x20, jt: 0, jf: 0, k: 16 + sc.signalArg * 8 });
    insns.push({ code: 0x15, jt: 2, jf: 0, k: 9 }); // SIGKILL
    insns.push({ code: 0x15, jt: 1, jf: 0, k: 6 }); // SIGABRT
    insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ALLOW });
    insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ERRNO_SUCCESS });
    if (insns.length - blockStart > 255) {
      throw new Error("seccomp signal BPF block exceeds 8-bit jump limit");
    }
  }

  // 2. Preserve Frida's SIGSEGV(11) handler when target passes non-NULL `act`
  //    to rt_sigaction/sigaction, while allowing NULL `act` queries.
  for (var s = 0; s < spec.sigactionSyscalls.length; s++) {
    var sigactNr = spec.sigactionSyscalls[s];
    insns.push({ code: 0x15, jt: 0, jf: 8, k: sigactNr });
    insns.push({ code: 0x20, jt: 0, jf: 0, k: 16 }); // args[0] = signum
    insns.push({ code: 0x15, jt: 0, jf: 4, k: 11 }); // SIGSEGV == 11
    insns.push({ code: 0x20, jt: 0, jf: 0, k: 24 }); // low32(args[1] = act)
    insns.push({ code: 0x15, jt: 0, jf: 3, k: 0 });
    insns.push({ code: 0x20, jt: 0, jf: 0, k: 28 }); // high32(args[1] = act)
    insns.push({ code: 0x15, jt: 0, jf: 1, k: 0 });
    insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ALLOW });
    insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ERRNO_SUCCESS });
  }

  // 3. Suppress observed packer exit_group(1 | 127) fallback after blocked kill
  insns.push({ code: 0x15, jt: 0, jf: 5, k: spec.exitGroupNr });
  insns.push({ code: 0x20, jt: 0, jf: 0, k: 16 }); // args[0] = status
  insns.push({ code: 0x15, jt: 2, jf: 0, k: 1 });
  insns.push({ code: 0x15, jt: 1, jf: 0, k: 127 });
  insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ALLOW });
  insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ERRNO_SUCCESS });

  // 4. Default allow for all other syscalls
  insns.push({ code: 0x06, jt: 0, jf: 0, k: FILTER_ACTIONS.ALLOW });

  return {
    arch: arch,
    seccompNr: spec.seccompNr,
    auditArch: spec.auditArch,
    instructions: insns,
  };
}

function installFridaSeccompGuard() {
  var plan = buildSeccompPlan(Process.arch);
  if (!plan) {
    send({
      type: "frida-seccomp-ready",
      pid: Process.id,
      arch: Process.arch,
      total_threads: 0,
      protected_threads: 0,
      failed_threads: 1,
      filter_result: -1,
      filter_errno: 95,
      no_new_privs_result: -1,
      error: "unsupported ABI " + Process.arch,
    });
    return;
  }

  var libc = Process.getModuleByName("libc.so");
  var insns = plan.instructions;
  var filterBytes = insns.length * 8;
  var filter = Memory.alloc(filterBytes);
  filter.writeByteArray(new Uint8Array(filterBytes));
  for (var i = 0; i < insns.length; i++) {
    var ins = insns[i];
    var slot = filter.add(i * 8);
    slot.writeU16(ins.code);
    slot.add(2).writeU8(ins.jt);
    slot.add(3).writeU8(ins.jf);
    slot.add(4).writeU32(ins.k);
  }

  var program = Memory.alloc(16);
  program.writeByteArray(new Uint8Array(16));
  program.writeU16(insns.length);
  program.add(Process.pointerSize === 8 ? 8 : 4).writePointer(filter);

  // Keep allocations rooted for session lifetime
  globalThis.__fridaSeccompFilter = filter;
  globalThis.__fridaSeccompProgram = program;

  var prctlNative = new NativeFunction(
    libc.getExportByName("prctl"),
    "int",
    ["int", "ulong", "ulong", "ulong", "ulong"]
  );
  var syscallNative = new NativeFunction(
    libc.getExportByName("syscall"),
    "long",
    ["long", "ulong", "ulong", "pointer"]
  );
  var gettidNative = new NativeFunction(libc.getExportByName("gettid"), "int", []);
  var errnoExport = libc.findExportByName("__errno") || libc.findExportByName("__errno_location");
  var getErrnoNative = errnoExport
    ? new NativeFunction(errnoExport, "pointer", [])
    : null;

  var preThreads = 1;
  try {
    preThreads = Math.max(1, Process.enumerateThreads().length);
  } catch (e) {}

  // PR_SET_NO_NEW_PRIVS = 38
  var noNewPrivsResult = prctlNative(38, 1, 0, 0, 0);
  var filterResult = -1;
  var filterErrno = 0;
  var tsyncAttempts = 0;
  if (noNewPrivsResult === 0) {
    // SECCOMP_SET_MODE_FILTER = 1, SECCOMP_FILTER_FLAG_TSYNC = 1
    // Returns 0 iff ALL threads in the thread group synchronized;
    // returns >0 (failing TID) if a sibling thread could not sync, or -1 on error.
    // Retry up to 3 times on transient sibling-thread race (>0) or EINTR (errno=4).
    for (var attempt = 0; attempt < 3; attempt++) {
      tsyncAttempts++;
      var rawRes = syscallNative(plan.seccompNr, 1, 1, program);
      filterResult = typeof rawRes === "number" ? rawRes : rawRes.toNumber();
      filterErrno =
        filterResult === 0 || !getErrnoNative ? 0 : getErrnoNative().readS32();
      if (filterResult === 0) {
        break;
      }
      if (filterResult < 0 && filterErrno !== 4) {
        break;
      }
    }
  } else if (getErrnoNative) {
    filterErrno = getErrnoNative().readS32();
  }

  var postThreads = preThreads;
  try {
    postThreads = Math.max(1, Process.enumerateThreads().length);
  } catch (e) {}

  var totalThreads = Math.max(preThreads, postThreads);
  var allSynced = noNewPrivsResult === 0 && filterResult === 0;
  var protectedThreads = allSynced ? totalThreads : 0;
  var failedThreads = allSynced ? 0 : Math.max(1, totalThreads);

  send({
    type: "frida-seccomp-ready",
    pid: Process.id,
    tid: gettidNative(),
    arch: Process.arch,
    total_threads: totalThreads,
    protected_threads: protectedThreads,
    failed_threads: failedThreads,
    filter_result: filterResult,
    filter_errno: filterErrno,
    no_new_privs_result: noNewPrivsResult,
    instruction_count: insns.length,
    tsync_attempts: tsyncAttempts,
  });
}

if (typeof Process !== "undefined" && typeof Memory !== "undefined" && typeof send === "function") {
  installFridaSeccompGuard();
}

if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    FILTER_ACTIONS: FILTER_ACTIONS,
    ARCH_SPECS: ARCH_SPECS,
    buildSeccompPlan: buildSeccompPlan,
  };
}
