"use strict";

// Minimal first-stage agent. Load this before the larger extraction hook so
// SIGKILL protection is active before Frida parses and initializes that file.
var libc = Process.getModuleByName("libc.so");
var seccompSyscallNr =
  Process.arch === "arm64"
    ? 277
    : Process.arch === "arm"
      ? 383
      : Process.arch === "x64"
        ? 317
        : -1;
var auditArch =
  Process.arch === "arm64"
    ? 0xc00000b7
    : Process.arch === "arm"
      ? 0x40000028
      : Process.arch === "x64"
        ? 0xc000003e
        : 0;
var layouts =
  Process.arch === "arm64"
    ? [
        { nr: 129, signal: 1, name: "kill" },
        { nr: 130, signal: 1, name: "tkill" },
        { nr: 131, signal: 2, name: "tgkill" },
        { nr: 138, signal: 1, name: "rt_sigqueueinfo" },
        { nr: 240, signal: 2, name: "rt_tgsigqueueinfo" },
        { nr: 424, signal: 1, name: "pidfd_send_signal" },
      ]
    : Process.arch === "arm"
      ? [
          { nr: 37, signal: 1, name: "kill" },
          { nr: 238, signal: 1, name: "tkill" },
          { nr: 268, signal: 2, name: "tgkill" },
          { nr: 178, signal: 1, name: "rt_sigqueueinfo" },
          { nr: 363, signal: 2, name: "rt_tgsigqueueinfo" },
          { nr: 424, signal: 1, name: "pidfd_send_signal" },
        ]
      : Process.arch === "x64"
        ? [
            { nr: 62, signal: 1, name: "kill" },
            { nr: 200, signal: 1, name: "tkill" },
            { nr: 234, signal: 2, name: "tgkill" },
            { nr: 129, signal: 1, name: "rt_sigqueueinfo" },
            { nr: 297, signal: 2, name: "rt_tgsigqueueinfo" },
            { nr: 424, signal: 1, name: "pidfd_send_signal" },
          ]
        : null;

if (!layouts || seccompSyscallNr < 0 || auditArch === 0) {
  send({
    type: "frida-seccomp-ready",
    pid: Process.id,
    total_threads: 0,
    protected_threads: 0,
    failed_threads: 1,
    error: "unsupported ABI " + Process.arch,
  });
} else {
  var filterActions = {
    allow: 0x7fff0000,
    errnoSuccess: 0x00050000,
  };
  var instructions = [
    { code: 0x20, jt: 0, jf: 0, k: 4 },
    { code: 0x15, jt: 1, jf: 0, k: auditArch },
    { code: 0x06, jt: 0, jf: 0, k: filterActions.allow },
    { code: 0x20, jt: 0, jf: 0, k: 0 },
  ];

  layouts.forEach(function (layout) {
    var blockStart = instructions.length;
    instructions.push({ code: 0x15, jt: 0, jf: 4, k: layout.nr });
    instructions.push({
      code: 0x20,
      jt: 0,
      jf: 0,
      k: 16 + layout.signal * 8,
    });
    instructions.push({ code: 0x15, jt: 1, jf: 0, k: 9 });
    instructions.push({ code: 0x15, jt: 0, jf: 1, k: 6 });
    instructions.push({ code: 0x06, jt: 0, jf: 0, k: filterActions.errnoSuccess });
    if (instructions.length - blockStart > 255) {
      throw new Error("seccomp BPF jump block exceeds the classic limit");
    }
  });

  if (Process.arch === "arm64") {
    // Preserve the installed Frida SIGSEGV action when the target resets it
    // before its final self-queued fault.
    instructions.push({ code: 0x15, jt: 0, jf: 5, k: 134 });
    instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 });
    instructions.push({ code: 0x15, jt: 0, jf: 3, k: 11 });
    instructions.push({ code: 0x20, jt: 0, jf: 0, k: 24 });
    instructions.push({ code: 0x15, jt: 1, jf: 0, k: 0 });
    instructions.push({ code: 0x06, jt: 0, jf: 0, k: filterActions.errnoSuccess });

    // Suppress the observed exit_group(1/127) fallback after the blocked
    // signal while allowing other exit statuses through.
    instructions.push({ code: 0x15, jt: 0, jf: 5, k: 94 });
    instructions.push({ code: 0x20, jt: 0, jf: 0, k: 16 });
    instructions.push({ code: 0x15, jt: 2, jf: 0, k: 1 });
    instructions.push({ code: 0x15, jt: 1, jf: 0, k: 127 });
    instructions.push({ code: 0x06, jt: 0, jf: 0, k: filterActions.allow });
    instructions.push({ code: 0x06, jt: 0, jf: 0, k: filterActions.errnoSuccess });
  }

  // Every architecture needs a terminal default action. On arm64 the
  // conditional signal and exit_group checks above also target this RET.
  instructions.push({ code: 0x06, jt: 0, jf: 0, k: filterActions.allow });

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

  // Keep both structures rooted for the lifetime of this script. The kernel
  // copies the program during seccomp(), but the pointers remain useful for
  // diagnostics and compatibility with older vendor kernels.
  globalThis.__fridaSeccompFilter = filter;
  globalThis.__fridaSeccompProgram = program;

  var prctlNative = new NativeFunction(
    libc.getExportByName("prctl"),
    "int",
    ["int", "ulong", "ulong", "ulong", "ulong"],
  );
  var syscallNative = new NativeFunction(
    libc.getExportByName("syscall"),
    "int",
    ["long", "long", "long", "pointer"],
  );
  var gettidNative = new NativeFunction(libc.getExportByName("gettid"), "int", []);
  var getErrnoNative = new NativeFunction(
    libc.getExportByName("__errno"),
    "pointer",
    [],
  );
  var noNewPrivsResult = prctlNative(38, 1, 0, 0, 0);
  var filterResult = noNewPrivsResult;
  if (noNewPrivsResult === 0) {
    filterResult = syscallNative(seccompSyscallNr, 1, 1, program);
  }
  var filterErrno = filterResult === 0 ? 0 : getErrnoNative().readS32();

  var totalThreads = 0;
  try {
    totalThreads = Process.enumerateThreads().length;
  } catch (e) {}
  var installed = filterResult === 0 ? totalThreads : 0;
  var failed = filterResult === 0 ? 0 : totalThreads;
  console.log(
    "[seccomp-bootstrap] pid=" +
      Process.id +
      " tid=" +
      gettidNative() +
      " result=" +
      filterResult +
      " no_new_privs_result=" +
      noNewPrivsResult +
      " errno=" +
      filterErrno +
      " protected_threads=" +
      installed +
      " failed_threads=" +
      failed +
      " instructions=" +
      instructions.length,
  );
  send({
    type: "frida-seccomp-ready",
    pid: Process.id,
    total_threads: totalThreads,
    protected_threads: installed,
    failed_threads: failed,
    filter_result: filterResult,
    filter_errno: filterErrno,
    no_new_privs_result: noNewPrivsResult,
  });
}
