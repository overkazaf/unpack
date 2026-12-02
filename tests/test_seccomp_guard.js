"use strict";

const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

const source = fs.readFileSync(
  require("node:path").join(__dirname, "../src/unpack/engines/frida_seccomp_guard.js"),
  "utf8",
);

function runForArch(arch) {
  const allocations = [];
  const messages = [];

  function memoryView(buffer, offset = 0) {
    return {
      add(amount) {
        return memoryView(buffer, offset + amount);
      },
      writeByteArray(value) {
        Buffer.from(value).copy(buffer, offset);
      },
      writeU8(value) {
        buffer.writeUInt8(value, offset);
      },
      writeU16(value) {
        buffer.writeUInt16LE(value, offset);
      },
      writeU32(value) {
        buffer.writeUInt32LE(value >>> 0, offset);
      },
      writePointer() {},
      readU16() {
        return buffer.readUInt16LE(offset);
      },
      readU32() {
        return buffer.readUInt32LE(offset);
      },
    };
  }

  const context = {
    Process: {
      arch,
      id: 321,
      pointerSize: arch === "arm" ? 4 : 8,
      getModuleByName() {
        return {
          getExportByName(name) {
            return name;
          },
        };
      },
      enumerateThreads() {
        return [{ id: 321 }];
      },
    },
    Memory: {
      alloc(size) {
        const buffer = Buffer.alloc(size);
        allocations.push(buffer);
        return memoryView(buffer);
      },
    },
    NativeFunction: function NativeFunction(name) {
      if (name === "prctl" || name === "syscall") return () => 0;
      if (name === "gettid") return () => 321;
      if (name === "__errno") return () => ({ readS32: () => 0 });
      throw new Error("unexpected native function: " + name);
    },
    send(message) {
      messages.push(message);
    },
    console: { log() {} },
  };
  context.globalThis = context;
  vm.runInNewContext(source, context, { filename: "frida_seccomp_guard.js" });

  assert.equal(messages.length, 1, arch + " must report bootstrap readiness");
  assert.equal(messages[0].type, "frida-seccomp-ready");
  assert.equal(messages[0].filter_result, 0);

  const filter = allocations[0];
  const instructionCount = filter.length / 8;
  assert.ok(instructionCount > 0, arch + " filter must be nonempty");
  const last = (instructionCount - 1) * 8;
  assert.equal(filter.readUInt16LE(last), 0x06, arch + " must end in BPF_RET");
  assert.equal(
    filter.readUInt32LE(last + 4),
    0x7fff0000,
    arch + " must default to SECCOMP_RET_ALLOW",
  );

  for (let index = 0; index < instructionCount; index++) {
    const offset = index * 8;
    if (filter.readUInt16LE(offset) !== 0x15) continue;
    const jt = filter.readUInt8(offset + 2);
    const jf = filter.readUInt8(offset + 3);
    assert.ok(index + 1 + jt < instructionCount, arch + " jt target is in range");
    assert.ok(index + 1 + jf < instructionCount, arch + " jf target is in range");
  }
}

for (const arch of ["arm64", "arm", "x64"]) {
  runForArch(arch);
}

console.log("seccomp guard BPF layout passed for arm64, arm, and x64");
