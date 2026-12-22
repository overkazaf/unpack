"""VMP (virtualize-protect) stub, JNI bridge & control-flow flattening detector.

Detects:
1. Classic 3-code-unit bare VMP dispatcher stubs (``35c`` and ``3rc`` ``invoke-*``).
2. Parameterized JNI VMP bridge stubs (``const* <method_id>`` + optional argument
   array marshaling + ``invoke-*`` into an app-private ``ACC_NATIVE`` dispatcher
   method + ``move-result*`` / ``return-*``), while avoiding false positives on
   ordinary 1-to-1 JNI wrappers.
3. JNI ``RegisterNatives`` candidate classes (classes pairing ``ACC_NATIVE``
   declarations with ``<clinit>`` ``System.loadLibrary``/``System.load``).
4. Dalvik bytecode control-flow flattening (CFF) suspects (large switch-table
   state-machine dispatchers inside back-edge loops).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from unpack.analysis.disasm import FULL_FORMAT_SIZES, FULL_OPCODE_TABLE
from unpack.logging_config import get_logger
from unpack.repair.dex_parser import CodeItem, DexFile

log = get_logger(__name__)

# Dalvik 35c & 3rc invoke opcodes (method_idx always sits at code unit 1 = byte offset +2)
INVOKE_VIRTUAL = 0x6E
INVOKE_SUPER = 0x6F
INVOKE_DIRECT = 0x70
INVOKE_STATIC = 0x71
INVOKE_INTERFACE = 0x72
INVOKE_VIRTUAL_RANGE = 0x74
INVOKE_SUPER_RANGE = 0x75
INVOKE_DIRECT_RANGE = 0x76
INVOKE_STATIC_RANGE = 0x77
INVOKE_INTERFACE_RANGE = 0x78
INVOKE_OPCODES = frozenset(
    {
        INVOKE_VIRTUAL,
        INVOKE_SUPER,
        INVOKE_DIRECT,
        INVOKE_STATIC,
        INVOKE_INTERFACE,
        INVOKE_VIRTUAL_RANGE,
        INVOKE_SUPER_RANGE,
        INVOKE_DIRECT_RANGE,
        INVOKE_STATIC_RANGE,
        INVOKE_INTERFACE_RANGE,
    }
)

# Dalvik return opcodes: return-void, return, return-wide, return-object.
RETURN_OPCODES = frozenset({0x0E, 0x0F, 0x10, 0x11})

NOP_OPCODE = 0x00

# Opcodes permitted inside a parameterized JNI VMP bridge shim:
# moves, move-result*, const*, check-cast, new-array, filled-new-array*, aput*
_CONST_OPCODES = frozenset({0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19})
_SHIM_MARSHAL_OPCODES = (
    _CONST_OPCODES
    | RETURN_OPCODES
    | {NOP_OPCODE, 0x1F, 0x23, 0x24, 0x25}
    | frozenset(range(0x01, 0x0E))
    | frozenset(range(0x4B, 0x52))
)


class MethodClassification(str, Enum):
    """Classification bucket for a single DEX method body."""

    NORMAL = "normal"
    NOP = "nop"
    VMP_STUB = "vmp_stub"


@dataclass
class VmpReport:
    """Aggregate result of classifying every method in one or more DEX files."""

    total_methods: int = 0
    normal_count: int = 0
    nop_count: int = 0
    vmp_count: int = 0
    vmp_methods: list[dict[str, Any]] = field(default_factory=list)
    call_graph: list[dict[str, Any]] = field(default_factory=list)
    native_method_count: int = 0
    jni_bridge_classes: list[str] = field(default_factory=list)
    cff_suspects: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Backward-compatible 6-key serialization."""
        return {
            "total_methods": self.total_methods,
            "normal_count": self.normal_count,
            "nop_count": self.nop_count,
            "vmp_count": self.vmp_count,
            "vmp_methods": self.vmp_methods,
            "call_graph": self.call_graph,
        }

    @property
    def vmp_ratio(self) -> float:
        return (self.vmp_count / self.total_methods) if self.total_methods > 0 else 0.0

    @property
    def nop_ratio(self) -> float:
        return (self.nop_count / self.total_methods) if self.total_methods > 0 else 0.0

    @property
    def dispatchers(self) -> list[dict[str, Any]]:
        """Group VMP stubs by shared native/Java dispatcher target."""
        counts: dict[str, int] = {}
        for m in self.vmp_methods:
            target = m.get("target") or "(unresolved)"
            counts[target] = counts.get(target, 0) + 1
        return [
            {"dispatcher": target, "stub_count": count}
            for target, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))
        ]

    @property
    def class_density(self) -> list[dict[str, Any]]:
        """Top classes ranked by number of VMP-stubbed methods."""
        counts: dict[str, int] = {}
        for m in self.vmp_methods:
            cls = m.get("class_name") or "(unknown)"
            counts[cls] = counts.get(cls, 0) + 1
        return [
            {"class_name": cls, "vmp_count": count}
            for cls, count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:50]
        ]

    @property
    def risk_score(self) -> int:
        if self.total_methods == 0 and self.native_method_count == 0:
            return 0
        score = int(min(100, self.vmp_ratio * 120 + self.nop_ratio * 60))
        if self.vmp_count >= 10:
            score = max(score, 65)
        elif self.vmp_count > 0:
            score = max(score, 30)
        if self.cff_suspects:
            score = min(100, score + min(15, len(self.cff_suspects) * 5))
        return min(100, score)

    @property
    def verdict(self) -> str:
        if self.vmp_count == 0 and self.nop_count == 0:
            return "clean"
        if self.vmp_count >= 10 or (self.vmp_count >= 3 and self.vmp_ratio >= 0.05):
            return "heavy_vmp"
        if self.vmp_count > 0:
            return "partial_vmp"
        return "function_extracted"

    def to_detailed_dict(self) -> dict[str, Any]:
        """Extended report with dispatcher clustering, JNI bridges, CFF, risk score & verdict."""
        d = self.to_dict()
        d["vmp_ratio"] = round(self.vmp_ratio, 4)
        d["nop_ratio"] = round(self.nop_ratio, 4)
        d["dispatchers"] = self.dispatchers
        d["class_density"] = self.class_density
        d["native_method_count"] = self.native_method_count
        d["jni_bridge_classes"] = self.jni_bridge_classes
        d["cff_suspects"] = self.cff_suspects
        d["risk_score"] = self.risk_score
        d["verdict"] = self.verdict
        return d


class VmpDetector:
    """Classifies DEX method bodies as normal / NOP / VMP dispatcher stub."""

    MAX_VMP_STUB_UNITS = 3
    MAX_NATIVE_BRIDGE_STUB_UNITS = 16
    MAX_NON_TRIVIAL_OPS = 2
    FRAMEWORK_PREFIXES = ("java.", "android.", "kotlin.", "androidx.", "dalvik.")

    def classify_insns(
        self,
        insns: bytes,
        insns_size: int,
        method_name: str | None = None,
        invoke_target_class: str | None = None,
        *,
        invoke_target_is_native: bool = False,
        native_fan_in: int = 0,
    ) -> MethodClassification:
        """Classify a raw instruction stream."""
        if method_name in ("<init>", "<clinit>"):
            return MethodClassification.NORMAL

        if insns_size > 1 and len(insns) > 0 and all(b == 0 for b in insns):
            return MethodClassification.NOP

        is_framework = (
            invoke_target_class is not None
            and self._is_framework_class(invoke_target_class)
        )

        # 1. Classic ultra-short bare VMP stub (<= 3 units)
        if 0 < insns_size <= self.MAX_VMP_STUB_UNITS:
            has_invoke, non_trivial_ops, _ = self._scan(insns, insns_size)
            if has_invoke and non_trivial_ops <= self.MAX_NON_TRIVIAL_OPS:
                if is_framework:
                    return MethodClassification.NORMAL
                return MethodClassification.VMP_STUB

        # 2. Parameterized JNI VMP dispatcher stub (const method_id + optional arg array
        #    + invoke into ACC_NATIVE dispatcher + move-result/return).
        #    Requires either a multiplexed native target (fan_in >= 2) or an explicit
        #    opcode/method-id constant load so 1-to-1 JNI wrappers never false-positive.
        if (
            invoke_target_is_native
            and not is_framework
            and self.MAX_VMP_STUB_UNITS < insns_size <= self.MAX_NATIVE_BRIDGE_STUB_UNITS
            and self._is_parameterized_native_vmp_shim(insns, insns_size, native_fan_in)
        ):
            return MethodClassification.VMP_STUB

        return MethodClassification.NORMAL

    def _is_framework_class(self, type_descriptor: str) -> bool:
        clean = type_descriptor.strip("L;").replace("/", ".")
        return any(clean.startswith(prefix) for prefix in self.FRAMEWORK_PREFIXES)

    def _is_parameterized_native_vmp_shim(
        self, insns: bytes, insns_size: int, native_fan_in: int
    ) -> bool:
        """Walk real Dalvik instruction boundaries to verify a pure JNI VMP bridge shim."""
        limit = min(len(insns), insns_size * 2)
        if limit < 8:
            return False
        pos = 0
        invoke_count = 0
        has_const = False
        has_return = False

        while pos + 2 <= limit:
            op = insns[pos]
            entry = FULL_OPCODE_TABLE.get(op)
            if entry is None:
                return False
            _mnem, fmt, _ref = entry
            width = FULL_FORMAT_SIZES[fmt]
            if pos + width * 2 > limit:
                return False

            if op in INVOKE_OPCODES:
                invoke_count += 1
                if invoke_count > 1:
                    return False
            elif op in _SHIM_MARSHAL_OPCODES:
                if op in _CONST_OPCODES:
                    has_const = True
                elif op in RETURN_OPCODES:
                    has_return = True
            else:
                # Any branch, field access, arithmetic, or throw disqualifies a pure VMP shim
                return False

            pos += width * 2

        if invoke_count != 1 or not has_return:
            return False
        return has_const or native_fan_in >= 2

    def _scan(self, insns: bytes, insns_size: int) -> tuple[bool, int, int | None]:
        """Scan code-unit-aligned opcode bytes for ultra-short <=3-unit bodies."""
        has_invoke = False
        non_trivial_ops = 0
        invoke_offset: int | None = None

        limit = min(len(insns), insns_size * 2)
        offset = 0
        while offset < limit:
            opcode = insns[offset]
            if opcode in INVOKE_OPCODES:
                has_invoke = True
                if invoke_offset is None:
                    invoke_offset = offset
                non_trivial_ops += 1
            elif opcode == NOP_OPCODE or opcode in RETURN_OPCODES:
                pass
            else:
                non_trivial_ops += 1
            offset += 2

        return has_invoke, non_trivial_ops, invoke_offset

    def first_invoke_target(self, insns: bytes, insns_size: int) -> int | None:
        """Return the ``method_idx`` referenced by the first invoke in ``insns``, if any."""
        if insns_size <= self.MAX_VMP_STUB_UNITS:
            _, _, invoke_offset = self._scan(insns, insns_size)
            if invoke_offset is None:
                return None
            idx_off = invoke_offset + 2
            if idx_off + 2 > len(insns):
                return None
            return int.from_bytes(insns[idx_off : idx_off + 2], "little")

        # Format-aware walk for multi-instruction parameterized shims
        limit = min(len(insns), insns_size * 2)
        pos = 0
        while pos + 2 <= limit:
            op = insns[pos]
            if op in INVOKE_OPCODES:
                if pos + 4 <= limit:
                    return int.from_bytes(insns[pos + 2 : pos + 4], "little")
                return None
            entry = FULL_OPCODE_TABLE.get(op)
            if entry is None:
                break
            width = FULL_FORMAT_SIZES[entry[1]]
            pos += width * 2
        return None

    def _invoke_target(self, insns: bytes, insns_size: int) -> int | None:
        return self.first_invoke_target(insns, insns_size)

    @staticmethod
    def _detect_cff_switch(insns: bytes, insns_size: int) -> int:
        """Return switch case count if method exhibits OLLVM/Java control-flow flattening, else 0."""
        if insns_size < 24:
            return 0
        limit = min(len(insns), insns_size * 2)
        pos = 0
        max_switch_cases = 0
        backward_branches = 0

        while pos + 2 <= limit:
            unit0 = int.from_bytes(insns[pos : pos + 2], "little")
            if unit0 == 0x0100 and pos + 8 <= limit:
                cnt = int.from_bytes(insns[pos + 2 : pos + 4], "little")
                max_switch_cases = max(max_switch_cases, cnt)
                pos += max(8, (4 + cnt * 2) * 2)
                continue
            if unit0 == 0x0200 and pos + 4 <= limit:
                cnt = int.from_bytes(insns[pos + 2 : pos + 4], "little")
                max_switch_cases = max(max_switch_cases, cnt)
                pos += max(4, (2 + cnt * 4) * 2)
                continue
            if unit0 == 0x0300 and pos + 8 <= limit:
                ew = int.from_bytes(insns[pos + 2 : pos + 4], "little")
                ec = int.from_bytes(insns[pos + 4 : pos + 8], "little")
                pos += max(8, (4 + (ec * ew + 1) // 2) * 2)
                continue

            op = insns[pos]
            entry = FULL_OPCODE_TABLE.get(op)
            if entry is None:
                pos += 2
                continue
            fmt = entry[1]
            width = FULL_FORMAT_SIZES[fmt]
            if (
                (op == 0x28 and pos + 2 <= limit and (insns[pos + 1] & 0x80))
                or (op == 0x29 and pos + 4 <= limit and (insns[pos + 3] & 0x80))
                or (op == 0x2A and pos + 6 <= limit and (insns[pos + 5] & 0x80))
            ):
                backward_branches += 1
            pos += width * 2

        return max_switch_cases if (max_switch_cases >= 8 and backward_branches >= 2) else 0

    def analyze_dex(self, dex_data: bytes) -> VmpReport:
        """Classify every method in a single DEX blob and summarize JNI/VMP/CFF traits."""
        report = VmpReport()

        try:
            dex = DexFile.parse(dex_data)
        except Exception as exc:
            log.debug("VmpDetector.analyze_dex parse failed: %s", exc)
            return report

        # Pre-pass: collect ACC_NATIVE method indices, JNI RegisterNatives bridge classes,
        # and native dispatcher fan-in counts across short candidate stubs.
        native_method_idxs: set[int] = set()
        native_fan_in: dict[int, int] = {}

        for cdef in dex.class_defs:
            if not cdef.class_data:
                continue
            class_name = dex.get_type_name(cdef.class_idx) or f"class#{cdef.class_idx}"
            methods = list(cdef.class_data.direct_methods) + list(cdef.class_data.virtual_methods)
            cls_has_native = False
            cls_loads_lib = False
            for m in methods:
                if m.access_flags & 0x0100:
                    native_method_idxs.add(m.method_idx)
                    report.native_method_count += 1
                    cls_has_native = True
                if (
                    m.code_item
                    and dex.get_method_name(m.method_idx) == "<clinit>"
                    and self._calls_load_library(m.code_item, dex)
                ):
                    cls_loads_lib = True
            if cls_has_native and cls_loads_lib:
                report.jni_bridge_classes.append(class_name)

        for cdef in dex.class_defs:
            if not cdef.class_data:
                continue
            methods = list(cdef.class_data.direct_methods) + list(cdef.class_data.virtual_methods)
            for m in methods:
                ci = m.code_item
                if ci and 0 < ci.insns_size <= self.MAX_NATIVE_BRIDGE_STUB_UNITS:
                    t_idx = self.first_invoke_target(ci.insns, ci.insns_size)
                    if t_idx is not None and t_idx in native_method_idxs:
                        native_fan_in[t_idx] = native_fan_in.get(t_idx, 0) + 1

        # Main classification pass
        for cdef in dex.class_defs:
            if not cdef.class_data:
                continue
            class_name = dex.get_type_name(cdef.class_idx) or f"class#{cdef.class_idx}"
            methods = list(cdef.class_data.direct_methods) + list(cdef.class_data.virtual_methods)
            for method in methods:
                code_item: CodeItem | None = method.code_item
                if code_item is None:
                    continue

                report.total_methods += 1
                method_name = dex.get_method_name(method.method_idx) or ""

                target_cls: str | None = None
                target_meth: str | None = None
                target_is_native = False
                fan_in = 0
                if 0 < code_item.insns_size <= self.MAX_NATIVE_BRIDGE_STUB_UNITS:
                    target_idx = self._invoke_target(code_item.insns, code_item.insns_size)
                    if target_idx is not None:
                        target_cls, target_meth = dex.get_method_full(target_idx)
                        target_is_native = target_idx in native_method_idxs
                        fan_in = native_fan_in.get(target_idx, 0)

                classification = self.classify_insns(
                    code_item.insns,
                    code_item.insns_size,
                    method_name=method_name,
                    invoke_target_class=target_cls,
                    invoke_target_is_native=target_is_native,
                    native_fan_in=fan_in,
                )

                if classification == MethodClassification.NORMAL:
                    report.normal_count += 1
                    cff_cases = self._detect_cff_switch(code_item.insns, code_item.insns_size)
                    if cff_cases > 0 and len(report.cff_suspects) < 50:
                        report.cff_suspects.append(
                            {
                                "class_name": class_name,
                                "method_name": method_name,
                                "method_idx": method.method_idx,
                                "switch_cases": cff_cases,
                                "insns_size": code_item.insns_size,
                            }
                        )
                    continue
                if classification == MethodClassification.NOP:
                    report.nop_count += 1
                    continue

                report.vmp_count += 1
                caller = f"{class_name}->{method_name}"

                target_name = ""
                if target_cls or target_meth:
                    target_name = f"{target_cls or ''}->{target_meth or ''}"

                report.vmp_methods.append(
                    {
                        "class_name": class_name,
                        "method_name": method_name,
                        "method_idx": method.method_idx,
                        "insns_size": code_item.insns_size,
                        "target": target_name,
                    }
                )

                if target_name:
                    report.call_graph.append({"caller": caller, "callee": target_name})

        return report

    @staticmethod
    def _calls_load_library(ci: CodeItem, dex: DexFile) -> bool:
        limit = min(len(ci.insns), ci.insns_size * 2)
        pos = 0
        while pos + 2 <= limit:
            op = ci.insns[pos]
            if op in INVOKE_OPCODES and pos + 4 <= limit:
                midx = int.from_bytes(ci.insns[pos + 2 : pos + 4], "little")
                cls_name, m_name = dex.get_method_full(midx)
                if cls_name in ("Ljava/lang/System;", "Ljava/lang/Runtime;") and m_name in (
                    "loadLibrary",
                    "load",
                ):
                    return True
            entry = FULL_OPCODE_TABLE.get(op)
            if entry is None:
                pos += 2
            else:
                pos += FULL_FORMAT_SIZES[entry[1]] * 2
        return False

    def analyze_file(self, dex_path: Path) -> VmpReport:
        """Classify every method with a code body in a DEX file on disk."""
        data = dex_path.read_bytes()
        return self.analyze_dex(data)
