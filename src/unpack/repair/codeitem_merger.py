from __future__ import annotations

import base64
import json
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from unpack.export.fart import FartBinEntry, parse_fart_text_entries
from unpack.repair.dex_parser import (
    HEADER_SIZE,
    DexFile,
    EncodedMethod,
    compute_dex_checksum,
    compute_dex_signature,
)

# Terminal Dalvik opcodes: return-*, throw, goto, goto/16, goto/32
_TERMINAL_OPCODES = frozenset({0x0E, 0x0F, 0x10, 0x11, 0x27, 0x28, 0x29, 0x2A})

# Unused/unassigned Dalvik primary opcodes (0x3e..0x43, 0x73, 0x79..0x7a, 0xe3..0xf9)
_UNASSIGNED_OPCODES = frozenset(
    set(range(0x3E, 0x44)) | {0x73, 0x79, 0x7A} | set(range(0xE3, 0xFA))
)

# Code-unit widths for primary Dalvik opcodes so quality scorer walks real boundaries
_OPCODE_UNIT_WIDTHS: dict[int, int] = {
    0x00: 1, 0x01: 1, 0x02: 2, 0x03: 3, 0x04: 1, 0x05: 2, 0x06: 3,
    0x07: 1, 0x08: 2, 0x09: 3, 0x0A: 1, 0x0B: 1, 0x0C: 1, 0x0D: 1,
    0x0E: 1, 0x0F: 1, 0x10: 1, 0x11: 1, 0x12: 1, 0x13: 2, 0x14: 3,
    0x15: 2, 0x16: 2, 0x17: 3, 0x18: 5, 0x19: 2, 0x1A: 2, 0x1B: 3,
    0x1C: 2, 0x1D: 1, 0x1E: 1, 0x1F: 2, 0x20: 2, 0x21: 1, 0x22: 2,
    0x23: 2, 0x24: 3, 0x25: 3, 0x26: 3, 0x27: 1, 0x28: 1, 0x29: 2,
    0x2A: 3, 0x2B: 3, 0x2C: 3,
    **dict.fromkeys(range(0x2D, 0x32), 2),
    **dict.fromkeys(range(0x32, 0x3E), 2),
    **dict.fromkeys(range(0x44, 0x52), 2),
    **dict.fromkeys(range(0x52, 0x60), 2),
    **dict.fromkeys(range(0x60, 0x6E), 2),
    **dict.fromkeys(range(0x6E, 0x73), 3),
    **dict.fromkeys(range(0x74, 0x79), 3),
    **dict.fromkeys(range(0x7B, 0x90), 1),
    **dict.fromkeys(range(0x90, 0xB0), 2),
    **dict.fromkeys(range(0xB0, 0xD0), 1),
    **dict.fromkeys(range(0xD0, 0xE3), 2),
    0xFA: 4, 0xFB: 4, 0xFC: 3, 0xFD: 3, 0xFE: 2, 0xFF: 2,
}


def score_bytecode_quality(insns: bytes, insns_size: int | None = None) -> float:
    """Score a Dalvik ``insns`` buffer in ``[0.0, 1.0]`` (stub vs real bytecode).

    - ``0.0``: Empty, truncated empty, or 100% NOP-filled (unexecuted function-extraction slot).
    - ``0.15..0.35``: Trivial placeholder/stub (bare ``throw``, bare ``return-void`` with NOP pad,
      or single 3-unit VMP dispatcher ``invoke-*`` with no return).
    - ``0.60..1.00``: Well-formed Dalvik bytecode with valid instruction alignment,
      meaningful operations, and a clean terminal control-flow instruction.
    """
    if not insns:
        return 0.0
    units_declared = insns_size if insns_size is not None else (len(insns) // 2)
    if units_declared <= 0:
        return 0.0
    limit = min(len(insns), units_declared * 2)
    if limit < 2 or all(b == 0 for b in insns[:limit]):
        return 0.0

    pos = 0
    valid_insns = 0
    invalid_ops = 0
    nop_insns = 0
    unique_ops: set[int] = set()
    last_op = -1
    desynced = False

    while pos + 2 <= limit:
        unit0 = int.from_bytes(insns[pos : pos + 2], "little")
        if unit0 == 0x0100 and pos + 8 <= limit:
            cnt = int.from_bytes(insns[pos + 2 : pos + 4], "little")
            step = (4 + cnt * 2) * 2
            pos += max(8, step)
            valid_insns += 1
            continue
        if unit0 == 0x0200 and pos + 4 <= limit:
            cnt = int.from_bytes(insns[pos + 2 : pos + 4], "little")
            step = (2 + cnt * 4) * 2
            pos += max(4, step)
            valid_insns += 1
            continue
        if unit0 == 0x0300 and pos + 8 <= limit:
            ew = int.from_bytes(insns[pos + 2 : pos + 4], "little")
            ec = int.from_bytes(insns[pos + 4 : pos + 8], "little")
            step = (4 + (ec * ew + 1) // 2) * 2
            pos += max(8, step)
            valid_insns += 1
            continue

        op = insns[pos]
        if op in _UNASSIGNED_OPCODES:
            invalid_ops += 1
            pos += 2
            continue
        width = _OPCODE_UNIT_WIDTHS.get(op, 1)
        if pos + width * 2 > limit:
            desynced = True
            break
        valid_insns += 1
        if op == 0x00:
            nop_insns += 1
        else:
            unique_ops.add(op)
            last_op = op
        pos += width * 2

    total_seen = valid_insns + invalid_ops
    if total_seen == 0 or not unique_ops:
        return 0.0

    non_nop = valid_insns - nop_insns
    # Detect trivial 1-op placeholder stubs
    if non_nop == 1:
        if last_op == 0x27:  # bare throw
            return 0.15
        if last_op in range(0x6E, 0x79):  # bare VMP invoke with no return
            return 0.25
        if last_op == 0x0E and nop_insns > 0:  # return-void + NOP padding stub
            return 0.25
        if last_op == 0x0E:  # legitimate empty void method (1 unit return-void)
            return 0.55

    # 2-op "const/4 v0, 0; throw v0" stub inserted by extraction packers
    if non_nop == 2 and last_op == 0x27:
        return 0.20

    valid_ratio = valid_insns / total_seen
    nop_penalty = (nop_insns / max(1, valid_insns)) * 0.35
    diversity_bonus = min(0.25, len(unique_ops) * 0.05)
    terminal_bonus = 0.15 if last_op in _TERMINAL_OPCODES else 0.0
    trunc_penalty = 0.25 if (desynced or len(insns) < units_declared * 2) else 0.0

    score = 0.60 * valid_ratio + diversity_bonus + terminal_bonus - nop_penalty - trunc_penalty
    return round(max(0.05, min(1.0, score)), 4)


@dataclass
class CapturedCodeItem:
    """A CodeItem captured by Frida active invocation or FART runtime dump."""

    insns: bytes
    insns_size: int
    registers_size: int
    ins_size: int
    outs_size: int
    code_off: int = 0
    method_idx: int = -1
    class_name: str = ""
    method_name: str = ""

    @property
    def quality_score(self) -> float:
        return score_bytecode_quality(self.insns, self.insns_size)


@dataclass
class MergeResult:
    success: bool
    output_path: Path | None = None
    methods_merged: int = 0
    methods_skipped: int = 0
    methods_still_nop: int = 0
    details: list[str] = field(default_factory=list)
    stubs_replaced: int = 0
    rejected_low_quality: int = 0
    avg_quality_score: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "output_path": str(self.output_path) if self.output_path else None,
            "methods_merged": self.methods_merged,
            "methods_skipped": self.methods_skipped,
            "methods_still_nop": self.methods_still_nop,
            "stubs_replaced": self.stubs_replaced,
            "rejected_low_quality": self.rejected_low_quality,
            "avg_quality_score": round(self.avg_quality_score, 4),
            "details": self.details,
        }


class CodeItemMerger:
    """Merges captured CodeItems / FART dumps back into a NOP- or stub-filled skeleton DEX."""

    def merge(
        self,
        skeleton_dex: Path,
        code_items: list[dict[str, Any] | CapturedCodeItem | FartBinEntry],
        output_path: Path | None = None,
        *,
        replace_stubs: bool = False,
        pad_shorter: bool = False,
    ) -> MergeResult:
        result = MergeResult(success=False)
        data = bytearray(skeleton_dex.read_bytes())

        if len(data) < HEADER_SIZE:
            result.details.append("skeleton DEX too small")
            return result

        try:
            dex = DexFile.parse(bytes(data))
        except Exception as e:
            result.details.append(f"failed to parse skeleton DEX: {e}")
            return result

        captures = [self._normalize(c) for c in code_items]
        by_code_off, by_method_idx, by_name = self._build_lookups(captures)
        merged_scores: list[float] = []

        for cdef in dex.class_defs:
            if not cdef.class_data:
                continue
            all_methods = cdef.class_data.direct_methods + cdef.class_data.virtual_methods
            for method in all_methods:
                if method.code_off == 0 or method.code_item is None:
                    continue

                ci = method.code_item
                if ci.insns_size == 0:
                    continue

                is_nop = ci.is_nop_only
                skel_quality = 0.0 if is_nop else score_bytecode_quality(ci.insns, ci.insns_size)
                is_replaceable_stub = replace_stubs and (not is_nop) and skel_quality <= 0.30

                if not is_nop and not is_replaceable_stub:
                    result.methods_skipped += 1
                    continue

                captured, strategy = self._find_match(
                    method,
                    cdef.class_idx,
                    dex,
                    by_code_off,
                    by_method_idx,
                    by_name,
                )

                if captured is None:
                    if is_nop:
                        result.methods_still_nop += 1
                    else:
                        result.methods_skipped += 1
                    continue

                cap_quality = captured.quality_score
                # Never overwrite a skeleton method with an empty/NOP capture,
                # or overwrite a stub with something of lower/equal quality.
                if cap_quality <= 0.0 or (is_replaceable_stub and cap_quality <= skel_quality + 0.15):
                    result.rejected_low_quality += 1
                    if is_nop:
                        result.methods_still_nop += 1
                    else:
                        result.methods_skipped += 1
                    result.details.append(
                        f"rejected low-quality capture at code_off=0x{method.code_off:x} "
                        f"(quality={cap_quality:.2f})"
                    )
                    continue

                if captured.insns_size != ci.insns_size and not (
                    pad_shorter and 0 < captured.insns_size < ci.insns_size
                ):
                    if is_nop:
                        result.methods_still_nop += 1
                    else:
                        result.methods_skipped += 1
                    result.details.append(
                        f"size mismatch at code_off=0x{method.code_off:x}: "
                        f"skeleton={ci.insns_size} captured={captured.insns_size}"
                    )
                    continue

                insns_off = ci.offset + 16
                insns_byte_count = ci.insns_size * 2
                if insns_off + insns_byte_count > len(data):
                    if is_nop:
                        result.methods_still_nop += 1
                    continue

                cap_needed = captured.insns_size * 2
                if len(captured.insns) < cap_needed:
                    if is_nop:
                        result.methods_still_nop += 1
                    continue

                graft_bytes = captured.insns[:cap_needed]
                if len(graft_bytes) < insns_byte_count:
                    # Pad trailing unreachable code units with Dalvik NOP (0x0000)
                    graft_bytes = graft_bytes.ljust(insns_byte_count, b"\x00")

                data[insns_off : insns_off + insns_byte_count] = graft_bytes

                # Restore zeroed CodeItem register metadata when capture carries valid header fields
                if ci.registers_size == 0 and captured.registers_size > 0 and ci.offset + 8 <= len(data):
                    struct.pack_into(
                        f"{dex.fmt}3H",
                        data,
                        ci.offset,
                        captured.registers_size,
                        captured.ins_size,
                        captured.outs_size,
                    )

                result.methods_merged += 1
                if is_replaceable_stub:
                    result.stubs_replaced += 1
                merged_scores.append(cap_quality)
                result.details.append(
                    f"merged method_idx={method.method_idx} "
                    f"code_off=0x{method.code_off:x} "
                    f"insns_size={ci.insns_size} "
                    f"quality={cap_quality:.2f} via {strategy}"
                )

        if merged_scores:
            result.avg_quality_score = round(sum(merged_scores) / len(merged_scores), 4)

        data = self._fix_signature(data)
        data = self._fix_checksum(data, dex.fmt)

        if output_path is None:
            output_path = skeleton_dex.with_name(skeleton_dex.stem + "_merged.dex")
        output_path.write_bytes(bytes(data))
        result.output_path = output_path
        result.success = True
        return result

    def merge_fart_file(
        self,
        skeleton_dex: Path,
        fart_path: Path,
        output_path: Path | None = None,
        *,
        replace_stubs: bool = False,
        pad_shorter: bool = True,
    ) -> MergeResult:
        """Load a multi-format FART ``.bin`` / text / JSON dump file and graft into ``skeleton_dex``."""
        captures = self.load_captures(fart_path)
        return self.merge(
            skeleton_dex,
            captures,
            output_path=output_path,
            replace_stubs=replace_stubs,
            pad_shorter=pad_shorter,
        )

    @classmethod
    def load_captures(cls, source: Path | bytes | str) -> list[CapturedCodeItem]:
        """Auto-detect and parse FART binary streams, official FART text/base64 dumps, or JSON/JSONL."""
        raw_bytes: bytes
        if isinstance(source, Path):
            raw_bytes = source.read_bytes()
        elif isinstance(source, str):
            raw_bytes = source.encode("utf-8")
        else:
            raw_bytes = source

        if not raw_bytes:
            return []

        stripped = raw_bytes.lstrip()
        # 1. JSON array or JSONL
        if stripped.startswith((b"[", b"{")) and b"ins:" not in stripped[:256]:
            try:
                text = raw_bytes.decode("utf-8")
                if stripped.startswith(b"["):
                    items = json.loads(text)
                    return [cls._normalize(x) for x in items if isinstance(x, dict)]
                out: list[CapturedCodeItem] = []
                for line in text.splitlines():
                    line = line.strip()
                    if line:
                        obj = json.loads(line)
                        if isinstance(obj, dict):
                            out.append(cls._normalize(obj))
                if out:
                    return out
            except (UnicodeDecodeError, json.JSONDecodeError):
                pass

        # 2. Official FART / Frida-FART text format: "{name:...;method_idx:...;ins:<b64>}"
        if b"ins:" in raw_bytes and b";" in raw_bytes:
            text = raw_bytes.decode("utf-8", errors="replace")
            parsed_txt = parse_fart_text_entries(text)
            if parsed_txt:
                return [cls._normalize(d) for d in parsed_txt]

        # 3. Unpack binary FART stream (<III header + insns)
        entries = FartBinEntry.iter_entries(raw_bytes)
        return [cls._normalize(e) for e in entries]

    @staticmethod
    def _normalize(item: dict[str, Any] | CapturedCodeItem | FartBinEntry) -> CapturedCodeItem:
        if isinstance(item, CapturedCodeItem):
            return item
        if isinstance(item, FartBinEntry):
            return CapturedCodeItem(
                insns=item.insns,
                insns_size=item.insns_size,
                registers_size=0,
                ins_size=0,
                outs_size=0,
                code_off=item.code_off,
                method_idx=item.method_idx,
            )
        raw_insns = item.get("insns", b"")
        if isinstance(raw_insns, list):
            insns = bytes(raw_insns)
        elif isinstance(raw_insns, str):
            s = raw_insns.strip()
            try:
                insns = bytes.fromhex(s)
            except ValueError:
                insns = base64.b64decode(s)
        else:
            insns = bytes(raw_insns)

        return CapturedCodeItem(
            insns=insns,
            insns_size=int(item.get("insns_size", len(insns) // 2)),
            registers_size=int(item.get("registers_size", 0)),
            ins_size=int(item.get("ins_size", 0)),
            outs_size=int(item.get("outs_size", 0)),
            code_off=int(item.get("code_off", 0)),
            method_idx=int(item.get("method_idx", -1)),
            class_name=str(item.get("class_name", "")),
            method_name=str(item.get("method_name", "")),
        )

    @staticmethod
    def _build_lookups(
        captures: list[CapturedCodeItem],
    ) -> tuple[
        dict[int, CapturedCodeItem],
        dict[int, CapturedCodeItem],
        dict[tuple[str, str], CapturedCodeItem],
    ]:
        """Index captures by ``code_off``, ``method_idx``, and ``(class, method)``.

        When multiple captures exist for the same method across incremental dumps,
        retain the highest-quality bytecode capture rather than blindly taking the last.
        """
        by_code_off: dict[int, CapturedCodeItem] = {}
        by_method_idx: dict[int, CapturedCodeItem] = {}
        by_name: dict[tuple[str, str], CapturedCodeItem] = {}

        def _prefer(existing: CapturedCodeItem | None, candidate: CapturedCodeItem) -> bool:
            if existing is None:
                return True
            return candidate.quality_score >= existing.quality_score

        for c in captures:
            if c.code_off > 0 and _prefer(by_code_off.get(c.code_off), c):
                by_code_off[c.code_off] = c
            if c.method_idx >= 0 and _prefer(by_method_idx.get(c.method_idx), c):
                by_method_idx[c.method_idx] = c
            if c.class_name and c.method_name:
                key = (c.class_name, c.method_name)
                if _prefer(by_name.get(key), c):
                    by_name[key] = c

        return by_code_off, by_method_idx, by_name

    @staticmethod
    def _find_match(
        method: EncodedMethod,
        class_idx: int,
        dex: DexFile,
        by_code_off: dict[int, CapturedCodeItem],
        by_method_idx: dict[int, CapturedCodeItem],
        by_name: dict[tuple[str, str], CapturedCodeItem],
    ) -> tuple[CapturedCodeItem | None, str]:
        del class_idx  # retained for signature compatibility
        if method.code_off in by_code_off:
            return by_code_off[method.code_off], "code_off"

        if method.method_idx in by_method_idx:
            return by_method_idx[method.method_idx], "method_idx"

        if by_name:
            cls_name, meth_name = dex.get_method_full(method.method_idx)
            if cls_name and meth_name:
                key = (cls_name, meth_name)
                if key in by_name:
                    return by_name[key], "class+method_name"

        return None, ""

    @staticmethod
    def _fix_signature(data: bytearray) -> bytearray:
        data[12:32] = compute_dex_signature(data)
        return data

    @staticmethod
    def _fix_checksum(data: bytearray, fmt: str) -> bytearray:
        struct.pack_into(f"{fmt}I", data, 8, compute_dex_checksum(data))
        return data
