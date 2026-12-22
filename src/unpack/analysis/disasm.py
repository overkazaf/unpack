"""Dalvik bytecode decoder and complete 256-opcode disassembler.

Provides both:
- :class:`DalvikDecoder`: fast instruction walker (supports default legacy
  43-opcode mode and ``full_isa=True`` complete 256-opcode + variable-width
  switch/array payload mode for zero-desync XRef indexing).
- :class:`FullDalvikDisassembler`: complete smali-style 256-opcode Dalvik
  disassembler handling ``0x0100`` ``packed-switch-payload``, ``0x0200``
  ``sparse-switch-payload``, ``0x0300`` ``fill-array-data-payload``, and all
  ``10x``..``51l`` / ``35c`` / ``3rc`` / ``45cc`` / ``4rcc`` formats with
  resolved DEX string, type, method, field, and prototype references.

Opcode reference: https://source.android.com/docs/core/runtime/dalvik-bytecode
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Code-unit size (16-bit units) for each Dalvik instruction format in the minimal table.
FORMAT_SIZES: dict[str, int] = {
    "10x": 1,
    "11x": 1,
    "21c": 2,
    "22c": 2,
    "31c": 3,
    "35c": 3,
    "3rc": 3,
}

# ref_kind identifies which DEX table an instruction's index operand resolves against.
_STRING = "string"
_TYPE = "type"
_METHOD = "method"
_FIELD = "field"
_PROTO = "proto"
_CALL_SITE = "call_site"
_METHOD_HANDLE = "method_handle"

# Minimal opcode table -> (mnemonic, format, ref_kind or None)
OPCODE_TABLE: dict[int, tuple[str, str, str | None]] = {
    0x00: ("nop", "10x", None),
    0x0E: ("return-void", "10x", None),
    0x0F: ("return", "11x", None),
    0x10: ("return-wide", "11x", None),
    0x11: ("return-object", "11x", None),
    0x1A: ("const-string", "21c", _STRING),
    0x1B: ("const-string/jumbo", "31c", _STRING),
    0x1C: ("const-class", "21c", _TYPE),
    0x1F: ("check-cast", "21c", _TYPE),
    0x22: ("new-instance", "21c", _TYPE),
    # iget/iput family (22c, field ref)
    0x52: ("iget", "22c", _FIELD),
    0x53: ("iget-wide", "22c", _FIELD),
    0x54: ("iget-object", "22c", _FIELD),
    0x55: ("iget-boolean", "22c", _FIELD),
    0x56: ("iget-byte", "22c", _FIELD),
    0x57: ("iget-char", "22c", _FIELD),
    0x58: ("iget-short", "22c", _FIELD),
    0x59: ("iput", "22c", _FIELD),
    0x5A: ("iput-wide", "22c", _FIELD),
    0x5B: ("iput-object", "22c", _FIELD),
    0x5C: ("iput-boolean", "22c", _FIELD),
    # sget/sput family (21c, field ref)
    0x60: ("sget", "21c", _FIELD),
    0x61: ("sget-wide", "21c", _FIELD),
    0x62: ("sget-object", "21c", _FIELD),
    0x63: ("sget-boolean", "21c", _FIELD),
    0x64: ("sget-byte", "21c", _FIELD),
    0x65: ("sget-char", "21c", _FIELD),
    0x66: ("sget-short", "21c", _FIELD),
    0x67: ("sput", "21c", _FIELD),
    0x68: ("sput-wide", "21c", _FIELD),
    0x69: ("sput-object", "21c", _FIELD),
    0x6A: ("sput-boolean", "21c", _FIELD),
    # invoke-* (35c, method ref)
    0x6E: ("invoke-virtual", "35c", _METHOD),
    0x6F: ("invoke-super", "35c", _METHOD),
    0x70: ("invoke-direct", "35c", _METHOD),
    0x71: ("invoke-static", "35c", _METHOD),
    0x72: ("invoke-interface", "35c", _METHOD),
    # invoke-*/range (3rc, method ref)
    0x74: ("invoke-virtual/range", "3rc", _METHOD),
    0x75: ("invoke-super/range", "3rc", _METHOD),
    0x76: ("invoke-direct/range", "3rc", _METHOD),
    0x77: ("invoke-static/range", "3rc", _METHOD),
    0x78: ("invoke-interface/range", "3rc", _METHOD),
}

# ---------------------------------------------------------------------------
# Full 256-opcode Dalvik specification
# ---------------------------------------------------------------------------

FULL_FORMAT_SIZES: dict[str, int] = {
    "10x": 1, "12x": 1, "11n": 1, "11x": 1, "10t": 1,
    "20t": 2, "22x": 2, "21t": 2, "21s": 2, "21h": 2,
    "21c": 2, "23x": 2, "22b": 2, "22t": 2, "22s": 2, "22c": 2,
    "30t": 3, "32x": 3, "31i": 3, "31t": 3, "31c": 3, "35c": 3, "3rc": 3,
    "45cc": 4, "4rcc": 4, "51l": 5,
}

FULL_OPCODE_TABLE: dict[int, tuple[str, str, str | None]] = {
    0x00: ("nop", "10x", None),
    0x01: ("move", "12x", None),
    0x02: ("move/from16", "22x", None),
    0x03: ("move/16", "32x", None),
    0x04: ("move-wide", "12x", None),
    0x05: ("move-wide/from16", "22x", None),
    0x06: ("move-wide/16", "32x", None),
    0x07: ("move-object", "12x", None),
    0x08: ("move-object/from16", "22x", None),
    0x09: ("move-object/16", "32x", None),
    0x0A: ("move-result", "11x", None),
    0x0B: ("move-result-wide", "11x", None),
    0x0C: ("move-result-object", "11x", None),
    0x0D: ("move-exception", "11x", None),
    0x0E: ("return-void", "10x", None),
    0x0F: ("return", "11x", None),
    0x10: ("return-wide", "11x", None),
    0x11: ("return-object", "11x", None),
    0x12: ("const/4", "11n", None),
    0x13: ("const/16", "21s", None),
    0x14: ("const", "31i", None),
    0x15: ("const/high16", "21h", None),
    0x16: ("const-wide/16", "21s", None),
    0x17: ("const-wide/32", "31i", None),
    0x18: ("const-wide", "51l", None),
    0x19: ("const-wide/high16", "21h", None),
    0x1A: ("const-string", "21c", _STRING),
    0x1B: ("const-string/jumbo", "31c", _STRING),
    0x1C: ("const-class", "21c", _TYPE),
    0x1D: ("monitor-enter", "11x", None),
    0x1E: ("monitor-exit", "11x", None),
    0x1F: ("check-cast", "21c", _TYPE),
    0x20: ("instance-of", "22c", _TYPE),
    0x21: ("array-length", "12x", None),
    0x22: ("new-instance", "21c", _TYPE),
    0x23: ("new-array", "22c", _TYPE),
    0x24: ("filled-new-array", "35c", _TYPE),
    0x25: ("filled-new-array/range", "3rc", _TYPE),
    0x26: ("fill-array-data", "31t", None),
    0x27: ("throw", "11x", None),
    0x28: ("goto", "10t", None),
    0x29: ("goto/16", "20t", None),
    0x2A: ("goto/32", "30t", None),
    0x2B: ("packed-switch", "31t", None),
    0x2C: ("sparse-switch", "31t", None),
    0x2D: ("cmpl-float", "23x", None),
    0x2E: ("cmpg-float", "23x", None),
    0x2F: ("cmpl-double", "23x", None),
    0x30: ("cmpg-double", "23x", None),
    0x31: ("cmp-long", "23x", None),
    0x32: ("if-eq", "22t", None),
    0x33: ("if-ne", "22t", None),
    0x34: ("if-lt", "22t", None),
    0x35: ("if-ge", "22t", None),
    0x36: ("if-gt", "22t", None),
    0x37: ("if-le", "22t", None),
    0x38: ("if-eqz", "21t", None),
    0x39: ("if-nez", "21t", None),
    0x3A: ("if-ltz", "21t", None),
    0x3B: ("if-gez", "21t", None),
    0x3C: ("if-gtz", "21t", None),
    0x3D: ("if-lez", "21t", None),
    0x44: ("aget", "23x", None),
    0x45: ("aget-wide", "23x", None),
    0x46: ("aget-object", "23x", None),
    0x47: ("aget-boolean", "23x", None),
    0x48: ("aget-byte", "23x", None),
    0x49: ("aget-char", "23x", None),
    0x4A: ("aget-short", "23x", None),
    0x4B: ("aput", "23x", None),
    0x4C: ("aput-wide", "23x", None),
    0x4D: ("aput-object", "23x", None),
    0x4E: ("aput-boolean", "23x", None),
    0x4F: ("aput-byte", "23x", None),
    0x50: ("aput-char", "23x", None),
    0x51: ("aput-short", "23x", None),
    0x52: ("iget", "22c", _FIELD),
    0x53: ("iget-wide", "22c", _FIELD),
    0x54: ("iget-object", "22c", _FIELD),
    0x55: ("iget-boolean", "22c", _FIELD),
    0x56: ("iget-byte", "22c", _FIELD),
    0x57: ("iget-char", "22c", _FIELD),
    0x58: ("iget-short", "22c", _FIELD),
    0x59: ("iput", "22c", _FIELD),
    0x5A: ("iput-wide", "22c", _FIELD),
    0x5B: ("iput-object", "22c", _FIELD),
    0x5C: ("iput-boolean", "22c", _FIELD),
    0x5D: ("iput-byte", "22c", _FIELD),
    0x5E: ("iput-char", "22c", _FIELD),
    0x5F: ("iput-short", "22c", _FIELD),
    0x60: ("sget", "21c", _FIELD),
    0x61: ("sget-wide", "21c", _FIELD),
    0x62: ("sget-object", "21c", _FIELD),
    0x63: ("sget-boolean", "21c", _FIELD),
    0x64: ("sget-byte", "21c", _FIELD),
    0x65: ("sget-char", "21c", _FIELD),
    0x66: ("sget-short", "21c", _FIELD),
    0x67: ("sput", "21c", _FIELD),
    0x68: ("sput-wide", "21c", _FIELD),
    0x69: ("sput-object", "21c", _FIELD),
    0x6A: ("sput-boolean", "21c", _FIELD),
    0x6B: ("sput-byte", "21c", _FIELD),
    0x6C: ("sput-char", "21c", _FIELD),
    0x6D: ("sput-short", "21c", _FIELD),
    0x6E: ("invoke-virtual", "35c", _METHOD),
    0x6F: ("invoke-super", "35c", _METHOD),
    0x70: ("invoke-direct", "35c", _METHOD),
    0x71: ("invoke-static", "35c", _METHOD),
    0x72: ("invoke-interface", "35c", _METHOD),
    0x74: ("invoke-virtual/range", "3rc", _METHOD),
    0x75: ("invoke-super/range", "3rc", _METHOD),
    0x76: ("invoke-direct/range", "3rc", _METHOD),
    0x77: ("invoke-static/range", "3rc", _METHOD),
    0x78: ("invoke-interface/range", "3rc", _METHOD),
    0x7B: ("neg-int", "12x", None),
    0x7C: ("not-int", "12x", None),
    0x7D: ("neg-long", "12x", None),
    0x7E: ("not-long", "12x", None),
    0x7F: ("neg-float", "12x", None),
    0x80: ("neg-double", "12x", None),
    0x81: ("int-to-long", "12x", None),
    0x82: ("int-to-float", "12x", None),
    0x83: ("int-to-double", "12x", None),
    0x84: ("long-to-int", "12x", None),
    0x85: ("long-to-float", "12x", None),
    0x86: ("long-to-double", "12x", None),
    0x87: ("float-to-int", "12x", None),
    0x88: ("float-to-long", "12x", None),
    0x89: ("float-to-double", "12x", None),
    0x8A: ("double-to-int", "12x", None),
    0x8B: ("double-to-long", "12x", None),
    0x8C: ("double-to-float", "12x", None),
    0x8D: ("int-to-byte", "12x", None),
    0x8E: ("int-to-char", "12x", None),
    0x8F: ("int-to-short", "12x", None),
    0x90: ("add-int", "23x", None),
    0x91: ("sub-int", "23x", None),
    0x92: ("mul-int", "23x", None),
    0x93: ("div-int", "23x", None),
    0x94: ("rem-int", "23x", None),
    0x95: ("and-int", "23x", None),
    0x96: ("or-int", "23x", None),
    0x97: ("xor-int", "23x", None),
    0x98: ("shl-int", "23x", None),
    0x99: ("shr-int", "23x", None),
    0x9A: ("ushr-int", "23x", None),
    0x9B: ("add-long", "23x", None),
    0x9C: ("sub-long", "23x", None),
    0x9D: ("mul-long", "23x", None),
    0x9E: ("div-long", "23x", None),
    0x9F: ("rem-long", "23x", None),
    0xA0: ("and-long", "23x", None),
    0xA1: ("or-long", "23x", None),
    0xA2: ("xor-long", "23x", None),
    0xA3: ("shl-long", "23x", None),
    0xA4: ("shr-long", "23x", None),
    0xA5: ("ushr-long", "23x", None),
    0xA6: ("add-float", "23x", None),
    0xA7: ("sub-float", "23x", None),
    0xA8: ("mul-float", "23x", None),
    0xA9: ("div-float", "23x", None),
    0xAA: ("rem-float", "23x", None),
    0xAB: ("add-double", "23x", None),
    0xAC: ("sub-double", "23x", None),
    0xAD: ("mul-double", "23x", None),
    0xAE: ("div-double", "23x", None),
    0xAF: ("rem-double", "23x", None),
    0xB0: ("add-int/2addr", "12x", None),
    0xB1: ("sub-int/2addr", "12x", None),
    0xB2: ("mul-int/2addr", "12x", None),
    0xB3: ("div-int/2addr", "12x", None),
    0xB4: ("rem-int/2addr", "12x", None),
    0xB5: ("and-int/2addr", "12x", None),
    0xB6: ("or-int/2addr", "12x", None),
    0xB7: ("xor-int/2addr", "12x", None),
    0xB8: ("shl-int/2addr", "12x", None),
    0xB9: ("shr-int/2addr", "12x", None),
    0xBA: ("ushr-int/2addr", "12x", None),
    0xBB: ("add-long/2addr", "12x", None),
    0xBC: ("sub-long/2addr", "12x", None),
    0xBD: ("mul-long/2addr", "12x", None),
    0xBE: ("div-long/2addr", "12x", None),
    0xBF: ("rem-long/2addr", "12x", None),
    0xC0: ("and-long/2addr", "12x", None),
    0xC1: ("or-long/2addr", "12x", None),
    0xC2: ("xor-long/2addr", "12x", None),
    0xC3: ("shl-long/2addr", "12x", None),
    0xC4: ("shr-long/2addr", "12x", None),
    0xC5: ("ushr-long/2addr", "12x", None),
    0xC6: ("add-float/2addr", "12x", None),
    0xC7: ("sub-float/2addr", "12x", None),
    0xC8: ("mul-float/2addr", "12x", None),
    0xC9: ("div-float/2addr", "12x", None),
    0xCA: ("rem-float/2addr", "12x", None),
    0xCB: ("add-double/2addr", "12x", None),
    0xCC: ("sub-double/2addr", "12x", None),
    0xCD: ("mul-double/2addr", "12x", None),
    0xCE: ("div-double/2addr", "12x", None),
    0xCF: ("rem-double/2addr", "12x", None),
    0xD0: ("add-int/lit16", "22s", None),
    0xD1: ("rsub-int", "22s", None),
    0xD2: ("mul-int/lit16", "22s", None),
    0xD3: ("div-int/lit16", "22s", None),
    0xD4: ("rem-int/lit16", "22s", None),
    0xD5: ("and-int/lit16", "22s", None),
    0xD6: ("or-int/lit16", "22s", None),
    0xD7: ("xor-int/lit16", "22s", None),
    0xD8: ("add-int/lit8", "22b", None),
    0xD9: ("rsub-int/lit8", "22b", None),
    0xDA: ("mul-int/lit8", "22b", None),
    0xDB: ("div-int/lit8", "22b", None),
    0xDC: ("rem-int/lit8", "22b", None),
    0xDD: ("and-int/lit8", "22b", None),
    0xDE: ("or-int/lit8", "22b", None),
    0xDF: ("xor-int/lit8", "22b", None),
    0xE0: ("shl-int/lit8", "22b", None),
    0xE1: ("shr-int/lit8", "22b", None),
    0xE2: ("ushr-int/lit8", "22b", None),
    0xFA: ("invoke-polymorphic", "45cc", _METHOD),
    0xFB: ("invoke-polymorphic/range", "4rcc", _METHOD),
    0xFC: ("invoke-custom", "35c", _CALL_SITE),
    0xFD: ("invoke-custom/range", "3rc", _CALL_SITE),
    0xFE: ("const-method-handle", "21c", _METHOD_HANDLE),
    0xFF: ("const-method-type", "21c", _PROTO),
}


def _signed(val: int, bits: int) -> int:
    sign_bit = 1 << (bits - 1)
    return (val & (sign_bit - 1)) - (val & sign_bit)


def _format_branch_target(target: int) -> str:
    return f":{target:04x}" if target >= 0 else f":-{abs(target):04x}"


def _measure_payload(insns: bytes, pos: int, limit: int, ident: int) -> tuple[str, int, str, str] | None:
    """Measure a Dalvik pseudo-instruction payload at ``pos`` up to ``limit``.

    Returns ``(mnemonic, size_in_code_units, raw_hex_preview, operands_str)`` or ``None``.
    """
    avail_units = max(1, (limit - pos) // 2)
    if ident == 0x0100:
        if pos + 8 <= limit:
            count = int.from_bytes(insns[pos + 2 : pos + 4], "little")
            first_key = int.from_bytes(insns[pos + 4 : pos + 8], "little", signed=True)
            units = min(avail_units, 4 + count * 2)
            preview = insns[pos : min(limit, pos + 8)].hex()
            return (
                ".packed-switch-data",
                max(1, units),
                preview,
                f"(first_key={first_key}, {count} targets)",
            )
        if pos + 4 <= limit:
            return (
                ".packed-switch-data",
                avail_units,
                insns[pos:limit].hex(),
                "(truncated)",
            )
    elif ident == 0x0200:
        if pos + 4 <= limit:
            count = int.from_bytes(insns[pos + 2 : pos + 4], "little")
            units = min(avail_units, 2 + count * 4)
            preview = insns[pos : min(limit, pos + 4)].hex()
            return (
                ".sparse-switch-data",
                max(1, units),
                preview,
                f"({count} cases)",
            )
    elif ident == 0x0300:
        if pos + 8 <= limit:
            elem_width = int.from_bytes(insns[pos + 2 : pos + 4], "little")
            elem_count = int.from_bytes(insns[pos + 4 : pos + 8], "little")
            data_units = (elem_count * elem_width + 1) // 2
            units = min(avail_units, 4 + data_units)
            preview = insns[pos : min(limit, pos + 8)].hex()
            return (
                ".array-data",
                max(1, units),
                preview,
                f"({elem_count} x {elem_width}B)",
            )
        if pos + 4 <= limit:
            return (
                ".array-data",
                avail_units,
                insns[pos:limit].hex(),
                "(truncated)",
            )
    return None


@dataclass
class Instruction:
    """A single decoded Dalvik instruction."""

    offset: int
    opcode: int
    mnemonic: str
    size: int
    string_idx: int | None = None
    type_idx: int | None = None
    method_idx: int | None = None
    field_idx: int | None = None


class DalvikDecoder:
    """Decodes raw Dalvik ``insns`` bytes into :class:`Instruction` records.

    By default (``full_isa=False``), uses the compact 43-opcode :data:`OPCODE_TABLE`
    for backward compatibility. Pass ``full_isa=True`` (used by :class:`XrefBuilder`)
    to enable full 256-opcode format widths so multi-word instructions (``const/16``,
    ``const``, ``const-wide``, ``if-*``, ``goto/*``, ``45cc``, ``4rcc``) never
    desynchronize subsequent instruction offsets. Both modes skip variable-width
    ``0x0100`` / ``0x0200`` / ``0x0300`` switch and array data payloads cleanly.
    """

    def __init__(self, *, full_isa: bool = False) -> None:
        self._table = FULL_OPCODE_TABLE if full_isa else OPCODE_TABLE
        self._sizes = FULL_FORMAT_SIZES if full_isa else FORMAT_SIZES

    def decode_one(self, insns: bytes, pos: int, limit: int | None = None) -> Instruction:
        """Decode a single instruction starting at byte offset ``pos``."""
        eff_limit = len(insns) if limit is None else min(len(insns), limit)
        if pos + 2 <= eff_limit:
            unit0 = int.from_bytes(insns[pos : pos + 2], "little")
            if unit0 in (0x0100, 0x0200, 0x0300):
                measured = _measure_payload(insns, pos, eff_limit, unit0)
                if measured is not None:
                    mnemonic, units, _hex, _ops = measured
                    return Instruction(offset=pos, opcode=0x00, mnemonic=mnemonic, size=units)

        opcode = insns[pos]
        entry = self._table.get(opcode)
        if entry is None:
            return Instruction(offset=pos, opcode=opcode, mnemonic=f"op_{opcode:02X}", size=1)

        mnemonic, fmt, ref_kind = entry
        size = self._sizes[fmt]
        kwargs: dict[str, int] = {}

        if ref_kind in (_STRING, _TYPE, _METHOD, _FIELD):
            width = 4 if fmt == "31c" else 2
            idx = self._read_uint(insns, pos + 2, width, eff_limit)
            if idx is not None:
                kwargs[f"{ref_kind}_idx"] = idx

        return Instruction(offset=pos, opcode=opcode, mnemonic=mnemonic, size=size, **kwargs)

    @staticmethod
    def _read_uint(data: bytes, pos: int, width: int, limit: int | None = None) -> int | None:
        bound = len(data) if limit is None else min(len(data), limit)
        if pos + width > bound:
            return None
        return int.from_bytes(data[pos : pos + width], "little")

    def decode(self, insns: bytes, insns_size: int) -> list[Instruction]:
        """Decode a full instruction stream bounded by ``min(len(insns), insns_size * 2)``."""
        instructions: list[Instruction] = []
        limit = min(len(insns), max(0, insns_size) * 2)
        pos = 0
        while pos < limit:
            insn = self.decode_one(insns, pos, limit=limit)
            instructions.append(insn)
            step = insn.size * 2
            if step <= 0:
                break
            pos += step
        return instructions


@dataclass
class DecodedInstruction:
    """Rich decoded Dalvik instruction for UI/CLI disassembly preview."""

    offset: int
    opcode: int
    mnemonic: str
    size: int
    raw_hex: str
    operands: str = ""
    resolved_ref: str = ""
    ref_kind: str | None = None
    ref_idx: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "offset": self.offset,
            "offset_hex": f"{self.offset:04x}",
            "opcode": self.opcode,
            "mnemonic": self.mnemonic,
            "size": self.size,
            "raw_hex": self.raw_hex,
            "operands": self.operands,
            "resolved_ref": self.resolved_ref,
            "ref_kind": self.ref_kind,
            "ref_idx": self.ref_idx,
        }


class FullDalvikDisassembler:
    """Complete 256-opcode Dalvik disassembler with smali-style formatting."""

    def disassemble(
        self,
        insns: bytes,
        insns_size: int,
        dex: Any = None,
        max_insns: int = 500,
    ) -> list[DecodedInstruction]:
        results: list[DecodedInstruction] = []
        limit = min(len(insns), max(0, insns_size) * 2)
        pos = 0
        while pos < limit and len(results) < max_insns:
            unit0 = (
                int.from_bytes(insns[pos : pos + 2], "little")
                if pos + 2 <= limit
                else insns[pos]
            )
            if unit0 in (0x0100, 0x0200, 0x0300) and pos + 4 <= limit:
                payload_insn = self._decode_payload(insns, pos, limit, unit0)
                if payload_insn is not None:
                    results.append(payload_insn)
                    pos += payload_insn.size * 2
                    continue

            opcode = insns[pos]
            entry = FULL_OPCODE_TABLE.get(opcode)
            if entry is None:
                raw = insns[pos : min(pos + 2, limit)].hex()
                results.append(
                    DecodedInstruction(
                        offset=pos,
                        opcode=opcode,
                        mnemonic=f"op_{opcode:02X}",
                        size=1,
                        raw_hex=raw,
                    )
                )
                pos += 2
                continue

            mnemonic, fmt, ref_kind = entry
            size = FULL_FORMAT_SIZES[fmt]
            byte_len = min(size * 2, limit - pos)
            chunk = insns[pos : pos + byte_len]
            operands, ref_idx, proto_idx = self._format_operands_ext(
                opcode, fmt, chunk, pos, ref_kind
            )
            resolved = (
                self._resolve_ref(dex, ref_kind, ref_idx)
                if (dex is not None and ref_kind and ref_idx is not None)
                else ""
            )
            if proto_idx is not None:
                proto_str = self._resolve_proto_only(dex, proto_idx)
                resolved = f"{resolved}, {proto_str}" if resolved else proto_str
            if resolved:
                operands = f"{operands}, {resolved}" if operands else resolved

            results.append(
                DecodedInstruction(
                    offset=pos,
                    opcode=opcode,
                    mnemonic=mnemonic,
                    size=size,
                    raw_hex=chunk.hex(),
                    operands=operands,
                    resolved_ref=resolved,
                    ref_kind=ref_kind,
                    ref_idx=ref_idx,
                )
            )
            pos += size * 2
        return results

    @staticmethod
    def _decode_payload(
        insns: bytes, pos: int, limit: int, ident: int
    ) -> DecodedInstruction | None:
        measured = _measure_payload(insns, pos, limit, ident)
        if measured is None:
            return None
        mnemonic, units, preview, operands = measured
        return DecodedInstruction(
            offset=pos,
            opcode=0x00,
            mnemonic=mnemonic,
            size=units,
            raw_hex=preview,
            operands=operands,
        )

    @classmethod
    def _format_operands(
        cls, fmt: str, chunk: bytes, pos: int, ref_kind: str | None
    ) -> tuple[str, int | None]:
        opcode = chunk[0] if chunk else 0
        ops, ref_idx, _proto_idx = cls._format_operands_ext(opcode, fmt, chunk, pos, ref_kind)
        return ops, ref_idx

    @staticmethod
    def _format_operands_ext(
        opcode: int, fmt: str, chunk: bytes, pos: int, ref_kind: str | None
    ) -> tuple[str, int | None, int | None]:
        del ref_kind
        n = len(chunk)
        b1 = chunk[1] if n > 1 else 0

        def u16(o: int) -> int:
            return int.from_bytes(chunk[o : o + 2], "little") if o + 2 <= n else 0

        def u32(o: int) -> int:
            return int.from_bytes(chunk[o : o + 4], "little") if o + 4 <= n else 0

        if fmt == "10x":
            return "", None, None
        if fmt == "11x":
            return f"v{b1}", None, None
        if fmt == "12x":
            return f"v{b1 & 0xF}, v{b1 >> 4}", None, None
        if fmt == "11n":
            lit = _signed(b1 >> 4, 4)
            return f"v{b1 & 0xF}, #{lit}", None, None
        if fmt == "10t":
            target = pos + _signed(b1, 8) * 2
            return _format_branch_target(target), None, None
        if fmt == "20t":
            target = pos + _signed(u16(2), 16) * 2
            return _format_branch_target(target), None, None
        if fmt == "30t":
            target = pos + _signed(u32(2), 32) * 2
            return _format_branch_target(target), None, None
        if fmt == "22x":
            return f"v{b1}, v{u16(2)}", None, None
        if fmt == "32x":
            return f"v{u16(2)}, v{u16(4)}", None, None
        if fmt == "21s":
            return f"v{b1}, #{_signed(u16(2), 16)}", None, None
        if fmt == "21h":
            shift = 48 if opcode == 0x19 else 16
            shifted = _signed(u16(2), 16) << shift
            return f"v{b1}, #{shifted:#x}", None, None
        if fmt == "21t":
            target = pos + _signed(u16(2), 16) * 2
            return f"v{b1}, {_format_branch_target(target)}", None, None
        if fmt == "22t":
            target = pos + _signed(u16(2), 16) * 2
            return f"v{b1 & 0xF}, v{b1 >> 4}, {_format_branch_target(target)}", None, None
        if fmt == "22s":
            return f"v{b1 & 0xF}, v{b1 >> 4}, #{_signed(u16(2), 16)}", None, None
        if fmt == "22b":
            cc = chunk[2] if n > 2 else 0
            lit = _signed(chunk[3], 8) if n > 3 else 0
            return f"v{b1}, v{cc}, #{lit}", None, None
        if fmt == "23x":
            bb = chunk[2] if n > 2 else 0
            cc = chunk[3] if n > 3 else 0
            return f"v{b1}, v{bb}, v{cc}", None, None
        if fmt == "31i":
            return f"v{b1}, #{_signed(u32(2), 32)}", None, None
        if fmt == "31t":
            target = pos + _signed(u32(2), 32) * 2
            return f"v{b1}, {_format_branch_target(target)}", None, None
        if fmt == "51l":
            if n >= 10:
                val = int.from_bytes(chunk[2:10], "little", signed=True)
                return f"v{b1}, #{val:#x}", None, None
            return f"v{b1}, #<truncated>", None, None
        if fmt == "21c":
            idx = u16(2) if n >= 4 else None
            return f"v{b1}", idx, None
        if fmt == "31c":
            idx = u32(2) if n >= 6 else None
            return f"v{b1}", idx, None
        if fmt == "22c":
            idx = u16(2) if n >= 4 else None
            return f"v{b1 & 0xF}, v{b1 >> 4}", idx, None
        if fmt in ("35c", "45cc"):
            count = b1 >> 4
            g_reg = b1 & 0xF
            idx = u16(2) if n >= 4 else None
            regs_word = u16(4) if n >= 6 else 0
            proto_idx = u16(6) if (fmt == "45cc" and n >= 8) else None
            all_regs = [
                regs_word & 0xF,
                (regs_word >> 4) & 0xF,
                (regs_word >> 8) & 0xF,
                (regs_word >> 12) & 0xF,
                g_reg,
            ]
            reg_list = ", ".join(f"v{r}" for r in all_regs[: min(count, 5)])
            return f"{{{reg_list}}}", idx, proto_idx
        if fmt in ("3rc", "4rcc"):
            count = b1
            idx = u16(2) if n >= 4 else None
            start = u16(4) if n >= 6 else 0
            proto_idx = u16(6) if (fmt == "4rcc" and n >= 8) else None
            end = start + max(0, count - 1)
            reg_str = f"{{v{start} .. v{end}}}" if count > 0 else "{}"
            return reg_str, idx, proto_idx
        return "", None, None

    @staticmethod
    def _resolve_proto_only(dex: Any, proto_idx: int) -> str:
        if dex is not None and hasattr(dex, "get_proto"):
            _shorty, ret_type, params = dex.get_proto(proto_idx)
            if ret_type or params:
                return f"({''.join(params)}){ret_type or 'V'}"
        return f"proto@{proto_idx}"

    @classmethod
    def _resolve_ref(cls, dex: Any, ref_kind: str | None, ref_idx: int | None) -> str:
        if ref_kind is None or ref_idx is None:
            return ""
        if dex is None:
            return f"{ref_kind}@{ref_idx}"
        if ref_kind == _STRING:
            val = dex.get_string(ref_idx)
            if val is None:
                return f"string@{ref_idx}"
            escaped = (
                val.replace("\\", "\\\\")
                .replace("\n", "\\n")
                .replace("\r", "\\r")
                .replace('"', '\\"')
            )
            if len(escaped) > 96:
                escaped = escaped[:93] + "..."
            return f'"{escaped}"'
        if ref_kind == _TYPE:
            return dex.get_type_name(ref_idx) or f"type@{ref_idx}"
        if ref_kind == _METHOD:
            if hasattr(dex, "get_method_signature"):
                cls_name, name, proto = dex.get_method_signature(ref_idx)
                if cls_name or name:
                    return f"{cls_name or ''}->{name or ''}{proto}"
            cls_name, name = dex.get_method_full(ref_idx)
            if cls_name or name:
                return f"{cls_name or ''}->{name or ''}"
            return f"method@{ref_idx}"
        if ref_kind == _FIELD:
            if hasattr(dex, "get_field_detail"):
                cls_name, name, ftype = dex.get_field_detail(ref_idx)
                if cls_name or name:
                    return f"{cls_name or ''}->{name or ''}:{ftype or ''}"
            cls_name, name = dex.get_field_full(ref_idx)
            if cls_name or name:
                return f"{cls_name or ''}->{name or ''}"
            return f"field@{ref_idx}"
        if ref_kind == _PROTO:
            return cls._resolve_proto_only(dex, ref_idx)
        if ref_kind == _CALL_SITE:
            return f"call_site@{ref_idx}"
        if ref_kind == _METHOD_HANDLE:
            return f"method_handle@{ref_idx}"
        return ""
