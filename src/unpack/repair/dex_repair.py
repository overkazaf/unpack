from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from unpack.repair.dex_parser import (
    DEX_MAGIC_035,
    DEX_MAGIC_041,
    ENDIAN_CONSTANT,
    HEADER_SIZE,
    HEADER_SIZE_V41,
    REVERSE_ENDIAN_CONSTANT,
    VALID_HEADER_SIZES,
    VALID_MAGICS,
    ZEROED_MAGIC,
    DexFile,
    DexHeader,
    compute_dex_checksum,
    compute_dex_signature,
    has_valid_dex_header_markers,
    is_cdex,
)
from unpack.repair.verifier import DexVerifier, VerifyResult


@dataclass
class RepairResult:
    success: bool
    actions: list[str] = field(default_factory=list)
    output_path: Path | None = None
    nop_method_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "actions": self.actions,
            "output_path": str(self.output_path) if self.output_path else None,
            "nop_method_count": self.nop_method_count,
        }


@dataclass
class FieldDiff:
    field: str
    before: str
    after: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "field": self.field,
            "before": self.before,
            "after": self.after,
        }


@dataclass
class RepairDiff:
    file: str
    before: VerifyResult
    after: VerifyResult
    repair: RepairResult
    field_diffs: list[FieldDiff] = field(default_factory=list)
    resolved_issues: list[str] = field(default_factory=list)
    remaining_issues: list[str] = field(default_factory=list)
    health_delta: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "repair": self.repair.to_dict(),
            "field_diffs": [d.to_dict() for d in self.field_diffs],
            "resolved_issues": self.resolved_issues,
            "remaining_issues": self.remaining_issues,
            "health_delta": round(self.health_delta, 2),
        }


def _detect_endian_fmt(data: bytes | bytearray) -> str:
    if len(data) < HEADER_SIZE:
        return "<"
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    return ">" if endian_tag == REVERSE_ENDIAN_CONSTANT else "<"


def _extract_header_snapshot(data: bytes) -> dict[str, str]:
    if len(data) < HEADER_SIZE:
        return {"size": str(len(data))}
    fmt = _detect_endian_fmt(data)
    return {
        "magic": (
            data[:8]
            .decode("ascii", errors="replace")
            .replace("\n", "\\n")
            .replace("\x00", "\\0")
        ),
        "checksum": f"{struct.unpack_from(f'{fmt}I', data, 8)[0]:#010x}",
        "signature": data[12:32].hex()[:16],
        "file_size": str(struct.unpack_from(f"{fmt}I", data, 32)[0]),
        "header_size": f"{struct.unpack_from(f'{fmt}I', data, 36)[0]:#x}",
        "map_off": f"{struct.unpack_from(f'{fmt}I', data, 52)[0]:#x}",
        "data_size": str(struct.unpack_from(f"{fmt}I", data, 104)[0]),
        "data_off": f"{struct.unpack_from(f'{fmt}I', data, 108)[0]:#x}",
    }


class DexRepairPipeline:
    def repair(self, dex_path: Path, in_place: bool = False) -> RepairResult:
        actions: list[str] = []
        data = bytearray(dex_path.read_bytes())

        if len(data) < HEADER_SIZE:
            return RepairResult(success=False, actions=["file too small for DEX header"])

        if is_cdex(bytes(data)):
            data, _ = self._convert_cdex(data, actions)

        was_zeroed = bytes(data[:8]) == ZEROED_MAGIC
        if bytes(data[:8]) not in VALID_MAGICS:
            fixed = self._try_fix_magic(data)
            if fixed:
                if was_zeroed:
                    actions.append("recovered zeroed magic bytes (fixed magic bytes)")
                else:
                    actions.append("fixed magic bytes")
            else:
                return RepairResult(success=False, actions=["invalid magic, unfixable"])

        fmt = _detect_endian_fmt(data)
        data = self._fix_header_invariants(data, fmt, actions)

        # Sanitize header bounds BEFORE parsing class_defs/code_items so that
        # anti-parser out-of-bounds table pointers cannot cause bogus CodeItem walks.
        raw_header = DexHeader.parse(bytes(data), fmt)
        data = self._fix_file_size(data, raw_header, fmt, actions)
        data = self._fix_link_bounds(data, fmt, actions)
        data = self._fix_section_bounds(data, fmt, actions)
        data = self._fix_truncated_class_defs(data, fmt, actions)

        refreshed_header = DexHeader.parse(bytes(data), fmt)
        data = self._fix_map_off(data, refreshed_header, fmt, actions)

        try:
            dex = DexFile.parse(bytes(data))
        except Exception as e:
            return RepairResult(success=False, actions=[f"parse failed: {e}"])

        data = self._fix_code_item_alignment(data, dex, actions)
        code_item_offsets = [(ci.offset, ci.insns_size) for ci in dex.code_items]
        data = self._fix_debug_info_offsets(data, code_item_offsets, len(data), actions, fmt=fmt)

        nop_count = self._detect_nop_methods(dex, actions)

        data = self._fix_signature(data, actions)
        data = self._fix_checksum(data, fmt, actions)

        if not actions:
            actions.append("no repairs needed")

        out_path = dex_path if in_place else dex_path.with_name(dex_path.stem + "_repaired.dex")

        out_path.write_bytes(bytes(data))

        return RepairResult(
            success=True,
            actions=actions,
            output_path=out_path,
            nop_method_count=nop_count,
        )

    def repair_with_diff(self, dex_path: Path, in_place: bool = False) -> RepairDiff:
        """Verify before repair, run repair, verify after, and compute structured diff."""
        verifier = DexVerifier()
        before_bytes = dex_path.read_bytes()
        before_verify = verifier.verify_bytes(before_bytes)
        before_snap = _extract_header_snapshot(before_bytes)

        repair_result = self.repair(dex_path, in_place=in_place)

        if (
            repair_result.success
            and repair_result.output_path
            and repair_result.output_path.exists()
        ):
            after_bytes = repair_result.output_path.read_bytes()
            after_verify = verifier.verify_bytes(after_bytes)
            after_snap = _extract_header_snapshot(after_bytes)
        else:
            after_verify = before_verify
            after_snap = before_snap

        field_diffs: list[FieldDiff] = []
        for key in sorted(set(before_snap) | set(after_snap)):
            b_val = before_snap.get(key, "")
            a_val = after_snap.get(key, "")
            if b_val != a_val:
                field_diffs.append(FieldDiff(field=key, before=b_val, after=a_val))

        after_set = set(after_verify.issues)
        resolved = [i for i in before_verify.issues if i not in after_set]
        remaining = list(after_verify.issues)
        delta = round(after_verify.health_score - before_verify.health_score, 2)

        return RepairDiff(
            file=dex_path.name,
            before=before_verify,
            after=after_verify,
            repair=repair_result,
            field_diffs=field_diffs,
            resolved_issues=resolved,
            remaining_issues=remaining,
            health_delta=delta,
        )

    @staticmethod
    def _convert_cdex(data: bytearray, actions: list[str]) -> tuple[bytearray, bool]:
        version = bytes(data[4:7])
        actions.append(
            f"detected CompactDex (version {version.decode('ascii', errors='replace')})"
        )
        data[0:8] = DEX_MAGIC_035
        # CompactDex frequently stores a larger extended header_size (e.g. 0x78+);
        # normalize header_size to standard 0x70 if endian_tag is valid.
        fmt = _detect_endian_fmt(data)
        hsize = struct.unpack_from(f"{fmt}I", data, 36)[0]
        if hsize != HEADER_SIZE:
            struct.pack_into(f"{fmt}I", data, 36, HEADER_SIZE)
        actions.append("converted CDEX -> standard DEX (magic replacement)")
        return data, True

    @staticmethod
    def _try_fix_magic(data: bytearray) -> bool:
        """Recover wiped or damaged DEX magic bytes ONLY when DEX structural markers match.

        Handles:
        1. Partial ``dex\\n`` prefix with damaged/non-standard version bytes.
        2. Memory-dumped DEX headers whose 8-byte magic was zeroed (``00..00``) or
           spoofed by a packer while ``header_size`` (``0x70``/``0x78``) and
           ``endian_tag`` (``0x12345678``/``0x78563412``) confirm a genuine DEX header.

        Refuses to overwrite arbitrary non-DEX files (ELF, ZIP, PNG, random data).
        """
        if len(data) < HEADER_SIZE:
            return False
        if data[:4] == b"dex\n":
            ver = bytes(data[4:7])
            if ver in (b"035", b"036", b"037", b"038", b"039", b"040", b"041"):
                data[7:8] = b"\x00"
            else:
                data[4:8] = b"035\x00"
            return True

        valid_markers, _fmt, hsize = has_valid_dex_header_markers(data)
        if valid_markers:
            data[:8] = DEX_MAGIC_041 if hsize == HEADER_SIZE_V41 else DEX_MAGIC_035
            return True

        return False

    @staticmethod
    def _fix_header_invariants(data: bytearray, fmt: str, actions: list[str]) -> bytearray:
        """Ensure endian_tag and header_size match DEX specifications on anti-parser files."""
        endian_val = struct.unpack_from(f"{fmt}I", data, 40)[0]
        expected_endian = ENDIAN_CONSTANT
        if endian_val not in (ENDIAN_CONSTANT, REVERSE_ENDIAN_CONSTANT):
            struct.pack_into("<I", data, 40, expected_endian)
            actions.append(f"fixed corrupt endian_tag: {endian_val:#x} -> {expected_endian:#x}")

        hsize = struct.unpack_from(f"{fmt}I", data, 36)[0]
        expected_hsize = HEADER_SIZE_V41 if bytes(data[:8]) == DEX_MAGIC_041 and hsize == HEADER_SIZE_V41 else HEADER_SIZE
        if hsize not in VALID_HEADER_SIZES or hsize > len(data):
            struct.pack_into(f"{fmt}I", data, 36, expected_hsize)
            actions.append(f"fixed invalid header_size: {hsize:#x} -> {expected_hsize:#x}")

        return data

    @staticmethod
    def _fix_file_size(
        data: bytearray, header: DexHeader, fmt: str, actions: list[str]
    ) -> bytearray:
        actual = len(data)
        if header.file_size != actual:
            struct.pack_into(f"{fmt}I", data, 32, actual)
            actions.append(f"fixed file_size: {header.file_size} -> {actual}")

        eff_hsize = struct.unpack_from(f"{fmt}I", data, 36)[0]
        if eff_hsize not in VALID_HEADER_SIZES:
            eff_hsize = HEADER_SIZE

        data_off_valid = (
            eff_hsize <= header.data_off <= actual
            and header.data_off + header.data_size <= actual
            and (header.data_size > 0 or actual == eff_hsize)
        )
        if not data_off_valid:
            if eff_hsize <= header.data_off < actual:
                expected_data_off = header.data_off
            else:
                expected_data_off = eff_hsize
            expected_data_size = max(0, actual - expected_data_off)
            struct.pack_into(f"{fmt}I", data, 104, expected_data_size)
            struct.pack_into(f"{fmt}I", data, 108, expected_data_off)
            actions.append(
                f"fixed data_size/data_off: "
                f"{header.data_size}/{header.data_off} -> "
                f"{expected_data_size}/{expected_data_off}"
            )

        return data

    @staticmethod
    def _fix_link_bounds(data: bytearray, fmt: str, actions: list[str]) -> bytearray:
        file_len = len(data)
        link_size = struct.unpack_from(f"{fmt}I", data, 44)[0]
        link_off = struct.unpack_from(f"{fmt}I", data, 48)[0]
        if link_size == 0 and link_off != 0 and link_off >= file_len:
            struct.pack_into(f"{fmt}I", data, 48, 0)
            actions.append(f"zeroed dangling link_off: {link_off:#x}")
        elif link_size > 0 and (link_off < HEADER_SIZE or link_off + link_size > file_len):
            struct.pack_into(f"{fmt}I", data, 44, 0)
            struct.pack_into(f"{fmt}I", data, 48, 0)
            actions.append(
                f"zeroed out-of-bounds link section: size={link_size}, off={link_off:#x}"
            )
        return data

    # Map item type codes matching header sections: type_code -> (size_off, off_off)
    _MAP_HEADER_SYNC: dict[int, tuple[int, int]] = {
        0x0000: (-1, 0),      # TYPE_HEADER_ITEM (size=1, off=0)
        0x0001: (56, 60),     # TYPE_STRING_ID_ITEM
        0x0002: (64, 68),     # TYPE_TYPE_ID_ITEM
        0x0003: (72, 76),     # TYPE_PROTO_ID_ITEM
        0x0004: (80, 84),     # TYPE_FIELD_ID_ITEM
        0x0005: (88, 92),     # TYPE_METHOD_ID_ITEM
        0x0006: (96, 100),    # TYPE_CLASS_DEF_ITEM
    }

    @staticmethod
    def _fix_map_off(
        data: bytearray, header: DexHeader, fmt: str, actions: list[str]
    ) -> bytearray:
        map_off = header.map_off
        if map_off == 0:
            return data

        file_len = len(data)
        min_sec_off = header.header_size if header.header_size in VALID_HEADER_SIZES else HEADER_SIZE
        if map_off < min_sec_off or map_off + 4 > file_len:
            struct.pack_into(f"{fmt}I", data, 52, 0)
            actions.append(f"zeroed invalid map_off: {map_off:#x}")
            return data

        map_size = struct.unpack_from(f"{fmt}I", data, map_off)[0]
        map_entry_size = 12
        expected_end = map_off + 4 + map_size * map_entry_size
        if map_size == 0 or map_size > 128 or expected_end > file_len:
            struct.pack_into(f"{fmt}I", data, 52, 0)
            actions.append(
                f"zeroed corrupt map_off: {map_off:#x} "
                f"(map_size={map_size}, would need {expected_end} bytes)"
            )
            return data

        # Validate & synchronize individual map_item entries against the repaired header
        synced_items = 0
        for idx in range(map_size):
            e_off = map_off + 4 + idx * map_entry_size
            type_code, _unused, item_sz, item_off = struct.unpack_from(
                f"{fmt}HHII", data, e_off
            )
            if type_code in DexRepairPipeline._MAP_HEADER_SYNC:
                sz_off, of_off = DexRepairPipeline._MAP_HEADER_SYNC[type_code]
                if sz_off == -1:
                    exp_sz, exp_off = 1, 0
                else:
                    exp_sz = struct.unpack_from(f"{fmt}I", data, sz_off)[0]
                    exp_off = struct.unpack_from(f"{fmt}I", data, of_off)[0]
                if (item_sz, item_off) != (exp_sz, exp_off):
                    struct.pack_into(f"{fmt}II", data, e_off + 4, exp_sz, exp_off)
                    synced_items += 1
                    item_sz, item_off = exp_sz, exp_off

            if item_sz > 0 and item_off >= file_len:
                # Unsalvageable map_list entry pointing past EOF -> zero map_off cleanly
                struct.pack_into(f"{fmt}I", data, 52, 0)
                actions.append(
                    f"zeroed corrupt map_off: {map_off:#x} "
                    f"(entry[{idx}] type={type_code:#x} off={item_off:#x} >= EOF)"
                )
                return data

        if synced_items > 0:
            actions.append(f"synchronized {synced_items} map_list entry header count/offset(s)")

        return data

    # (name, size_off, off_off, entry_size) for each DEX header section table.
    _SECTION_FIELDS = (
        ("string_ids", 56, 60, 4),
        ("type_ids", 64, 68, 4),
        ("proto_ids", 72, 76, 12),
        ("field_ids", 80, 84, 8),
        ("method_ids", 88, 92, 8),
        ("class_defs", 96, 100, 32),
    )

    @staticmethod
    def _fix_section_bounds(
        data: bytearray, fmt: str, actions: list[str]
    ) -> bytearray:
        """Zero out any header section (size, off) pair whose span overlaps
        the DEX header or runs past the end of the file.
        """
        file_len = len(data)
        hsize = struct.unpack_from(f"{fmt}I", data, 36)[0]
        min_sec_off = hsize if hsize in VALID_HEADER_SIZES else HEADER_SIZE

        for name, size_off, off_off, entry_size in DexRepairPipeline._SECTION_FIELDS:
            size = struct.unpack_from(f"{fmt}I", data, size_off)[0]
            off = struct.unpack_from(f"{fmt}I", data, off_off)[0]
            if size == 0:
                if off >= file_len:
                    struct.pack_into(f"{fmt}I", data, off_off, 0)
                    actions.append(f"zeroed dangling {name}_off={off:#x} with size=0")
                continue

            end = off + size * entry_size
            if off < min_sec_off or off >= file_len or end > file_len:
                struct.pack_into(f"{fmt}I", data, size_off, 0)
                struct.pack_into(f"{fmt}I", data, off_off, 0)
                actions.append(
                    f"zeroed out-of-bounds {name} section bounds: "
                    f"size={size}, off={off:#x} (needs {end} bytes, file_len={file_len})"
                )

        return data

    @staticmethod
    def _fix_truncated_class_defs(
        data: bytearray, fmt: str, actions: list[str]
    ) -> bytearray:
        """Walk class_defs entries and zero any interfaces_off / annotations_off /
        class_data_off / static_values_off pointer that lies inside the header or past EOF.
        """
        file_len = len(data)
        class_defs_size = struct.unpack_from(f"{fmt}I", data, 96)[0]
        class_defs_off = struct.unpack_from(f"{fmt}I", data, 100)[0]
        if class_defs_size == 0 or class_defs_off < HEADER_SIZE or class_defs_off >= file_len:
            return data

        entry_size = 32
        pointer_fields = (
            ("interfaces_off", 12),
            ("annotations_off", 20),
            ("class_data_off", 24),
            ("static_values_off", 28),
        )

        max_entries = min(class_defs_size, (file_len - class_defs_off) // entry_size)
        for i in range(max_entries):
            entry_off = class_defs_off + i * entry_size
            if entry_off + entry_size > file_len:
                break

            for field_name, field_rel_off in pointer_fields:
                ptr_off = entry_off + field_rel_off
                value = struct.unpack_from(f"{fmt}I", data, ptr_off)[0]
                if value != 0 and (value < HEADER_SIZE or value >= file_len):
                    struct.pack_into(f"{fmt}I", data, ptr_off, 0)
                    actions.append(
                        f"zeroed truncated class_def[{i}] {field_name} pointer: "
                        f"{value:#x} (valid range {HEADER_SIZE:#x}..{file_len:#x})"
                    )

        return data

    @staticmethod
    def _fix_debug_info_offsets(
        data: bytearray,
        code_item_offsets: list[tuple[int, int]],
        file_len: int,
        actions: list[str],
        fmt: str = "<",
    ) -> bytearray:
        """Zero any CodeItem's debug_info_off that points inside the header or past EOF."""
        for ci_offset, _insns_size in code_item_offsets:
            debug_info_ptr = ci_offset + 8
            if ci_offset < HEADER_SIZE or debug_info_ptr + 4 > len(data):
                continue

            debug_info_off = struct.unpack_from(f"{fmt}I", data, debug_info_ptr)[0]
            if debug_info_off != 0 and (debug_info_off < HEADER_SIZE or debug_info_off >= file_len):
                struct.pack_into(f"{fmt}I", data, debug_info_ptr, 0)
                actions.append(
                    f"zeroed out-of-bounds debug_info_off at code_item {ci_offset:#x}: "
                    f"{debug_info_off:#x} >= file_len {file_len}"
                )

        return data

    @staticmethod
    def _detect_nop_methods(dex: DexFile, actions: list[str]) -> int:
        nop_count = 0
        for method in dex.all_methods:
            if method.code_item and method.code_item.insns_size > 0 and method.code_item.is_nop_only:
                nop_count += 1

        if nop_count > 0:
            actions.append(
                f"detected {nop_count} NOP-only method(s) "
                f"(likely still-encrypted extracted methods)"
            )
        return nop_count

    @staticmethod
    def _fix_code_item_alignment(
        data: bytearray, dex: DexFile, actions: list[str]
    ) -> bytearray:
        misaligned = sum(1 for item in dex.code_items if item.offset % 4 != 0)
        if misaligned > 0:
            actions.append(
                f"warning: {misaligned} CodeItem(s) not 4-byte aligned "
                f"(in-place alignment not applied — may need re-layout)"
            )
        return data

    @staticmethod
    def _fix_signature(data: bytearray, actions: list[str]) -> bytearray:
        current_sig = bytes(data[12:32])
        computed_sig = compute_dex_signature(data)
        if current_sig != computed_sig:
            data[12:32] = computed_sig
            actions.append("fixed SHA-1 signature")
        return data

    @staticmethod
    def _fix_checksum(data: bytearray, fmt: str, actions: list[str]) -> bytearray:
        current = struct.unpack_from(f"{fmt}I", data, 8)[0]
        computed = compute_dex_checksum(data)
        if current != computed:
            struct.pack_into(f"{fmt}I", data, 8, computed)
            actions.append(f"fixed Adler32 checksum: {current:#010x} -> {computed:#010x}")
        return data
