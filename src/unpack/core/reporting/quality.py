"""DEX unpacking quality & method coverage evaluator."""

from __future__ import annotations

import math
import struct
from dataclasses import dataclass, field
from pathlib import Path

from unpack.repair.dex_parser import _uleb128

DEX_MAGIC = b"dex\n"
CDEX_MAGIC = b"cdex"
HEADER_SIZE = 0x70
ENDIAN_CONSTANT = 0x12345678
NOP_INSN = 0x0000
_MAX_CLASS_DEFS = 250_000
_MAX_MEMBERS_PER_CLASS = 100_000


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    total = len(data)
    ent = 0.0
    log2 = math.log2
    for b in range(256):
        c = data.count(b)
        if c:
            p = c / total
            ent -= p * log2(p)
    return round(ent, 3)


def _is_dex_like_header(data: bytes) -> bool:
    if len(data) < HEADER_SIZE:
        return False
    if data[:4] in (DEX_MAGIC, CDEX_MAGIC):
        return True
    # Erased-magic in-memory DEX dump (zeroed first 8 bytes, valid header_size & endian_tag)
    if data[:8] == b"\x00" * 8:
        hsize, endian = struct.unpack_from("<II", data, 0x24)
        return hsize == HEADER_SIZE and endian == ENDIAN_CONSTANT
    return False


@dataclass
class QualityReport:
    dex_count: int = 0
    total_classes: int = 0
    total_methods: int = 0
    methods_with_code: int = 0
    nop_methods: int = 0
    empty_methods: int = 0
    code_coverage: float = 0.0
    score: float = 0.0
    per_dex: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "dex_count": self.dex_count,
            "total_classes": self.total_classes,
            "total_methods": self.total_methods,
            "methods_with_code": self.methods_with_code,
            "nop_methods": self.nop_methods,
            "empty_methods": self.empty_methods,
            "code_coverage": round(self.code_coverage, 4),
            "score": round(self.score, 4),
            "per_dex": self.per_dex,
        }


def scan_class_methods(data: bytes, offset: int, stats: dict) -> None:
    """Scan a single ``class_data_item`` safely and accumulate method health counts."""
    pos = offset
    data_len = len(data)
    if pos <= 0 or pos >= data_len:
        return

    try:
        static_fields_size, pos = _uleb128(data, pos)
        instance_fields_size, pos = _uleb128(data, pos)
        direct_methods_size, pos = _uleb128(data, pos)
        virtual_methods_size, pos = _uleb128(data, pos)
    except (ValueError, IndexError, struct.error):
        return

    total_fields = static_fields_size + instance_fields_size
    method_count = direct_methods_size + virtual_methods_size
    # Clamp against adversarial anti-parser counts (e.g., 0x7FFFFFFF)
    remaining = data_len - pos
    if (
        total_fields < 0
        or method_count < 0
        or total_fields > min(_MAX_MEMBERS_PER_CLASS, remaining)
        or method_count > min(_MAX_MEMBERS_PER_CLASS, remaining)
    ):
        return

    check_code_items = "truncated_code_items" in stats
    seen_code_offs: set[int] | None = stats.get("_seen_code_offs") if check_code_items else None

    try:
        for _ in range(total_fields):
            if pos >= data_len:
                return
            _, pos = _uleb128(data, pos)
            _, pos = _uleb128(data, pos)

        for _ in range(method_count):
            if pos >= data_len:
                return
            _, pos = _uleb128(data, pos)
            _, pos = _uleb128(data, pos)
            code_off, pos = _uleb128(data, pos)

            stats["methods"] += 1
            if code_off == 0:
                stats["empty_methods"] += 1
                continue

            insns_off = code_off + 16
            if code_off < HEADER_SIZE or insns_off > data_len or code_off + 16 > data_len:
                if check_code_items:
                    stats["truncated_code_items"] += 1
                continue

            insns_size = struct.unpack_from("<I", data, code_off + 12)[0]
            if check_code_items and seen_code_offs is not None and code_off not in seen_code_offs:
                seen_code_offs.add(code_off)
                if code_off % 4 != 0:
                    stats["misaligned_code_items"] += 1
                if insns_size < 0 or insns_off + insns_size * 2 > data_len:
                    stats["truncated_code_items"] += 1

            if insns_size == 0:
                stats["methods_with_code"] += 1
                stats["nop_methods"] += 1
                continue

            stats["methods_with_code"] += 1

            insn_bytes = insns_size * 2
            if insn_bytes < 0 or insns_off + insn_bytes > data_len:
                continue

            all_nop = True
            for j in range(0, min(insn_bytes, 64), 2):
                word = struct.unpack_from("<H", data, insns_off + j)[0]
                if word != NOP_INSN:
                    all_nop = False
                    break
            if all_nop and insns_size > 1:
                stats["nop_methods"] += 1
    except (ValueError, IndexError, struct.error):
        return


def analyze_dex_bytes(data: bytes) -> dict:
    """Inspect raw DEX bytes and compute class, method, NOP, and entropy statistics in O(methods) time."""
    stats = {
        "classes": 0,
        "methods": 0,
        "methods_with_code": 0,
        "nop_methods": 0,
        "empty_methods": 0,
        "file_size": len(data),
        "entropy": _shannon_entropy(data[: 2 * 1024 * 1024]),
        "code_coverage": 0.0,
    }

    if not _is_dex_like_header(data):
        return stats

    class_defs_size, class_defs_off = struct.unpack_from("<II", data, 0x60)
    max_possible_classes = max(0, (len(data) - class_defs_off) // 32) if class_defs_off < len(data) else 0
    safe_class_count = min(class_defs_size, max_possible_classes, _MAX_CLASS_DEFS)
    stats["classes"] = safe_class_count

    for i in range(safe_class_count):
        off = class_defs_off + i * 32
        if off + 32 > len(data):
            break
        class_data_off = struct.unpack_from("<I", data, off + 24)[0]
        if class_data_off == 0 or class_data_off >= len(data):
            continue
        scan_class_methods(data, class_data_off, stats)

    if stats["methods"] > 0:
        stats["code_coverage"] = round(stats["methods_with_code"] / stats["methods"], 4)

    return stats


def analyze_dex_file(dex_path: Path) -> dict:
    """Inspect a single DEX file and compute class, method, NOP, and entropy statistics."""
    try:
        data = dex_path.read_bytes()
    except OSError:
        data = b""
    return analyze_dex_bytes(data)


def fast_verify_dex_bytes(data: bytes) -> dict:
    """Fast O(methods) DEX header, Adler32/SHA-1, section bounds & CodeItem health verifier.

    Avoids instantiating tens of thousands of Python method/string objects during
    multi-DEX APK inspection and offline pipeline auditing while computing the
    exact same structural checks and health score as ``DexVerifier``.
    """
    import hashlib
    import zlib

    from unpack.repair.dex_parser import (
        REVERSE_ENDIAN_CONSTANT,
        VALID_HEADER_SIZES,
        VALID_MAGICS,
    )
    from unpack.repair.verifier import DexVerifier

    issues: list[str] = []
    data_len = len(data)
    out_stats: dict = {"file_size": data_len}

    if data_len < HEADER_SIZE:
        issues.append(f"file too small: {data_len} < {HEADER_SIZE}")
        return {"valid": False, "issues": issues, "stats": out_stats, "health_score": 0.0}

    magic = data[:8]
    if magic not in VALID_MAGICS:
        if magic == b"\x00" * 8:
            issues.append("zeroed magic bytes (memory dump header wiped — run 'unpack repair')")
        else:
            issues.append(f"invalid magic: {magic!r}")
    else:
        out_stats["dex_version"] = magic[4:7].decode("ascii", errors="replace")

    if magic[:4] == CDEX_MAGIC:
        issues.append("file is CompactDex (CDEX) — run 'unpack repair' to convert to standard DEX")

    endian_tag = struct.unpack_from("<I", data, 40)[0]
    fmt = "<"
    if endian_tag == REVERSE_ENDIAN_CONSTANT:
        fmt = ">"
    elif endian_tag != ENDIAN_CONSTANT:
        issues.append(f"invalid endian_tag: {endian_tag:#x}")

    declared_header_size = struct.unpack_from(f"{fmt}I", data, 36)[0]
    if declared_header_size not in VALID_HEADER_SIZES or declared_header_size > data_len:
        issues.append(f"invalid header_size: {declared_header_size:#x} (expected 0x70 or 0x78)")

    header_file_size = struct.unpack_from(f"{fmt}I", data, 32)[0]
    if header_file_size != data_len:
        issues.append(f"file_size mismatch: header says {header_file_size}, actual {data_len}")

    stored_checksum = struct.unpack_from(f"{fmt}I", data, 8)[0]
    computed_checksum = zlib.adler32(memoryview(data)[12:]) & 0xFFFFFFFF
    if stored_checksum != computed_checksum:
        issues.append(
            f"checksum mismatch: stored {stored_checksum:#010x}, computed {computed_checksum:#010x}"
        )

    stored_sig = data[12:32]
    computed_sig = hashlib.sha1(memoryview(data)[32:]).digest()
    if stored_sig != computed_sig:
        issues.append("SHA-1 signature mismatch")

    (
        link_size,
        link_off,
        map_off,
        string_ids_size,
        string_ids_off,
        type_ids_size,
        type_ids_off,
        proto_ids_size,
        proto_ids_off,
        field_ids_size,
        field_ids_off,
        method_ids_size,
        method_ids_off,
        class_defs_size,
        class_defs_off,
        data_size,
        data_off,
    ) = struct.unpack_from(f"{fmt}17I", data, 44)

    min_sec_off = declared_header_size if declared_header_size in VALID_HEADER_SIZES else HEADER_SIZE

    if map_off != 0:
        if map_off < min_sec_off or map_off + 4 > data_len:
            issues.append(f"map_off out of bounds: {map_off:#x} (file_size={data_len:#x})")
        else:
            map_size = struct.unpack_from(f"{fmt}I", data, map_off)[0]
            if map_size == 0 or map_size > 64 or map_off + 4 + map_size * 12 > data_len:
                issues.append(f"corrupt map_list at {map_off:#x} (entries={map_size})")
            else:
                for idx in range(map_size):
                    e_off = map_off + 4 + idx * 12
                    _t, _u, i_sz, i_off = struct.unpack_from(f"{fmt}HHII", data, e_off)
                    if i_sz > 0 and i_off >= data_len:
                        issues.append(f"corrupt map_list entry offset out of bounds at {map_off:#x}")
                        break

    section_checks = (
        ("string_ids", string_ids_off, string_ids_size, 4),
        ("type_ids", type_ids_off, type_ids_size, 4),
        ("proto_ids", proto_ids_off, proto_ids_size, 12),
        ("field_ids", field_ids_off, field_ids_size, 8),
        ("method_ids", method_ids_off, method_ids_size, 8),
        ("class_defs", class_defs_off, class_defs_size, 32),
    )
    section_ok = True
    for sname, off, sz, entsz in section_checks:
        if sz > 0:
            end = off + sz * entsz
            if off < min_sec_off or off >= data_len or end > data_len:
                section_ok = False
                issues.append(
                    f"{sname} section out of bounds: off={off:#x}, size={sz}, end={end:#x}, file_size={data_len:#x}"
                )
    if link_size > 0 and (link_off < min_sec_off or link_off + link_size > data_len):
        issues.append(f"link section out of bounds: off={link_off:#x}, size={link_size}")
    if data_size > 0 and (data_off < min_sec_off or data_off + data_size > data_len):
        issues.append(f"data section out of bounds: off={data_off:#x}, size={data_size}")

    out_stats["class_count"] = class_defs_size
    out_stats["method_count"] = method_ids_size
    out_stats["string_count"] = string_ids_size
    out_stats["type_count"] = type_ids_size
    out_stats["field_count"] = field_ids_size
    out_stats["proto_count"] = proto_ids_size

    walk_stats: dict = {
        "methods": 0,
        "methods_with_code": 0,
        "nop_methods": 0,
        "empty_methods": 0,
        "truncated_code_items": 0,
        "misaligned_code_items": 0,
        "_seen_code_offs": set(),
    }
    if section_ok and class_defs_size > 0 and fmt == "<":
        safe_cls = min(class_defs_size, max(0, (data_len - class_defs_off) // 32), _MAX_CLASS_DEFS)
        for i in range(safe_cls):
            c_off = class_defs_off + i * 32
            if c_off + 32 > data_len:
                break
            c_data_off = struct.unpack_from("<I", data, c_off + 24)[0]
            if c_data_off == 0 or c_data_off >= data_len:
                continue
            scan_class_methods(data, c_data_off, walk_stats)

    m_with_code = int(walk_stats["methods_with_code"])
    nop_m = int(walk_stats["nop_methods"])
    trunc_ci = int(walk_stats["truncated_code_items"])
    misalign_ci = int(walk_stats["misaligned_code_items"])
    cov = ((m_with_code - nop_m) / m_with_code) if m_with_code > 0 else 0.0

    out_stats["encoded_methods"] = int(walk_stats["methods"])
    out_stats["methods_with_code"] = m_with_code
    out_stats["abstract_or_native_methods"] = int(walk_stats["empty_methods"])
    out_stats["nop_only_methods"] = nop_m
    out_stats["truncated_code_items"] = trunc_ci
    out_stats["misaligned_code_items"] = misalign_ci
    out_stats["code_coverage"] = cov

    if trunc_ci > 0:
        issues.append(f"{trunc_ci} CodeItem(s) have truncated instruction streams")
    if nop_m > 0:
        issues.append(f"{nop_m} method(s) contain only NOP instructions (likely still-encrypted)")

    health = DexVerifier._compute_health(issues, cov if m_with_code > 0 else 1.0)
    structural_issues = [iss for iss in issues if "contain only NOP instructions" not in iss]
    return {
        "valid": len(issues) == 0,
        "needs_structural_repair": len(structural_issues) > 0 or misalign_ci > 0,
        "issues": issues,
        "stats": out_stats,
        "health_score": health,
    }


def evaluate_quality(output_dir: Path, scan_result=None) -> QualityReport:
    """Evaluate all ``*.dex`` files in ``output_dir`` and return a ``QualityReport``."""
    from unpack.utils.apk import natural_dex_sort_key

    del scan_result  # retained for signature compatibility
    report = QualityReport()
    raw_dex_files = sorted(output_dir.glob("*.dex"), key=lambda p: natural_dex_sort_key(p.name))
    names_set = {p.name for p in raw_dex_files}
    # When both <stem>.dex and <stem>_repaired.dex exist in output_dir, evaluate the
    # repaired artifact rather than double-counting both files.
    dex_files = [
        p
        for p in raw_dex_files
        if p.name.endswith("_repaired.dex") or f"{p.stem}_repaired.dex" not in names_set
    ]
    report.dex_count = len(dex_files)

    for dex_path in dex_files:
        stats = analyze_dex_file(dex_path)
        report.per_dex.append({"file": dex_path.name, **stats})
        report.total_classes += stats["classes"]
        report.total_methods += stats["methods"]
        report.methods_with_code += stats["methods_with_code"]
        report.nop_methods += stats["nop_methods"]
        report.empty_methods += stats["empty_methods"]

    if report.total_methods > 0:
        report.code_coverage = report.methods_with_code / report.total_methods
        nop_ratio = report.nop_methods / report.total_methods
        report.score = report.code_coverage * (1.0 - nop_ratio)
    elif report.dex_count > 0:
        report.score = 0.5

    return report


__all__ = [
    "CDEX_MAGIC",
    "DEX_MAGIC",
    "HEADER_SIZE",
    "NOP_INSN",
    "QualityReport",
    "analyze_dex_bytes",
    "analyze_dex_file",
    "evaluate_quality",
    "fast_verify_dex_bytes",
    "scan_class_methods",
]
