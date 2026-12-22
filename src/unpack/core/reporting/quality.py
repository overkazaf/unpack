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
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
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

            stats["methods_with_code"] += 1

            insns_off = code_off + 16
            if code_off < HEADER_SIZE or insns_off > data_len or code_off + 16 > data_len:
                continue
            insns_size = struct.unpack_from("<I", data, code_off + 12)[0]
            if insns_size == 0:
                stats["nop_methods"] += 1
                continue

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


def analyze_dex_file(dex_path: Path) -> dict:
    """Inspect a single DEX file and compute class, method, NOP, and entropy statistics."""
    try:
        data = dex_path.read_bytes()
    except OSError:
        data = b""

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


def evaluate_quality(output_dir: Path, scan_result=None) -> QualityReport:
    """Evaluate all ``*.dex`` files in ``output_dir`` and return a ``QualityReport``."""
    del scan_result  # retained for signature compatibility
    report = QualityReport()
    dex_files = sorted(output_dir.glob("*.dex"))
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
    "analyze_dex_file",
    "evaluate_quality",
    "scan_class_methods",
]
