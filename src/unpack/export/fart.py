from __future__ import annotations

import base64
import re
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from unpack.repair.dex_parser import DexFile

_SAFE_STEM_RE = re.compile(r"[^A-Za-z0-9._-]+")
_FART_TEXT_KV_RE = re.compile(r"(\w+):([^;}]+)")


def _sanitize_stem(stem: str) -> str:
    cleaned = _SAFE_STEM_RE.sub("_", stem).strip("._")
    return cleaned or "classes"


@dataclass
class FartBinEntry:
    method_idx: int
    code_off: int
    insns_size: int
    insns: bytes

    def to_bytes(self) -> bytes:
        expected_bytes = self.insns_size * 2
        payload = self.insns[:expected_bytes].ljust(expected_bytes, b"\x00")
        header = struct.pack("<III", self.method_idx, self.code_off, self.insns_size)
        return header + payload

    @staticmethod
    def from_bytes(data: bytes, offset: int = 0) -> FartBinEntry:
        if offset < 0 or len(data) - offset < 12:
            raise ValueError("Truncated FART .bin entry header (need >= 12 bytes)")
        idx, off, sz = struct.unpack_from("<III", data, offset)
        byte_len = sz * 2
        start = offset + 12
        if start + byte_len > len(data):
            raise ValueError(
                f"Truncated FART .bin entry payload: need {byte_len} bytes, "
                f"have {len(data) - start}"
            )
        insns = data[start : start + byte_len]
        return FartBinEntry(method_idx=idx, code_off=off, insns_size=sz, insns=insns)

    @staticmethod
    def iter_entries(data: bytes) -> list[FartBinEntry]:
        """Parse a concatenated multi-method ``*_fart.bin`` binary stream."""
        entries: list[FartBinEntry] = []
        pos = 0
        n = len(data)
        while pos < n:
            entry = FartBinEntry.from_bytes(data, pos)
            entries.append(entry)
            pos += 12 + entry.insns_size * 2
        return entries


def parse_fart_text_entries(text: str) -> list[dict[str, Any]]:
    """Parse official FART / Frida-FART ``{name:...;method_idx:...;ins:<base64>}`` lines.

    Supports both full 16-byte-header ``CodeItem`` base64 payloads (standard FART
    ART runtime dump) and raw ``insns`` base64/hex payloads.
    """
    parsed: list[dict[str, Any]] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        kv = dict(_FART_TEXT_KV_RE.findall(line))
        if not kv or "ins" not in kv:
            continue

        raw_ins = kv["ins"].strip()
        try:
            blob = base64.b64decode(raw_ins, validate=True)
        except Exception:
            try:
                blob = bytes.fromhex(raw_ins)
            except ValueError:
                continue

        method_idx = _parse_int(kv.get("method_idx", "-1"), default=-1)
        code_off = _parse_int(kv.get("offset", kv.get("code_off", "0")), default=0)
        declared_ci_len = _parse_int(kv.get("code_item_len", "0"), default=0)

        class_name = ""
        method_name = ""
        sig_text = kv.get("name", "").strip()
        if sig_text:
            class_name, method_name = _parse_fart_method_label(sig_text)

        # Official FART dumps a full CodeItem struct (16-byte header + insns + optional tries):
        # check if header's insns_size matches blob layout.
        registers_size = ins_size = outs_size = 0
        insns = blob
        insns_size = len(blob) // 2
        if len(blob) >= 16:
            r_sz, i_sz, o_sz, t_sz, _dbg, u16_cnt = struct.unpack_from("<4H2I", blob, 0)
            insns_end = 16 + u16_cnt * 2
            if 0 < u16_cnt <= (len(blob) - 16) // 2 and (
                insns_end == len(blob)
                or t_sz > 0
                or declared_ci_len == len(blob)
            ):
                registers_size = r_sz
                ins_size = i_sz
                outs_size = o_sz
                insns_size = u16_cnt
                insns = blob[16:insns_end]

        parsed.append(
            {
                "insns": insns,
                "insns_size": insns_size,
                "registers_size": registers_size,
                "ins_size": ins_size,
                "outs_size": outs_size,
                "code_off": code_off,
                "method_idx": method_idx,
                "class_name": class_name,
                "method_name": method_name,
            }
        )
    return parsed


def _parse_int(raw: str, default: int = 0) -> int:
    s = raw.strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s, 10)
    except ValueError:
        return default


def _parse_fart_method_label(label: str) -> tuple[str, str]:
    """Extract ``(Lpkg/Cls;, methodName)`` from DEX or Java-pretty FART method labels."""
    if "->" in label:
        cls_part, rest = label.split("->", 1)
        meth_part = rest.split("(", 1)[0].strip()
        return cls_part.strip(), meth_part
    # Official FART ArtMethod::PrettyMethod format: "void com.pkg.Main.foo(int)"
    before_paren = label.split("(", 1)[0].strip()
    tokens = before_paren.split()
    qualified = tokens[-1] if tokens else ""
    if "." in qualified:
        cls_java, meth = qualified.rsplit(".", 1)
        return f"L{cls_java.replace('.', '/')};", meth
    return "", qualified


@dataclass
class FartExportResult:
    bin_path: Path
    txt_path: Path
    method_count: int = 0
    skipped_nop_count: int = 0
    skipped_truncated_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "bin_path": str(self.bin_path),
            "txt_path": str(self.txt_path),
            "method_count": self.method_count,
            "skipped_nop_count": self.skipped_nop_count,
            "skipped_truncated_count": self.skipped_truncated_count,
        }


_FART_HDR_PACK = struct.Struct("<III").pack


class FartExporter:
    def export(self, dex_path: Path, output_dir: Path) -> FartExportResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        safe_stem = _sanitize_stem(dex_path.stem)
        bin_path = output_dir / f"{safe_stem}_fart.bin"
        txt_path = output_dir / f"{safe_stem}_fart.txt"

        dex = DexFile.parse(dex_path.read_bytes())
        bin_buf = bytearray()
        txt_lines: list[str] = []
        exported_count = 0
        skipped_nop = 0
        skipped_trunc = 0
        pack_hdr = _FART_HDR_PACK

        for cdef in dex.class_defs:
            cdata = cdef.class_data
            if not cdata:
                continue
            class_name = dex.get_type_name(cdef.class_idx) or f"class_{cdef.class_idx}"
            for mlist in (cdata.direct_methods, cdata.virtual_methods):
                for method in mlist:
                    ci = method.code_item
                    if not ci or ci.insns_size == 0:
                        continue
                    expected_bytes = ci.insns_size * 2
                    if len(ci.insns) < expected_bytes:
                        skipped_trunc += 1
                        continue
                    if ci.is_nop_only:
                        skipped_nop += 1
                        continue

                    bin_buf.extend(pack_hdr(method.method_idx, method.code_off, ci.insns_size))
                    bin_buf.extend(ci.insns[:expected_bytes])
                    exported_count += 1

                    _cls, resolved_name, proto = dex.get_method_signature(method.method_idx)
                    method_name = resolved_name or f"method_{method.method_idx}"
                    txt_lines.append(
                        f"{class_name}->{method_name} "
                        f"signature={proto} "
                        f"method_idx={method.method_idx} "
                        f"code_off=0x{method.code_off:x} "
                        f"insns_size={ci.insns_size} "
                        f"registers={ci.registers_size}"
                    )

        bin_path.write_bytes(bytes(bin_buf))
        txt_path.write_text("\n".join(txt_lines) + ("\n" if txt_lines else ""), encoding="utf-8")

        return FartExportResult(
            bin_path=bin_path,
            txt_path=txt_path,
            method_count=exported_count,
            skipped_nop_count=skipped_nop,
            skipped_truncated_count=skipped_trunc,
        )
