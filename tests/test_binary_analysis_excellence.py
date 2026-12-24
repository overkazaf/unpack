"""Adversarial hardening & commercial precision tests for DEX/CDEX/OAT repair,
Dalvik disassembly, XRef, VMP/JNI/ELF intelligence, high-signal IOCs, FART grafting,
and zip-slip/zipalign APK repacking.
"""

from __future__ import annotations

import base64
import hashlib
import io
import struct
import subprocess
import sys
import time
import warnings
import zipfile
import zlib
from unittest.mock import patch

import pytest

from unpack.analysis.dex_inspector import DexInspector
from unpack.analysis.disasm import DalvikDecoder, FullDalvikDisassembler
from unpack.analysis.ioc import categorize_string, classify_ioc, is_benign_schema_url
from unpack.analysis.native import NativeAnalyzer
from unpack.analysis.vmp import VmpDetector
from unpack.analysis.xref import XrefBuilder
from unpack.export.fart import FartBinEntry, FartExporter, parse_fart_text_entries
from unpack.repack.repacker import Repacker
from unpack.repair.codeitem_merger import CodeItemMerger, score_bytecode_quality
from unpack.repair.dex_parser import (
    DEX_MAGIC_035,
    DEX_MAGIC_036,
    DEX_MAGIC_037,
    DEX_MAGIC_038,
    DEX_MAGIC_039,
    DEX_MAGIC_040,
    DEX_MAGIC_041,
    DexFile,
    _sleb128,
    _uleb128,
)
from unpack.repair.dex_repair import DexRepairPipeline
from unpack.repair.oat_parser import OatParser
from unpack.repair.reassemble import DexClassLister
from unpack.repair.verifier import DexVerifier


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _finalize_dex(buf: bytearray, fmt: str = "<") -> bytes:
    struct.pack_into(f"{fmt}I", buf, 32, len(buf))
    buf[12:32] = hashlib.sha1(bytes(buf[32:])).digest()
    cs = zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF
    struct.pack_into(f"{fmt}I", buf, 8, cs)
    return bytes(buf)


def _build_custom_dex(
    *,
    strings: list[str],
    types: list[int],
    protos: list[tuple[int, int, list[int]]],
    fields: list[tuple[int, int, int]],
    methods: list[tuple[int, int, int]],
    classes: list[tuple[int, list[tuple[int, int, bytes | None]]]],
    magic: bytes = DEX_MAGIC_039,
) -> bytes:
    """Build a valid multi-class DEX with explicit methods (supports ACC_NATIVE with None code)."""
    buf = bytearray(0x70)

    # Type lists for protos with parameters
    proto_entries: list[tuple[int, int, int]] = []
    for shorty_idx, ret_idx, param_types in protos:
        if param_types:
            while len(buf) % 4 != 0:
                buf.append(0)
            p_off = len(buf)
            buf += struct.pack("<I", len(param_types))
            for pt in param_types:
                buf += struct.pack("<H", pt)
        else:
            p_off = 0
        proto_entries.append((shorty_idx, ret_idx, p_off))

    str_offs: list[int] = []
    for s in strings:
        str_offs.append(len(buf))
        raw = s.encode("utf-8")
        buf += _encode_uleb128(len(s)) + raw + b"\x00"

    while len(buf) % 4 != 0:
        buf.append(0)
    string_ids_off = len(buf)
    for o in str_offs:
        buf += struct.pack("<I", o)

    type_ids_off = len(buf)
    for t in types:
        buf += struct.pack("<I", t)

    proto_ids_off = len(buf)
    for sh, rt, po in proto_entries:
        buf += struct.pack("<3I", sh, rt, po)

    field_ids_off = len(buf) if fields else 0
    for c, t, n in fields:
        buf += struct.pack("<HHI", c, t, n)

    method_ids_off = len(buf)
    for c, p, n in methods:
        buf += struct.pack("<HHI", c, p, n)

    class_data_offs: list[int] = []
    for _cls_type_idx, cls_methods in classes:
        resolved_methods: list[tuple[int, int, int]] = []
        for midx, access_flags, code_bytes in cls_methods:
            if code_bytes is None:
                resolved_methods.append((midx, access_flags, 0))
            else:
                while len(buf) % 4 != 0:
                    buf.append(0)
                c_off = len(buf)
                buf += struct.pack("<4H2I", 4, 1, 2, 0, 0, len(code_bytes) // 2)
                buf += code_bytes
                resolved_methods.append((midx, access_flags, c_off))

        cd_off = len(buf)
        class_data_offs.append(cd_off)
        buf += _encode_uleb128(0) + _encode_uleb128(0)
        buf += _encode_uleb128(len(resolved_methods)) + _encode_uleb128(0)
        prev = 0
        for midx, access_flags, c_off in sorted(resolved_methods, key=lambda x: x[0]):
            buf += _encode_uleb128(midx - prev)
            prev = midx
            buf += _encode_uleb128(access_flags)
            buf += _encode_uleb128(c_off)

    while len(buf) % 4 != 0:
        buf.append(0)
    class_defs_off = len(buf)
    for (cls_type_idx, _), cd_off in zip(classes, class_data_offs, strict=True):
        buf += struct.pack("<8I", cls_type_idx, 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cd_off, 0)

    buf[0:8] = magic
    struct.pack_into("<I", buf, 36, 0x70)
    struct.pack_into("<I", buf, 40, 0x12345678)
    struct.pack_into("<I", buf, 56, len(strings))
    struct.pack_into("<I", buf, 60, string_ids_off)
    struct.pack_into("<I", buf, 64, len(types))
    struct.pack_into("<I", buf, 68, type_ids_off)
    struct.pack_into("<I", buf, 72, len(proto_entries))
    struct.pack_into("<I", buf, 76, proto_ids_off)
    struct.pack_into("<I", buf, 80, len(fields))
    struct.pack_into("<I", buf, 84, field_ids_off)
    struct.pack_into("<I", buf, 88, len(methods))
    struct.pack_into("<I", buf, 92, method_ids_off)
    struct.pack_into("<I", buf, 96, len(classes))
    struct.pack_into("<I", buf, 100, class_defs_off)
    struct.pack_into("<I", buf, 104, len(buf) - 0x70)
    struct.pack_into("<I", buf, 108, 0x70)
    return _finalize_dex(buf)


# ===========================================================================
# 1. Adversarial DEX / CDEX / OAT Parsing, Repair & Verification
# ===========================================================================


class TestAdversarialLeb128AndDexBounds:
    def test_uleb128_rejects_overlong_and_uint32_overflow(self):
        # 5th byte still has continuation bit 0x80 set
        with pytest.raises(ValueError, match="5-byte"):
            _uleb128(b"\x80\x80\x80\x80\x80\x01", 0)
        # 5th byte exceeds 0x0F (uint32 overflow)
        with pytest.raises(ValueError, match="overflow"):
            _uleb128(b"\x80\x80\x80\x80\x10", 0)
        # Max valid uint32 (0xFFFFFFFF) succeeds
        assert _uleb128(b"\xff\xff\xff\xff\x0f", 0) == (0xFFFFFFFF, 5)
        # Negative offset raises IndexError
        with pytest.raises(IndexError):
            _uleb128(b"\x01", -1)

    def test_sleb128_5byte_sign_extension_and_bounds(self):
        # INT32_MIN (-2147483648) = 80 80 80 80 78
        assert _sleb128(b"\x80\x80\x80\x80\x78", 0) == (-2147483648, 5)
        # INT32_MAX (+2147483647) = ff ff ff ff 07
        assert _sleb128(b"\xff\xff\xff\xff\x07", 0) == (2147483647, 5)
        # Overlong -1 in 5 bytes = ff ff ff ff 7f
        assert _sleb128(b"\xff\xff\xff\xff\x7f", 0) == (-1, 5)
        # 5-byte non-terminating raises ValueError
        with pytest.raises(ValueError, match="5-byte"):
            _sleb128(b"\x80\x80\x80\x80\xf8\x00", 0)
        # Invalid sign-extension bits on 5th byte raises ValueError
        with pytest.raises(ValueError, match="overflow"):
            _sleb128(b"\x80\x80\x80\x80\x08", 0)

    @pytest.mark.parametrize(
        "magic",
        [
            DEX_MAGIC_035,
            DEX_MAGIC_036,
            DEX_MAGIC_037,
            DEX_MAGIC_038,
            DEX_MAGIC_039,
            DEX_MAGIC_040,
            DEX_MAGIC_041,
        ],
    )
    def test_all_dex_versions_035_to_041_supported(self, synthetic_dex, magic):
        buf = bytearray(synthetic_dex)
        buf[0:8] = magic
        raw = _finalize_dex(buf)
        vr = DexVerifier().verify_bytes(raw)
        assert vr.valid is True
        assert vr.health_score == 100.0
        assert vr.stats["dex_version"] == magic[4:7].decode("ascii")

    def test_zeroed_magic_recovered_only_when_dex_markers_valid(self, synthetic_dex, tmp_path):
        pipeline = DexRepairPipeline()
        verifier = DexVerifier()

        # 1. Valid memory-dumped DEX with zeroed 8-byte magic
        wiped = bytearray(synthetic_dex)
        wiped[0:8] = b"\x00" * 8
        wiped_path = tmp_path / "wiped_dump.dex"
        wiped_path.write_bytes(bytes(wiped))

        res = pipeline.repair(wiped_path)
        assert res.success is True
        assert any("zeroed magic" in a for a in res.actions)
        assert res.output_path is not None
        vr = verifier.verify(res.output_path)
        assert vr.valid is True
        assert vr.health_score == 100.0

        # 2. Arbitrary non-DEX files (ELF, ZIP, all-zero buffer) MUST NOT be turned into fake DEXes
        for fname, payload in [
            ("libnative.so", b"\x7fELF\x02\x01\x01" + b"\x00" * 200),
            ("archive.zip", b"PK\x03\x04" + b"\x14\x00" * 100),
            ("zeros.bin", b"\x00" * 256),
        ]:
            f = tmp_path / fname
            f.write_bytes(payload)
            bad_res = pipeline.repair(f)
            assert bad_res.success is False
            assert any("invalid magic" in a for a in bad_res.actions)

    def test_anti_jadx_count_bomb_and_header_overlap_neutralized(self, synthetic_dex, tmp_path):
        buf = bytearray(synthetic_dex)
        # Anti-jadx trick 1: string_ids pointing INSIDE the 0x70 header
        struct.pack_into("<I", buf, 56, 4)     # string_ids_size = 4
        struct.pack_into("<I", buf, 60, 0x10)  # string_ids_off = 0x10 (overlaps SHA-1!)
        # Anti-jadx trick 2: class_def pointing to class_data with 200M encoded_methods
        cd_off = 0x90
        huge_uleb = _encode_uleb128(200_000_000)
        payload = b"\x00\x00" + huge_uleb + b"\x00"
        buf[cd_off : cd_off + len(payload)] = payload
        cdef_off = 0xB0
        struct.pack_into("<8I", buf, cdef_off, 0, 1, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cd_off, 0)
        struct.pack_into("<I", buf, 96, 100_000_000)  # bogus 100M class_defs_size
        struct.pack_into("<I", buf, 100, cdef_off)

        t0 = time.monotonic()
        dex = DexFile.parse(bytes(buf))
        elapsed = time.monotonic() - t0
        assert elapsed < 0.1
        assert len(dex.class_defs) <= (len(buf) - cdef_off) // 32
        assert dex.get_string(0) is None

        # Repair pipeline sanitizes all tampered header sections cleanly
        tampered = tmp_path / "anti_jadx.dex"
        tampered.write_bytes(bytes(buf))
        diff = DexRepairPipeline().repair_with_diff(tampered)
        assert diff.repair.success is True
        assert diff.after.valid is True
        assert diff.after.health_score == 100.0

    def test_map_list_synchronized_with_repaired_header(self, synthetic_dex, tmp_path):
        buf = bytearray(synthetic_dex)
        # Out-of-bounds string_ids in header AND stale map_list referencing that out-of-bounds table
        struct.pack_into("<I", buf, 56, 50)
        struct.pack_into("<I", buf, 60, 0x99999)
        map_off = 0x80
        struct.pack_into("<I", buf, 52, map_off)
        struct.pack_into("<I", buf, map_off, 2)
        # Entry 0: TYPE_HEADER_ITEM (0x0000), size=99 (wrong), off=4 (wrong)
        struct.pack_into("<HHII", buf, map_off + 4, 0x0000, 0, 99, 4)
        # Entry 1: TYPE_STRING_ID_ITEM (0x0001), size=50, off=0x99999 (OOB!)
        struct.pack_into("<HHII", buf, map_off + 16, 0x0001, 0, 50, 0x99999)

        p = tmp_path / "stale_map.dex"
        p.write_bytes(bytes(buf))

        diff = DexRepairPipeline().repair_with_diff(p)
        assert diff.before.valid is False
        assert diff.after.valid is True
        assert any("synchronized" in a for a in diff.repair.actions)

    def test_oat_carver_resists_spoofed_filesize_decoy_and_supports_vdex(self, synthetic_dex_bytes):
        # Place a decoy DEX header with huge spoofed file_size=50MB ahead of a real DEX
        decoy = bytearray(0x70)
        decoy[0:8] = DEX_MAGIC_035
        struct.pack_into("<I", decoy, 32, 50 * 1024 * 1024)  # spoofed 50MB!
        struct.pack_into("<I", decoy, 36, 0x70)
        struct.pack_into("<I", decoy, 40, 0x12345678)

        oat_blob = bytearray(b"oat\n170\x00" + struct.pack("<4I", 0, 3, 0, 1) + b"\x00" * 40)
        oat_blob += decoy
        oat_blob += synthetic_dex_bytes  # sits right at exact EOF with zero trailing bytes!

        info = OatParser.parse_info(bytes(oat_blob))
        assert info.instruction_set == "arm64"
        assert info.dex_file_count == 1

        extracted = OatParser().extract_dex(bytes(oat_blob))
        assert len(extracted) == 1
        assert extracted[0] == synthetic_dex_bytes

        # VDEX header support
        vdex_blob = b"vdex021\x00" + struct.pack("<4I", 0, 2, 0, 0) + synthetic_dex_bytes
        assert OatParser.is_vdex(vdex_blob) is True
        vinfo = OatParser.parse_info(vdex_blob)
        assert vinfo.is_vdex is True
        assert vinfo.dex_file_count == 2


# ===========================================================================
# 2. Multi-Format FART Grafting & Bytecode Quality Scoring
# ===========================================================================


class TestFartGraftingAndQualityScoring:
    def test_bytecode_quality_scoring_distinguishes_nop_stub_and_real_code(self):
        assert score_bytecode_quality(b"", 0) == 0.0
        assert score_bytecode_quality(b"\x00\x00" * 6, 6) == 0.0

        # Bare VMP invoke stub (3 units, no return) -> low stub score
        vmp_stub = bytes([0x71, 0x10, 0x02, 0x00, 0x00, 0x00])
        assert score_bytecode_quality(vmp_stub, 3) <= 0.30

        # Extraction packer "const/4 v0, 0; throw v0" placeholder -> low stub score
        throw_stub = bytes([0x12, 0x00, 0x27, 0x00])
        assert score_bytecode_quality(throw_stub, 2) <= 0.25

        # Real method: const/16 v0, 42; add-int/lit8 v1, v0, 1; invoke-static; return v1
        real_code = (
            bytes([0x13, 0x00, 0x2A, 0x00])
            + bytes([0xD8, 0x01, 0x00, 0x01])
            + bytes([0x71, 0x10, 0x02, 0x00, 0x01, 0x00])
            + bytes([0x0F, 0x01])
        )
        assert score_bytecode_quality(real_code, len(real_code) // 2) >= 0.70

    def test_end_to_end_fart_export_and_official_fart_text_grafting(self, tmp_path):
        real_insns = (
            bytes([0x13, 0x00, 0x07, 0x00])          # const/16 v0, #7
            + bytes([0xD8, 0x01, 0x00, 0x03])        # add-int/lit8 v1, v0, #3
            + bytes([0x0E, 0x00])                    # return-void
        )  # 5 code units
        nop_insns = b"\x00\x00" * 5
        stub_insns = bytes([0x71, 0x00, 0x00, 0x00, 0x00, 0x00])  # 3-unit VMP stub

        # Build donor DEX (real bytecode) and skeleton DEX (NOP + VMP stub)
        strings = ["Lcom/acme/Target;", "V", "compute", "virtualized"]
        donor_bytes = _build_custom_dex(
            strings=strings,
            types=[0, 1],
            protos=[(1, 1, [])],
            fields=[],
            methods=[(0, 0, 2), (0, 0, 3)],
            classes=[(0, [(0, 0x0009, real_insns), (1, 0x0009, bytes([0x12, 0x10, 0x0E, 0x00, 0x00, 0x00]))])],
        )
        skel_bytes = _build_custom_dex(
            strings=strings,
            types=[0, 1],
            protos=[(1, 1, [])],
            fields=[],
            methods=[(0, 0, 2), (0, 0, 3)],
            classes=[(0, [(0, 0x0009, nop_insns), (1, 0x0009, stub_insns)])],
        )

        donor_path = tmp_path / "donor.dex"
        skel_path = tmp_path / "skeleton.dex"
        donor_path.write_bytes(donor_bytes)
        skel_path.write_bytes(skel_bytes)

        # 1. Export donor to FART .bin and verify multi-entry stream parser
        exp_res = FartExporter().export(donor_path, tmp_path / "fart")
        assert exp_res.method_count == 2
        entries = FartBinEntry.iter_entries(exp_res.bin_path.read_bytes())
        assert len(entries) == 2

        # 2. Graft via official FART text/base64 full-CodeItem format + competing all-NOP capture
        full_code_item = struct.pack("<4H2I", 4, 0, 0, 0, 0, 4) + real_insns[:8]  # 4 units (< 5)
        b64_ci = base64.b64encode(full_code_item).decode("ascii")
        fart_text = (
            f"{{name:void com.acme.Target.compute();method_idx:0;offset:0;code_item_len:{len(full_code_item)};ins:{b64_ci}}}\n"
        )
        parsed_text = parse_fart_text_entries(fart_text)
        assert len(parsed_text) == 1
        assert parsed_text[0]["class_name"] == "Lcom/acme/Target;"
        assert parsed_text[0]["method_name"] == "compute"
        assert parsed_text[0]["registers_size"] == 4

        # Competing captures: an all-NOP capture AFTER a real capture must NOT win,
        # and pad_shorter=True pads 4-unit decrypted method cleanly into 5-unit skeleton slot!
        shorter_real = bytes([0x13, 0x00, 0x2A, 0x00, 0x0E, 0x00])  # 3 units
        captures = [
            {"class_name": "Lcom/acme/Target;", "method_name": "compute", "insns": shorter_real.hex(), "insns_size": 3},
            {"class_name": "Lcom/acme/Target;", "method_name": "compute", "insns": b"\x00\x00" * 5, "insns_size": 5},
            {"method_idx": 1, "insns": bytes([0x12, 0x20, 0xD8, 0x00, 0x00, 0x05]), "insns_size": 3},
        ]
        merged_out = tmp_path / "grafted.dex"
        mres = CodeItemMerger().merge(
            skel_path,
            captures,
            merged_out,
            replace_stubs=True,
            pad_shorter=True,
        )
        assert mres.success is True
        assert mres.methods_merged == 2
        assert mres.stubs_replaced == 1
        assert mres.avg_quality_score > 0.5
        vr = DexVerifier().verify(merged_out)
        assert vr.valid is True
        assert vr.stats["nop_only_methods"] == 0


# ===========================================================================
# 3. Dalvik Disassembler & XRef Zero-Desync Precision
# ===========================================================================


class TestDisassemblerAndXrefZeroDesync:
    def test_payloads_and_all_complex_formats_do_not_desync_disasm_or_xref(self):
        """Immediate literals (0x001a == const-string opcode) and switch/array payloads
        containing 0x1a / 0x71 bytes MUST NOT hallucinate XRefs or shift offsets.
        """
        strings = [
            "Lcom/test/Complex;",        # 0
            "Ljava/lang/Object;",        # 1
            "Ljava/lang/invoke/MethodHandle;",  # 2
            "Ldalvik/system/InMemoryDexClassLoader;",  # 3
            "Ljava/lang/invoke/MethodHandles$Lookup;",  # 4
            "V",                         # 5
            "I",                         # 6
            "II",                        # 7
            "entry",                     # 8
            "invoke",                    # 9
            "findStatic",                # 10
            "REAL_C2_MARKER",            # 11
            "DECOY_NEVER_REFERENCED",    # 12 (string idx 12 = 0x000c)
        ]
        types = [0, 1, 2, 3, 4, 5, 6]
        protos = [
            (5, 5, []),       # 0: ()V
            (7, 6, [6]),      # 1: (I)I
        ]
        methods = [
            (0, 0, 8),   # 0: Complex->entry()V
            (2, 1, 9),   # 1: MethodHandle->invoke(I)I
            (4, 0, 10),  # 2: MethodHandles$Lookup->findStatic()V (reflection sink!)
        ]

        insns = bytearray()
        # 0x0000: const/16 v0, #0x001a  (immediate 0x001a has low byte 0x1a = const-string!)
        insns += bytes([0x13, 0x00, 0x1A, 0x00])
        # 0x0004: const-wide v2, #0x0102030405060071 (format 51l, 5 units; contains 0x71 byte!)
        insns += bytes([0x18, 0x02]) + struct.pack("<q", 0x0102030405060071)
        # 0x000e: const-wide/high16 v4, #0x4000000000000000 (format 21h, opcode 0x19 -> << 48!)
        insns += bytes([0x19, 0x04, 0x00, 0x40])
        # 0x0012: invoke-polymorphic {v0, v1}, method@1, proto@1 (format 45cc, 4 units)
        insns += bytes([0xFA, 0x20, 0x01, 0x00, 0x10, 0x00, 0x01, 0x00])
        # 0x001a: const-string v0, string@11 ("REAL_C2_MARKER")
        insns += bytes([0x1A, 0x00, 11, 0])
        # 0x001e: const-class v1, type@3 (InMemoryDexClassLoader)
        insns += bytes([0x1C, 0x01, 3, 0])
        # 0x0022: invoke-static {}, method@2 (MethodHandles$Lookup->findStatic)
        insns += bytes([0x71, 0x00, 2, 0, 0, 0])
        # 0x0028: return-void
        insns += bytes([0x0E, 0x00])
        # 0x002a: packed-switch-payload (0x0100): 2 targets containing bytes 0x1a, 0x0c, 0x71
        insns += struct.pack("<HHiii", 0x0100, 2, 10, 0x000C001A, 0x00010071)
        # 0x003a: sparse-switch-payload (0x0200): 1 case containing 0x000c001a
        insns += struct.pack("<HHii", 0x0200, 1, 99, 0x000C001A)
        # 0x0046: fill-array-data-payload (0x0300): 4 bytes containing fake const-string to string@12!
        insns += struct.pack("<HHI", 0x0300, 1, 4) + bytes([0x1A, 0x00, 12, 0x00])

        dex_bytes = _build_custom_dex(
            strings=strings,
            types=types,
            protos=protos,
            fields=[],
            methods=methods,
            classes=[(0, [(0, 0x0009, bytes(insns))])],
        )
        dex = DexFile.parse(dex_bytes)

        # Verify FullDalvikDisassembler precision
        decoded = FullDalvikDisassembler().disassemble(bytes(insns), len(insns) // 2, dex=dex)
        mnemonics = [d.mnemonic for d in decoded]
        assert mnemonics == [
            "const/16",
            "const-wide",
            "const-wide/high16",
            "invoke-polymorphic",
            "const-string",
            "const-class",
            "invoke-static",
            "return-void",
            ".packed-switch-data",
            ".sparse-switch-data",
            ".array-data",
        ]
        # Verify 64-bit shift on const-wide/high16 (0x4000 << 48 == 0x4000000000000000)
        assert "#0x4000000000000000" in decoded[2].operands
        # Verify 45cc resolved BOTH method and proto
        assert "Ljava/lang/invoke/MethodHandle;->invoke" in decoded[3].resolved_ref
        assert "(I)I" in decoded[3].resolved_ref

        # Verify XrefBuilder has ZERO hallucinated references from immediates or payloads,
        # and captures BOTH 45cc MethodHandle->invoke (0x12) and 35c Lookup->findStatic (0x22)
        report = XrefBuilder().build(dex_bytes)
        assert list(report.string_refs.keys()) == ["REAL_C2_MARKER"]
        assert "DECOY_NEVER_REFERENCED" not in report.string_refs
        assert "Ldalvik/system/InMemoryDexClassLoader;" in report.type_refs
        assert [(c["target"], c["offset"]) for c in report.reflection_calls] == [
            ("Ljava/lang/invoke/MethodHandle;->invoke", 0x12),
            ("Ljava/lang/invoke/MethodHandles$Lookup;->findStatic", 0x22),
        ]

        # Also verify legacy DalvikDecoder skips payloads cleanly without hallucinating const-string
        legacy_insns = DalvikDecoder().decode(bytes(insns), len(insns) // 2)
        assert any(i.mnemonic == ".array-data" for i in legacy_insns)


# ===========================================================================
# 4. VMP Native Bridges, Dalvik CFF, & Sectionless/OLLVM/UPX Native ELF
# ===========================================================================


class TestVmpNativeAndElfIntelligence:
    def test_vmp_detects_3rc_and_parameterized_native_bridges_without_1to1_jni_fp(self):
        strings = [
            "Lcom/packer/VmpEngine;",      # 0
            "Lcom/app/Business;",          # 1
            "Lcom/app/CleanMath;",         # 2
            "Ljava/lang/System;",          # 3
            "Ljava/lang/String;",          # 4
            "V",                           # 5
            "I",                           # 6
            "VI",                          # 7
            "<clinit>",                    # 8
            "loadLibrary",                 # 9
            "vmpExec",                     # 10 (ACC_NATIVE multiplexed VMP dispatcher)
            "nativeFastSin",               # 11 (ACC_NATIVE 1-to-1 normal JNI function)
            "login",                       # 12 (parameterized VMP stub)
            "pay",                         # 13 (3rc invoke-static/range VMP stub)
            "fastSin",                     # 14 (clean 1-to-1 JNI wrapper — MUST NOT false positive!)
            "vmpengine",                   # 15
        ]
        types = [0, 1, 2, 3, 4, 5, 6]
        protos = [
            (5, 5, []),       # 0: ()V
            (7, 5, [4]),      # 1: (Ljava/lang/String;)V
            (7, 6, [6]),      # 2: (I)I
        ]
        methods = [
            (0, 0, 8),   # 0: VmpEngine-><clinit>()V
            (3, 1, 9),   # 1: System->loadLibrary(String)V
            (0, 2, 10),  # 2: VmpEngine->vmpExec(I)I [ACC_NATIVE]
            (2, 2, 11),  # 3: CleanMath->nativeFastSin(I)I [ACC_NATIVE]
            (1, 2, 12),  # 4: Business->login(I)I
            (1, 2, 13),  # 5: Business->pay(I)I
            (2, 2, 14),  # 6: CleanMath->fastSin(I)I
        ]

        # VmpEngine.<clinit>: const-string v0, "vmpengine"; invoke-static {v0}, System.loadLibrary; return-void
        clinit_code = bytes([0x1A, 0x00, 15, 0, 0x71, 0x10, 1, 0, 0x00, 0x00, 0x0E, 0x00])
        # Business.login: const/16 v0, #0x1337; invoke-static {v0}, VmpEngine.vmpExec; move-result v0; return v0 (7 units!)
        param_vmp_stub = (
            bytes([0x13, 0x00, 0x37, 0x13])
            + bytes([0x71, 0x10, 2, 0, 0x00, 0x00])
            + bytes([0x0A, 0x00])
            + bytes([0x0F, 0x00])
        )
        # Business.pay: invoke-static/range {v0 .. v0}, VmpEngine.vmpExec (3 units, opcode 0x77!)
        range_vmp_stub = bytes([0x77, 0x01, 2, 0, 0x00, 0x00])
        # CleanMath.fastSin(int x): invoke-static {v0}, CleanMath.nativeFastSin; move-result v0; return v0 (5 units, no const ID, fan-in=1)
        clean_jni_wrapper = (
            bytes([0x71, 0x10, 3, 0, 0x00, 0x00])
            + bytes([0x0A, 0x00])
            + bytes([0x0F, 0x00])
        )

        dex_bytes = _build_custom_dex(
            strings=strings,
            types=types,
            protos=protos,
            fields=[],
            methods=methods,
            classes=[
                (0, [(0, 0x10008, clinit_code), (2, 0x0109, None)]),
                (1, [(4, 0x0001, param_vmp_stub), (5, 0x0001, range_vmp_stub)]),
                (2, [(3, 0x0109, None), (6, 0x0001, clean_jni_wrapper)]),
            ],
        )

        rep = VmpDetector().analyze_dex(dex_bytes)
        assert rep.vmp_count == 2
        vmp_names = {m["method_name"] for m in rep.vmp_methods}
        assert vmp_names == {"login", "pay"}
        assert "fastSin" not in vmp_names
        assert "Lcom/packer/VmpEngine;" in rep.jni_bridge_classes
        assert rep.native_method_count == 2
        # Verify strict 6-key backward compatibility on to_dict()
        assert set(rep.to_dict().keys()) == {
            "total_methods", "normal_count", "nop_count", "vmp_count", "vmp_methods", "call_graph"
        }

        # DexInspector shares the exact same native-bridge classification
        insp = DexInspector.from_bytes(dex_bytes)
        assert insp.summary().vmp_stub_count == 2

    def test_native_elf_sectionless_pt_load_register_natives_bss_and_ollvm(self):
        # 1. Build a section-header-stripped ELF64 (e_shoff=0, e_shnum=0) with PT_LOAD + PT_DYNAMIC,
        #    JNI_OnLoad (0 Java_* exports), embedded JNI RegisterNatives table, DT_INIT_ARRAY, and UPX! marker
        dynstr = (
            b"\x00JNI_OnLoad\x00liblog.so\x00"
            b"Lcom/packer/Bridge;\x00(I[Ljava/lang/Object;)Ljava/lang/Object;\x00"
        )
        jni_name_off = 1
        liblog_off = 1 + len("JNI_OnLoad\x00")

        # ELF64 dynsym: null entry + JNI_OnLoad at vaddr 0x1200, size 64
        dynsym = bytearray(24)
        dynsym += struct.pack("<IBBHQQ", jni_name_off, 0x12, 0, 1, 0x1200, 64)
        # SysV DT_HASH: nbucket=1, nchain=2
        sysv_hash = struct.pack("<4I", 1, 2, 1, 0)

        ehdr_sz = 64
        ph_cnt = 2  # PT_LOAD + PT_DYNAMIC
        ph_sz = 56 * ph_cnt
        base_vaddr = 0x1000

        # Layout inside single PT_LOAD starting at file offset 0 (vaddr 0x1000)
        body_start = ehdr_sz + ph_sz  # 176
        pad_to_jni = (0x200 - body_start)
        jni_code = bytes((i * 73 + 19) & 0xFF for i in range(64)) + b"UPX!"
        cur_off = 0x200 + len(jni_code)
        hash_off = cur_off
        cur_off += len(sysv_hash)
        dynsym_off = cur_off
        cur_off += len(dynsym)
        dynstr_off = cur_off
        cur_off += len(dynstr)
        dynamic_off = cur_off

        dynamic = b"".join(
            [
                struct.pack("<qQ", 1, liblog_off),                # DT_NEEDED
                struct.pack("<qQ", 4, base_vaddr + hash_off),     # DT_HASH
                struct.pack("<qQ", 5, base_vaddr + dynstr_off),   # DT_STRTAB
                struct.pack("<qQ", 6, base_vaddr + dynsym_off),   # DT_SYMTAB
                struct.pack("<qQ", 10, len(dynstr)),              # DT_STRSZ
                struct.pack("<qQ", 27, 24),                       # DT_INIT_ARRAYSZ (3 constructors)
                struct.pack("<qQ", 0, 0),                         # DT_NULL
            ]
        )
        total_sz = dynamic_off + len(dynamic)

        ph_load = struct.pack("<IIQQQQQQ", 1, 5, 0, base_vaddr, base_vaddr, total_sz, total_sz, 0x1000)
        ph_dyn = struct.pack(
            "<IIQQQQQQ", 2, 6, dynamic_off, base_vaddr + dynamic_off, base_vaddr + dynamic_off, len(dynamic), len(dynamic), 8
        )
        ehdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack(
            "<HHIQQQIHHHHHH",
            3, 183, 1, base_vaddr + 0x200, ehdr_sz, 0, 0, ehdr_sz, 56, ph_cnt, 0, 0, 0
        )
        sectionless_elf = (
            ehdr + ph_load + ph_dyn + (b"\x00" * pad_to_jni) + jni_code + sysv_hash + dynsym + dynstr + dynamic
        )

        info = NativeAnalyzer().analyze_bytes(sectionless_elf, name="libshell.so", abi="arm64-v8a")
        assert info.is_elf is True
        assert info.section_headers_stripped is True
        assert info.has_jni_onload is True
        assert info.jni_onload_entropy > 4.0
        assert info.uses_register_natives is True
        assert info.init_array_count == 3
        assert "liblog.so" in info.needed_libs
        assert "section_headers_stripped" in info.risk_flags
        assert "custom_or_upx_packer" in info.risk_flags
        assert "dynamic_register_natives" in info.risk_flags

        # 2. Verify AArch64 OLLVM CFF state dispatcher & SHT_NOBITS (.bss) zero-entropy fix
        movk_w8 = struct.pack("<I", 0x72A82468)   # movk w8, #0x4123, lsl #16
        cmp_w8 = struct.pack("<I", 0x7100051F)    # cmp w8, #1
        csel_w8 = struct.pack("<I", 0x1A890108)   # csel w8, w8, w9, eq
        nop_arm64 = struct.pack("<I", 0xD503201F)
        ollvm_text = (movk_w8 + cmp_w8 + csel_w8 + nop_arm64) * 80 + b".datadiv_decode123\x00\x00"
        while len(ollvm_text) % 4 != 0:
            ollvm_text += b"\x00"

        shstr = b"\x00.shstrtab\x00.text\x00.bss\x00"
        t_off = 64
        s_off = t_off + len(ollvm_text)
        sh_off = s_off + len(shstr)
        sections = b"".join(
            [
                struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, s_off, len(shstr), 0, 0, 1, 0),
                struct.pack("<IIQQQQIIQQ", 11, 1, 6, 0x1000, t_off, len(ollvm_text), 0, 0, 4, 0),
                # .bss with SHT_NOBITS (8) pointing at t_off with huge virtual size 65536
                struct.pack("<IIQQQQIIQQ", 17, 8, 3, 0x9000, t_off, 65536, 0, 0, 8, 0),
            ]
        )
        ehdr2 = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack(
            "<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, sh_off, 0, 64, 0, 0, 64, 4, 1
        )
        ollvm_elf = ehdr2 + ollvm_text + shstr + sections
        info2 = NativeAnalyzer().analyze_bytes(ollvm_elf, name="libollvm.so")
        bss_secs = [s for s in info2.sections if s.name == ".bss"]
        assert len(bss_secs) == 1 and bss_secs[0].entropy == 0.0
        assert "aarch64_cff_state_dispatcher" in info2.ollvm_indicators
        assert "datadiv_decode_string_encryption" in info2.ollvm_indicators
        assert "ollvm_obfuscation" in info2.risk_flags


# ===========================================================================
# 5. High-Signal IOC Intelligence vs Benign Noise
# ===========================================================================


class TestHighSignalIocClassification:
    @pytest.mark.parametrize(
        "benign",
        [
            "http://schemas.android.com/apk/res/android",
            "http://schemas.android.com/apk/res-auto",
            "http://www.w3.org/2001/XMLSchema-instance",
            "http://www.w3.org/1999/xhtml",
            "http://xml.org/sax/features/namespaces",
            "http://xmlpull.org/v1/doc/features.html",
            "https://www.apache.org/licenses/LICENSE-2.0",
            "1.2.840.113549.1.1.11",   # RSA-SHA256 ASN.1 OID (NOT an IP!)
            "2.16.840.1.101.3.4.2.1",  # SHA-256 ASN.1 OID (NOT an IP!)
            "v1.2.3.4",                # Version tag (NOT an IP!)
            "300.400.500.600",         # Invalid >255 octets
            "0.0.0.0",                 # Unspecified bind address
            "Happy Friday!",           # Contains substring "frida", MUST NOT match anti_analysis!
            "password=null",           # Null placeholder, not a hardcoded secret
            "com.google.android.gms.common.GoogleApiAvailability",  # Java class, NOT domain!
            "classes2.dex",            # Filename, NOT domain!
        ],
    )
    def test_benign_noise_suppressed_to_plain(self, benign):
        assert categorize_string(benign) == "plain"
        assert categorize_string(benign, extended=True) == "plain"

    def test_benign_schema_helper(self):
        assert is_benign_schema_url("http://schemas.android.com/apk/res/android") is True
        assert is_benign_schema_url("https://c2.attacker.xyz/gate") is False

    def test_high_risk_threats_classified_with_precision(self):
        # JWT token
        jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        f_jwt = classify_ioc(jwt)
        assert f_jwt is not None and f_jwt.category == "secret" and f_jwt.subcategory == "jwt_token"

        # GitHub PAT & Stripe Live Key
        gh = "ghp_" + "A1b2C3d4E5f6" * 3 + "Z9y8"
        assert categorize_string(gh) == "secret"
        stripe = "sk_" + "live_" + "51N9xAbCdEfGhIjKlMnOpQrStUvWxYz"
        assert categorize_string(stripe) == "secret"

        # C2 WebSocket & HTTP IP endpoints
        c2 = classify_ioc("wss://gate.evil-payload.xyz:8443/beacon")
        assert c2 is not None and c2.category == "url" and c2.severity == "high"

        # Anti-analysis (Frida / Zygisk / TracerPid)
        assert categorize_string("re.frida.server") == "anti_analysis"
        assert categorize_string("TracerPid:") == "anti_analysis"
        assert categorize_string("zygisk_gadget") == "anti_analysis"

        # Extended categories: weak crypto, dynamic code loading, suspicious C2 domains
        assert categorize_string("AES/ECB/PKCS5Padding", extended=True) == "weak_crypto"
        assert categorize_string("AES/ECB/PKCS5Padding", extended=False) == "plain"
        assert categorize_string("Ldalvik/system/InMemoryDexClassLoader;", extended=True) == "dynamic_loading"
        assert categorize_string("panel.darkc2.onion", extended=True) == "domain"


# ===========================================================================
# 6. Repacker Zip-Slip, Symlink, Duplicate-Entry & 4-Byte Zipalign Hardening
# ===========================================================================


class TestRepackerSecurityAndAlignment:
    def test_repacker_blocks_zip_slip_symlinks_duplicates_and_aligns_stored_entries(
        self, tmp_path, synthetic_dex_bytes
    ):
        malicious_apk = tmp_path / "malicious.apk"
        with zipfile.ZipFile(malicious_apk, "w") as zf:
            zf.writestr("classes.dex", b"PACKED_OLD_DEX")
            # Zip-slip traversal entries
            zf.writestr("../../etc/cron.d/pwn", b"evil")
            zf.writestr("/abs/evil.sh", b"evil")
            zf.writestr("res\\..\\evil.xml", b"evil")
            # Embedded Unix symlink entry inside APK
            sym_info = zipfile.ZipInfo("assets/symlink_secret")
            sym_info.external_attr = 0o120777 << 16  # S_IFLNK
            zf.writestr(sym_info, b"/etc/shadow")
            # Duplicate AndroidManifest.xml (Master-Key duplicate entry)
            zf.writestr("AndroidManifest.xml", b"CLEAN_MANIFEST")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                zf.writestr("AndroidManifest.xml", b"POISONED_MANIFEST")
            # resources.arsc (must be preserved ZIP_STORED and 4-byte aligned!)
            zf.writestr("resources.arsc", b"ARSC_TABLE_PAYLOAD_12345")
            # Custom SIG-* JAR v1 signature artifact
            zf.writestr("META-INF/SIG-CUSTOM", b"sig")
            zf.writestr("META-INF/MANIFEST.MF", b"mf")

        # safe_extract_apk strictly blocks zip-slip archives
        with pytest.raises(ValueError, match="Unsafe zip entry"):
            Repacker().safe_extract_apk(malicious_apk, tmp_path / "extract_attempt")

        # Create dex_dir containing a valid DEX + an escaping symlink .dex outside dex_dir
        outside_secret = tmp_path / "outside.dex"
        outside_secret.write_bytes(b"OUTSIDE_SECRET")
        dex_dir = tmp_path / "dumped_dex"
        dex_dir.mkdir()
        (dex_dir / "classes.dex").write_bytes(synthetic_dex_bytes)
        (dex_dir / "classes2.dex").symlink_to(outside_secret)

        out_dir1 = tmp_path / "out1"
        out_dir2 = tmp_path / "out2"
        res1 = Repacker().repack(malicious_apk, dex_dir, out_dir1)
        res2 = Repacker().repack(malicious_apk, dex_dir, out_dir2)

        assert res1.success is True
        assert res1.dex_count == 1  # escaping symlink classes2.dex was rejected!
        assert res1.unsafe_entries_skipped == 5  # 3 zip-slip + 1 zip symlink + 1 dex_dir symlink
        assert res1.duplicate_entries_skipped == 1
        assert res1.signatures_stripped == 2
        # Deterministic archive generation -> identical SHA-256 across runs!
        assert res1.output_sha256 == res2.output_sha256

        assert res1.output_path is not None
        raw_apk = res1.output_path.read_bytes()
        with zipfile.ZipFile(res1.output_path, "r") as zf:
            names = zf.namelist()
            assert names == ["AndroidManifest.xml", "resources.arsc", "classes.dex"]
            assert zf.read("AndroidManifest.xml") == b"CLEAN_MANIFEST"
            arsc_info = zf.getinfo("resources.arsc")
            assert arsc_info.compress_type == zipfile.ZIP_STORED
            # Verify 4-byte zipalign invariant on resources.arsc data offset in raw ZIP stream
            local_hdr_off = arsc_info.header_offset
            fn_len, extra_len = struct.unpack_from("<2H", raw_apk, local_hdr_off + 26)
            data_offset = local_hdr_off + 30 + fn_len + extra_len
            assert data_offset % 4 == 0
            assert raw_apk[data_offset : data_offset + 10] == b"ARSC_TABLE"

    def test_repacker_page_aligns_stored_native_so_to_4096_and_arsc_to_4(
        self, tmp_path, synthetic_dex_bytes
    ):
        """Android zipalign -p 4 (extractNativeLibs='false') requires 4096-byte page alignment
        for ZIP_STORED lib/*.so entries and 4-byte alignment for resources.arsc.
        """
        src_apk = tmp_path / "native_app.apk"
        with zipfile.ZipFile(src_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"MANIFEST_DATA")

            arsc = zipfile.ZipInfo("resources.arsc")
            arsc.compress_type = zipfile.ZIP_STORED
            zf.writestr(arsc, b"ARSC_PAYLOAD_12345")

            so1 = zipfile.ZipInfo("lib/arm64-v8a/libengine.so")
            so1.compress_type = zipfile.ZIP_STORED
            zf.writestr(so1, b"\x7fELF_ARM64_PAYLOAD")

            so2 = zipfile.ZipInfo("lib/armeabi-v7a/libengine.so")
            so2.compress_type = zipfile.ZIP_STORED
            zf.writestr(so2, b"\x7fELF_ARM32_PAYLOAD")

            # Compressed .so should stay deflated when original APK stored it deflated
            so_def = zipfile.ZipInfo("lib/x86_64/libdeflated.so")
            so_def.compress_type = zipfile.ZIP_DEFLATED
            zf.writestr(so_def, b"\x7fELF" + b"\x00" * 128)

        dex_dir = tmp_path / "dex"
        dex_dir.mkdir()
        (dex_dir / "classes.dex").write_bytes(synthetic_dex_bytes)

        res = Repacker().repack(src_apk, dex_dir, tmp_path / "out_page")
        assert res.success is True
        assert res.output_path is not None

        raw_apk = res.output_path.read_bytes()
        with zipfile.ZipFile(res.output_path, "r") as zf:
            for so_name in ("lib/arm64-v8a/libengine.so", "lib/armeabi-v7a/libengine.so"):
                info = zf.getinfo(so_name)
                assert info.compress_type == zipfile.ZIP_STORED
                fn_len, extra_len = struct.unpack_from("<2H", raw_apk, info.header_offset + 26)
                data_offset = info.header_offset + 30 + fn_len + extra_len
                assert data_offset % 4096 == 0, f"{so_name} offset {data_offset} not 4096B aligned"

            arsc_info = zf.getinfo("resources.arsc")
            assert arsc_info.compress_type == zipfile.ZIP_STORED
            fn_len, extra_len = struct.unpack_from("<2H", raw_apk, arsc_info.header_offset + 26)
            arsc_offset = arsc_info.header_offset + 30 + fn_len + extra_len
            assert arsc_offset % 4 == 0

            def_info = zf.getinfo("lib/x86_64/libdeflated.so")
            assert def_info.compress_type == zipfile.ZIP_DEFLATED

    def test_lief_malformed_elf_zero_stderr_and_bytesio_no_list_amplification(self):
        """Malformed ELF passed to NativeAnalyzer must emit ZERO C++ stderr noise and pass
        io.BytesIO (not a boxed Python list[int]) into lief.ELF.parse.
        """
        code = (
            "from unpack.analysis.native import NativeAnalyzer\n"
            "NativeAnalyzer().analyze_bytes(b'\\x7fELF\\x02\\x01\\x01' + b'\\xff' * 64, 'evil.so')\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            check=True,
        )
        assert proc.stderr == ""

        # Verify lief.ELF.parse receives io.BytesIO rather than list(data)
        try:
            import lief  # type: ignore[import-not-found]
        except ImportError:
            pytest.skip("lief not installed")

        seen_args: list[object] = []

        def _spy_parse(arg):
            seen_args.append(arg)
            return None

        with patch.object(lief.ELF, "parse", side_effect=_spy_parse):
            NativeAnalyzer().analyze_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 64, "probe.so")
        assert len(seen_args) == 1
        assert isinstance(seen_args[0], io.BytesIO)

    def test_spoofed_header_deflate_bomb_blocked_across_all_apk_readers(
        self, tmp_path, synthetic_dex_bytes
    ):
        """A ZIP entry declaring a tiny ZipInfo.file_size (64 bytes) whose actual stream
        expands past the uncompressed byte limit must be bounded by fp.read(limit + 1)
        without calling zf.read() or buffering unbounded bytes.
        """
        apk = tmp_path / "spoofed_bomb.apk"
        with zipfile.ZipFile(apk, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"CLEAN_MANIFEST")
            zf.writestr("assets/bomb.bin", b"X" * 64)
            zf.writestr("lib/arm64-v8a/libbomb.so", b"\x7fELF" + b"\x00" * 60)
            zf.writestr("classes.dex", synthetic_dex_bytes)

        max_requested_reads: list[int] = []
        orig_open = zipfile.ZipFile.open

        class _InfiniteBombStream(io.RawIOBase):
            def __init__(self) -> None:
                self.emitted = 0

            def readable(self) -> bool:
                return True

            def read(self, size: int = -1) -> bytes:
                max_requested_reads.append(size)
                if size < 0:
                    raise AssertionError("Unbounded read() called on untrusted ZIP stream!")
                self.emitted += size
                return b"B" * size

        def _spoofed_open(zf_self, name, mode="r", pwd=None, *, force_zip64=False):
            fname = name.filename if isinstance(name, zipfile.ZipInfo) else str(name)
            if mode == "r" and fname in (
                "assets/bomb.bin",
                "lib/arm64-v8a/libbomb.so",
                "classes.dex",
            ):
                return _InfiniteBombStream()
            return orig_open(zf_self, name, mode=mode, pwd=pwd, force_zip64=force_zip64)

        dex_dir = tmp_path / "dex"
        dex_dir.mkdir()
        (dex_dir / "classes.dex").write_bytes(synthetic_dex_bytes)

        with patch.object(zipfile.ZipFile, "open", _spoofed_open):
            # 1. safe_extract_apk rejects spoofed stream before exceeding max_total_bytes + 1
            with pytest.raises(ValueError, match="quota"):
                Repacker().safe_extract_apk(apk, tmp_path / "ext", max_total_bytes=512)

            # 2. Repacker.repack drops spoofed bomb entry and preserves clean manifest
            rres = Repacker().repack(apk, dex_dir, tmp_path / "rep_out", max_entry_bytes=512)
            assert rres.success is True
            assert rres.unsafe_entries_skipped == 2  # assets/bomb.bin + lib/arm64-v8a/libbomb.so
            assert rres.resources_preserved == 1     # AndroidManifest.xml

            # 3. NativeAnalyzer.analyze_apk skips spoofed .so bomb stream cleanly
            libs = NativeAnalyzer().analyze_apk(apk, max_entry_bytes=512)
            assert libs == []

            # 4. DexInspector.from_apk & DexClassLister.list_from_apk skip spoofed DEX stream cleanly
            assert DexInspector.from_apk(apk, max_entry_bytes=512) == {}
            assert DexClassLister().list_from_apk(apk, max_entry_bytes=512) == {"classes.dex": []}

        # Confirm every single stream read across all 5 callers was strictly bounded (<= 513 bytes)
        assert max_requested_reads
        assert all(0 < n <= 513 for n in max_requested_reads)


def test_ioc_avoids_exposed_false_positive_for_xposed():
    """English words like 'exposed'/'unexposed' must not match Xposed anti-analysis."""
    from unpack.analysis.ioc import classify_ioc

    assert classify_ioc("PoiExposedSpu(poiSpuStruct=") is None
    assert classify_ioc("exposed_audio_comment_list") is None
    assert classify_ioc("unexposed_collection_count") is None
    assert classify_ioc("de.robv.android.xposed.XposedBridge").category == "anti_analysis"
    assert classify_ioc("xposed_hook_active").category == "anti_analysis"
    assert classify_ioc("edxposed").category == "anti_analysis"
    assert classify_ioc("lsposed").category == "anti_analysis"


# ===========================================================================
# 7. Real-World 60,000+ String Commercial DEX IOC Precision & Extraction
# ===========================================================================


class TestCommercialIocPrecision60k:
    @pytest.mark.parametrize(
        "malformed_blob",
        [
            # Brotli static dictionary & HTML/CSS fragments lacking valid URL hosts
            'japanesecodebasebutton">gamblingsuch as http://interested and http://familiar </span> top:1px',
            "consistentlyare known asthe field of http://dictionaryperceptionpx;height:successful " * 20,
            "http://get_sdk_version",
            "http://127.0.0.1:",
            "https://...",
            "http://4.2.4.cn",
            # Benign XML / DASH-IF / Android SDK documentation URIs
            "http://javax.xml.XMLConstants/property/accessExternalDTD",
            "http://dashif.org/guidelines/last-segment-number",
            "https://developer.android.com/guide/topics/manifest/manifest-intro",
            "http://g.co/dev/appcompat",
            "http://ns.google.com/photos/1.0/camera/",
        ],
    )
    def test_malformed_url_blobs_and_sdk_schemas_rejected(self, malformed_blob):
        assert classify_ioc(malformed_blob) is None
        assert categorize_string(malformed_blob, extended=True) == "plain"

    def test_matched_substring_extracted_from_4kb_prose_html_and_custom_scheme_blobs(self):
        # 4 KB embedded HTML/JSON template containing a real CDN URL
        html_json_blob = (
            '{"styles":[{"description":"' + ("prose words in 4KB template " * 160) + '",'
            '"icon":"https://lf3-beecdn.bytetos.com/obj/ies-fe-bee/banner.gif","width":200}]}'
        )
        assert len(html_json_blob) > 4096
        f_url = classify_ioc(html_json_blob)
        assert f_url is not None
        assert f_url.category == "url"
        assert f_url.value == "https://lf3-beecdn.bytetos.com/obj/ies-fe-bee/banner.gif"

        # LeakCanary multi-sentence prose paragraph ending with an issue tracker URL
        prose = (
            "Editor inserts a special span, which has a reference to the EditText. "
            * 4
            + "Tracked here: https://issuetracker.google.com/issues/123456."
        )
        f_prose = classify_ioc(prose)
        assert f_prose is not None
        assert f_prose.value == "https://issuetracker.google.com/issues/123456"

        # Custom deep-link wrapper >160 chars embedding https:// surl
        deeplink = (
            "aweme://hunter_popup/?channel=im_commerce_reactlynx&bundle=popup/template.js"
            "&dynamic=1&extra_flag=abcdef1234567890&surl=https://lf-dy.bytegecko.com/obj/template.js"
        )
        f_deep = classify_ioc(deeplink)
        assert f_deep is not None
        assert f_deep.value == "https://lf-dy.bytegecko.com/obj/template.js"

        # Subdomain ".su" (suning.com / superqj.com) & loopback URL must NOT fire high C2 TLD
        f_suning = classify_ioc("http://fpmcs.suning.com/api/v1")
        assert f_suning is not None and f_suning.subcategory == "cleartext_url" and f_suning.severity == "medium"
        f_loop = classify_ioc("http://127.0.0.1:6789/health")
        assert f_loop is not None and f_loop.subcategory == "cleartext_url" and f_loop.severity == "medium"

        # Raw public IP URL MUST fire suspicious_endpoint (high)
        f_raw_ip = classify_ioc("http://101.231.114.222:1010/qrcGtwWeb-web/api/pay")
        assert f_raw_ip is not None and f_raw_ip.subcategory == "suspicious_endpoint" and f_raw_ip.severity == "high"

    @pytest.mark.parametrize(
        "false_ip",
        [
            "2.4.20.2",
            "4.0.77.1",
            "1.0.0.3",
            "1.0.0.3-thirdparty",
            "1.4.32.15-alpha.5",
            "26.6.0.23O770",
            "25.7.0.1",
            "18.1.2.1",
            "22.3.0.5",
            "22.9.0.92",
            "SDK version: 22.3.0.5/release, native SDK version: ",
            "VE-NLE: 22.9.0.92",
            "0.0.0.0",
            "0.1.2.3",
            "127.0.0.1",
            "127.0.1.1",
            "169.254.169.254",
            "255.255.255.0",
            "255.255.255.255",
        ],
    )
    def test_4_octet_sdk_versions_and_reserved_ips_rejected(self, false_ip):
        assert classify_ioc(false_ip) is None

    def test_real_c2_and_rfc1918_ipv4_endpoints_retained_and_extracted(self):
        # Version-like small octets WITH explicit :port ARE real socket endpoints
        f_port = classify_ioc("2.4.20.2:8080")
        assert f_port is not None and f_port.category == "ip" and f_port.severity == "high"

        # Public routable IPs & DNS
        for pub in ("111.13.141.211:443", "45.33.32.156", "8.8.8.8", "114.114.114.114"):
            f_pub = classify_ioc(pub)
            assert f_pub is not None and f_pub.category == "ip" and f_pub.severity == "high"

        # RFC1918 private intranet endpoints (including extraction from multi-line React Native prose)
        for priv in ("10.0.2.2", "10.242.244.122:8080", "172.16.10.5", "192.168.1.100"):
            f_priv = classify_ioc(priv)
            assert f_priv is not None and f_priv.category == "ip" and f_priv.severity == "medium"

        multiline_metro = (
            "\n\nTry the following to fix the issue:\n"
            "• Ensure Metro is running on 10.242.244.122:8080\n"
            "• Reload the bundle\n"
        )
        f_metro = classify_ioc(multiline_metro)
        assert f_metro is not None and f_metro.value == "10.242.244.122:8080"

    @pytest.mark.parametrize(
        "bad_domain",
        [
            "4.2.4.cn",
            "1.0.2.top",
            "3.14.cc",
            "126.com",
            "libshell.so",
            "classes10.dex",
            "base.apk",
            "sdk.jar",
            "icon.png",
            "banner.webp",
            "manifest.json",
            "strings.xml",
            "index.html",
            "bundle.js",
            "styles.css",
            "MainActivity.kt",
            "Application.java",
            "native_bridge.cpp",
        ],
    )
    def test_numeric_sld_domains_and_file_extensions_rejected(self, bad_domain):
        assert classify_ioc(bad_domain) is None

    def test_valid_domains_and_secret_false_positive_immunity(self):
        for dom in ("zijieapi.com", "ad.zijieapi.com", "id6.me"):
            f_dom = classify_ioc(dom)
            assert f_dom is not None and f_dom.extended_category == "domain" and f_dom.severity == "low"

        # Case-insensitive Base64 "AKIA", method-name "Zaizai" ("AIza"), log tags, & bare PEM delimiters rejected
        for false_secret in (
            "CAQdCQQXRToKVAEEHwA6AFQWBBAKIAEVFxhTASsdVAEIAUU=",
            "OpenZaizaiChatPermissionPanelRouter-bindGagasAvatar",
            "OpenZaiZaiSessionInteract_updateOpenZaiZaiToSessionList",
            "doOnNewToken:transactionId = ",
            "onScreenshotToken: currentActivity: ",
            "updateCommonData() on call; mInitToken = mInitToken ",
            "initSecret: pkRivalRoom is secret",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
        ):
            assert classify_ioc(false_secret) is None, f"Unexpected FP on {false_secret!r}"

        # Genuine PEM private key with body & genuine URL link_token MUST fire
        real_pem = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB"
        )
        f_pem = classify_ioc(real_pem)
        assert f_pem is not None and f_pem.subcategory == "private_key" and f_pem.severity == "critical"

        f_tok = classify_ioc(
            "https://applink.larkoffice.com/client/chat?link_token=db3he279-8046-4029-95fb-accfb47c19ee"
        )
        assert f_tok is not None and f_tok.category == "secret"

    def test_dex_inspector_and_xref_summary_propagate_clean_extracted_ioc_values(self):
        long_prose_url = (
            "LeakCanary description " * 20 + "See https://api.evil-c2.xyz/gate."
        )
        insns = bytes([0x1A, 0x00, 3, 0, 0x0E, 0x00])  # const-string v0, str@3; return-void
        dex_bytes = _build_custom_dex(
            strings=["Lcom/demo/A;", "V", "run", long_prose_url],
            types=[0, 1],
            protos=[(1, 1, [])],
            fields=[],
            methods=[(0, 0, 2)],
            classes=[(0, [(0, 0x0009, insns)])],
        )

        insp = DexInspector.from_bytes(dex_bytes)
        hits = insp.search_strings(category="url")
        assert len(hits) == 1
        assert hits[0].value == "https://api.evil-c2.xyz/gate"

        xref_summary = XrefBuilder().build(dex_bytes).summary()
        assert xref_summary["iocs"]["urls"][0]["value"] == "https://api.evil-c2.xyz/gate"


# ===========================================================================
# 8. Multi-DEX Natural Sort Ordering, O(1-DEX) Streaming & Split .apks Support
# ===========================================================================


class TestMultiDexStreamingAndNaturalOrder:
    def test_natural_dex_ordering_across_inspector_reassemble_repacker_and_split_apks(
        self, tmp_path
    ):
        from unpack.repair.dex_parser import iter_dex_from_apk, natural_dex_sort_key

        expected_order = ["classes.dex"] + [f"classes{i}.dex" for i in range(2, 13)]
        scrambled = [
            "classes10.dex",
            "classes2.dex",
            "classes12.dex",
            "classes.dex",
            "classes11.dex",
            "classes3.dex",
            "classes9.dex",
            "classes4.dex",
            "classes8.dex",
            "classes5.dex",
            "classes7.dex",
            "classes6.dex",
        ]
        assert sorted(scrambled, key=natural_dex_sort_key) == expected_order

        # Build 12 distinct DEX files in scrambled ZIP insertion order
        dex_by_idx: dict[int, bytes] = {}
        for idx in range(1, 13):
            cls_desc = f"Lcom/multi/DexClass{idx};"
            dex_by_idx[idx] = _build_custom_dex(
                strings=[cls_desc, "V", "ping", f"str_val_{idx}\x00tail"],
                types=[0, 1],
                protos=[(1, 1, [])],
                fields=[],
                methods=[(0, 0, 2)],
                classes=[(0, [(0, 0x0009, bytes([0x0E, 0x00]))])],
            )

        apk_path = tmp_path / "scrambled_12dex.apk"
        with zipfile.ZipFile(apk_path, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"MANIFEST")
            for name in scrambled:
                num = 1 if name == "classes.dex" else int(name[7:-4])
                zf.writestr(name, dex_by_idx[num])

        # 1. iter_dex_from_apk streams in strict natural order
        streamed = list(iter_dex_from_apk(apk_path))
        assert [n for n, _ in streamed] == expected_order

        # 2. DexInspector.from_apk & DexInspector.iter_apk preserve natural order
        assert list(DexInspector.from_apk(apk_path).keys()) == expected_order
        assert [n for n, _ in DexInspector.iter_apk(apk_path)] == expected_order

        # 3. DexClassLister.list_from_apk preserves natural order and exact class mapping
        listed = DexClassLister().list_from_apk(apk_path)
        assert list(listed.keys()) == expected_order
        assert listed["classes2.dex"] == ["Lcom/multi/DexClass2;"]
        assert listed["classes10.dex"] == ["Lcom/multi/DexClass10;"]

        # 4. Repacker natural ordering for both classes*.dex and numbered dump_*.dex files
        dump_dir = tmp_path / "dumps"
        dump_dir.mkdir()
        for idx in (10, 2, 1):
            (dump_dir / f"dump_{idx}.dex").write_bytes(dex_by_idx[idx])
        rep_res = Repacker().repack(apk_path, dump_dir, tmp_path / "repacked")
        assert rep_res.success is True and rep_res.output_path is not None
        repacked_classes = DexClassLister().list_from_apk(rep_res.output_path)
        assert list(repacked_classes.keys()) == ["classes.dex", "classes2.dex", "classes3.dex"]
        assert repacked_classes["classes.dex"] == ["Lcom/multi/DexClass1;"]
        assert repacked_classes["classes2.dex"] == ["Lcom/multi/DexClass2;"]
        assert repacked_classes["classes3.dex"] == ["Lcom/multi/DexClass10;"]

        # 5. Split .apks bundle transparent streaming support
        split_bundle = tmp_path / "bundle.apks"
        with zipfile.ZipFile(split_bundle, "w") as zf:
            zf.writestr("split_config.arm64_v8a.apk", b"PK\x05\x06" + b"\x00" * 18)
            zf.writestr("base.apk", apk_path.read_bytes())
        assert [n for n, _ in iter_dex_from_apk(split_bundle)] == expected_order

        # 6. Header-only iter_strings_from_bytes matches get_string (including MUTF-8 \xc0\x80 NUL)
        mutf8_dex = bytearray(dex_by_idx[1])
        parsed1 = DexFile.parse(bytes(mutf8_dex))
        fast_strings = [s for _, s in DexFile.iter_strings_from_bytes(bytes(mutf8_dex))]
        cached_strings = [parsed1.get_string(i) for i in range(parsed1.header.string_ids_size)]
        assert fast_strings == cached_strings


# ===========================================================================
# 9. Field-Discovered VMP Getter Desync & Native ELF C++ Itanium Immunity
# ===========================================================================


class TestFieldDiscoveredVmpAndElfPrecision:
    def test_vmp_detector_does_not_desync_on_3unit_getters_with_invoke_opcode_in_field_idx(self):
        # Build 260 fields so field_idx=0x0071 (113, low byte 0x71 == invoke-static!) exists
        strings = ["Lcom/clean/Model;", "Ljava/lang/Object;", "V", "getKey"] + [
            f"f{i}" for i in range(120)
        ]
        types = [0, 1, 2]
        protos = [(2, 1, [])]
        fields = [(0, 1, 4 + i) for i in range(120)]
        methods = [(0, 0, 3)]
        # iget-object v0, v1, field@0x0071 (4 bytes: 54 10 71 00) + return-object v0 (2 bytes: 11 00)
        getter_code = bytes([0x54, 0x10, 0x71, 0x00, 0x11, 0x00])
        dex_bytes = _build_custom_dex(
            strings=strings,
            types=types,
            protos=protos,
            fields=fields,
            methods=methods,
            classes=[(0, [(0, 0x0001, getter_code)])],
        )

        rep = VmpDetector().analyze_dex(dex_bytes)
        assert rep.vmp_count == 0
        assert rep.normal_count == 1
        assert DexInspector.from_bytes(dex_bytes).summary().vmp_stub_count == 0

    def test_native_analyzer_ignores_itanium_rvmpv_javavmp_sqlite_vmprintf_and_convert_java2c(self):
        def _build_sym_elf64(symbols: list[str]) -> bytes:
            shstr = b"\x00.shstrtab\x00.dynstr\x00.dynsym\x00"
            dynstr = bytearray(b"\x00")
            sym_offs: list[int] = []
            for s in symbols:
                sym_offs.append(len(dynstr))
                dynstr += s.encode("utf-8") + b"\x00"
            dynsym = bytearray(24)
            for off in sym_offs:
                dynsym += struct.pack("<IBBHQQ", off, 0x12, 0, 1, 0x1000, 16)
            shstr_off = 64
            dynstr_off = shstr_off + len(shstr)
            dynsym_off = dynstr_off + len(dynstr)
            sh_off = dynsym_off + len(dynsym)
            sections = b"".join(
                [
                    struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
                    struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
                    struct.pack("<IIQQQQIIQQ", 11, 3, 2, 0, dynstr_off, len(dynstr), 0, 0, 1, 0),
                    struct.pack("<IIQQQQIIQQ", 19, 11, 2, 0, dynsym_off, len(dynsym), 2, 0, 8, 24),
                ]
            )
            ehdr = b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack(
                "<HHIQQQIHHHHHH", 3, 183, 1, 0, 0, sh_off, 0, 64, 0, 0, 64, 4, 1
            )
            return bytes(ehdr + shstr + dynstr + dynsym + sections)

        clean_ndk_elf = _build_sym_elf64(
            [
                "_ZNSt6__ndk111__call_onceERVmPvPFvS2_E",
                "_Z16av_j4a_SetJavaVMP7_JavaVM",
                "_ZN4csmx3JVM10InitializeEP7_JavaVMP8_jobject",
                "_ZN5folly4hash12SpookyHashV25ShortEPKvmPmS4_",
                "sqlite3_vmprintf",
                "sqlite3VMPrintf",
                "ConvertJava2CMobileDeviceInfos",
                "ConvertJava2CPlayList",
            ]
        )
        clean_info = NativeAnalyzer().analyze_bytes(clean_ndk_elf, name="libclean_ndk.so")
        assert clean_info.vmp_indicators == []
        assert clean_info.dex2c_indicators == []

        packed_elf = _build_sym_elf64(
            [
                "vmp_interpret_entry",
                "_Z7run_vmpv",
                "JNI_VMP_Init",
                "dex2c_bridge",
                "java2c_init",
            ]
        )
        packed_info = NativeAnalyzer().analyze_bytes(packed_elf, name="libpacked.so")
        assert set(packed_info.vmp_indicators) == {
            "JNI_VMP_Init",
            "_Z7run_vmpv",
            "vmp_interpret_entry",
        }
        assert set(packed_info.dex2c_indicators) == {"dex2c_bridge", "java2c_init"}


# ===========================================================================
# 10. Full repair -> verify -> repack -> export -f fart Integrity Cycle
# ===========================================================================


class TestFullRepairVerifyRepackFartLifecycle:
    def test_repair_preserves_non_0x70_data_off_and_survives_verify_repack_fart_cycle(
        self, tmp_path
    ):
        real_insns = (
            bytes([0x13, 0x00, 0x2A, 0x00])
            + bytes([0xD8, 0x01, 0x00, 0x05])
            + bytes([0x0E, 0x00])
        )
        dex_bytes = bytearray(
            _build_custom_dex(
                strings=["Lcom/real/App;", "V", "work"],
                types=[0, 1],
                protos=[(1, 1, [])],
                fields=[],
                methods=[(0, 0, 2)],
                classes=[(0, [(0, 0x0009, real_insns)])],
                magic=DEX_MAGIC_038,
            )
        )
        # Set non-0x70 data_off (e.g. 0x80) and corrupt file_size + data_size + checksum + signature
        non_trivial_data_off = 0x80
        struct.pack_into("<I", dex_bytes, 108, non_trivial_data_off)
        struct.pack_into("<I", dex_bytes, 104, len(dex_bytes) + 4096)  # oversized data_size!
        struct.pack_into("<I", dex_bytes, 32, len(dex_bytes) + 4096)   # mismatched file_size!
        struct.pack_into("<I", dex_bytes, 8, 0xCAFEBABE)

        corrupt_dex = tmp_path / "classes.dex"
        corrupt_dex.write_bytes(bytes(dex_bytes))

        # 1. Repair & verify
        diff = DexRepairPipeline().repair_with_diff(corrupt_dex)
        assert diff.repair.success is True and diff.repair.output_path is not None
        assert diff.after.valid is True
        assert diff.after.health_score == 100.0
        repaired_hdr = DexFile.parse(diff.repair.output_path.read_bytes()).header
        assert repaired_hdr.data_off == non_trivial_data_off
        assert repaired_hdr.data_size == len(dex_bytes) - non_trivial_data_off

        # 2. Repack into APK
        orig_apk = tmp_path / "orig.apk"
        with zipfile.ZipFile(orig_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"MANIFEST")
            zf.writestr("resources.arsc", b"ARSC_DATA_1234")
            zf.writestr("classes.dex", b"STUB")
        dex_dir = tmp_path / "repaired_dir"
        dex_dir.mkdir()
        (dex_dir / "classes.dex").write_bytes(diff.repair.output_path.read_bytes())

        rep = Repacker().repack(orig_apk, dex_dir, tmp_path / "out_apk")
        assert rep.success is True and rep.output_path is not None
        with zipfile.ZipFile(rep.output_path) as zf:
            repacked_dex = zf.read("classes.dex")
        assert DexVerifier().verify_bytes(repacked_dex).valid is True

        # 3. Export to FART .bin/.txt and round-trip binary entries
        fart_res = FartExporter().export(dex_dir / "classes.dex", tmp_path / "fart_out")
        assert fart_res.method_count == 1
        fart_entries = FartBinEntry.iter_entries(fart_res.bin_path.read_bytes())
        assert len(fart_entries) == 1
        assert fart_entries[0].insns == real_insns



