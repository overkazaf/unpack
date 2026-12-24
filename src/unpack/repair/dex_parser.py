from __future__ import annotations

import hashlib
import io
import re
import struct
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, ClassVar

DEX_MAGIC_035 = b"dex\n035\x00"
DEX_MAGIC_036 = b"dex\n036\x00"
DEX_MAGIC_037 = b"dex\n037\x00"
DEX_MAGIC_038 = b"dex\n038\x00"
DEX_MAGIC_039 = b"dex\n039\x00"
DEX_MAGIC_040 = b"dex\n040\x00"
DEX_MAGIC_041 = b"dex\n041\x00"
VALID_MAGICS = {
    DEX_MAGIC_035,
    DEX_MAGIC_036,
    DEX_MAGIC_037,
    DEX_MAGIC_038,
    DEX_MAGIC_039,
    DEX_MAGIC_040,
    DEX_MAGIC_041,
}

CDEX_MAGIC = b"cdex001\x00"
CDEX_MAGIC_002 = b"cdex002\x00"
CDEX_MAGICS = {CDEX_MAGIC, CDEX_MAGIC_002}

ZEROED_MAGIC = b"\x00" * 8

ENDIAN_CONSTANT = 0x12345678
REVERSE_ENDIAN_CONSTANT = 0x78563412

HEADER_SIZE = 0x70
HEADER_SIZE_V41 = 0x78
VALID_HEADER_SIZES = (HEADER_SIZE, HEADER_SIZE_V41)

# Reasonable upper bounds for variable-length tables inside single items.
_MAX_TYPE_LIST_ENTRIES = 4096
_MAX_STRING_SCAN_BYTES = 4 * 1024 * 1024
_DEFAULT_MAX_DEX_ENTRY_BYTES = 128 * 1024 * 1024
_DEFAULT_MAX_APK_TOTAL_DEX_BYTES = 2 * 1024 * 1024 * 1024
_MAX_EMBEDDED_SPLIT_APK_BYTES = 512 * 1024 * 1024

_ROOT_DEX_ENTRY_RE = re.compile(r"^classes(\d*)\.dex$")
_CLASSES_STEM_RE = re.compile(r"^classes(\d*)(?:[^0-9].*)?\.dex$", re.IGNORECASE)
_NATURAL_TOKEN_RE = re.compile(r"(\d+)")

# Precompiled struct unpackers for hot DEX loops (avoids per-call format string construction).
_STRUCTS_LE = (
    struct.Struct("<I").unpack_from,
    struct.Struct("<H").unpack_from,
    struct.Struct("<3I").unpack_from,
    struct.Struct("<HHI").unpack_from,
    struct.Struct("<8I").unpack_from,
    struct.Struct("<4H2I").unpack_from,
)
_STRUCTS_BE = (
    struct.Struct(">I").unpack_from,
    struct.Struct(">H").unpack_from,
    struct.Struct(">3I").unpack_from,
    struct.Struct(">HHI").unpack_from,
    struct.Struct(">8I").unpack_from,
    struct.Struct(">4H2I").unpack_from,
)


def natural_dex_sort_key(name: str | Path) -> tuple[int, int, tuple[tuple[int, int | str], ...]]:
    """Natural sort key ordering ``classes.dex``, ``classes2.dex``, ..., ``classes10.dex`` first.

    Also orders custom/dumped DEX filenames (``dex_2.dex``, ``dex_10.dex``) in natural
    numeric order rather than lexicographical ASCII order.
    """
    raw_str = name.name if isinstance(name, Path) else str(name)
    base = raw_str.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    tokens: tuple[tuple[int, int | str], ...] = tuple(
        (0, int(part)) if part.isdigit() else (1, part.lower())
        for part in _NATURAL_TOKEN_RE.split(raw_str)
        if part
    )
    if "/" not in raw_str and "\\" not in raw_str:
        m = _CLASSES_STEM_RE.match(base)
        if m:
            idx = int(m.group(1)) if m.group(1) else 1
            return (0, idx, tokens)
    return (1, 0, tokens)


def _iter_dex_from_zipfile(
    zf: zipfile.ZipFile,
    *,
    prefix: str = "",
    max_entry_bytes: int,
    remaining_budget: list[int],
) -> Iterator[tuple[str, bytes]]:
    dex_infos = sorted(
        (i for i in zf.infolist() if _ROOT_DEX_ENTRY_RE.match(i.filename)),
        key=lambda i: natural_dex_sort_key(i.filename),
    )
    seen: set[str] = set()
    for info in dex_infos:
        if info.filename in seen:
            continue
        seen.add(info.filename)
        if remaining_budget[0] <= 0:
            break
        eff_limit = min(max_entry_bytes, remaining_budget[0])
        if info.file_size > eff_limit:
            continue
        try:
            with zf.open(info, "r") as fp:
                raw = fp.read(eff_limit + 1)
            if len(raw) > eff_limit:
                continue
        except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
            continue
        remaining_budget[0] -= len(raw)
        entry_label = f"{prefix}{info.filename}" if prefix else info.filename
        yield entry_label, raw


def iter_dex_from_apk(
    apk_path: Path,
    *,
    max_entry_bytes: int = _DEFAULT_MAX_DEX_ENTRY_BYTES,
    max_total_bytes: int = _DEFAULT_MAX_APK_TOTAL_DEX_BYTES,
) -> Iterator[tuple[str, bytes]]:
    """Stream ``(dex_name, dex_bytes)`` one DEX at a time from an APK or ``.apks``/``.xapk`` bundle.

    Yields entries in natural DEX order (``classes.dex``, ``classes2.dex``, ...,
    ``classes10.dex``) with O(1-DEX) peak memory and bounded streaming zip-bomb protection.
    """
    if not zipfile.is_zipfile(apk_path):
        return
    remaining_budget = [max_total_bytes]
    with zipfile.ZipFile(apk_path, "r") as zf:
        yielded_any = False
        for item in _iter_dex_from_zipfile(
            zf,
            max_entry_bytes=max_entry_bytes,
            remaining_budget=remaining_budget,
        ):
            yielded_any = True
            yield item

        if yielded_any:
            return

        # Transparent fallback for .apks / .xapk split-APK bundles containing base.apk / *.apk
        nested_apks = [
            i
            for i in zf.infolist()
            if not i.is_dir() and i.filename.lower().endswith(".apk")
        ]
        nested_apks.sort(
            key=lambda i: (
                0 if i.filename.rsplit("/", 1)[-1].lower() == "base.apk" else 1,
                natural_dex_sort_key(i.filename),
            )
        )
        for apk_info in nested_apks:
            if remaining_budget[0] <= 0:
                break
            split_cap = min(_MAX_EMBEDDED_SPLIT_APK_BYTES, remaining_budget[0] + 64 * 1024 * 1024)
            if apk_info.file_size > split_cap:
                continue
            try:
                with zf.open(apk_info, "r") as fp:
                    nested_bytes = fp.read(split_cap + 1)
                if len(nested_bytes) > split_cap:
                    continue
                base_name = apk_info.filename.rsplit("/", 1)[-1]
                pref = "" if base_name.lower() == "base.apk" else f"{base_name}!"
                with zipfile.ZipFile(io.BytesIO(nested_bytes), "r") as inner_zf:
                    yield from _iter_dex_from_zipfile(
                        inner_zf,
                        prefix=pref,
                        max_entry_bytes=max_entry_bytes,
                        remaining_budget=remaining_budget,
                    )
            except (OSError, ValueError, zipfile.BadZipFile, RuntimeError):
                continue


def is_cdex(data: bytes) -> bool:
    """Return True if data starts with the CompactDex (CDEX) magic."""
    if len(data) < 8:
        return False
    return data[:4] == b"cdex"


def has_valid_dex_header_markers(data: bytes | bytearray) -> tuple[bool, str, int]:
    """Check whether bytes at offsets 36..44 carry valid DEX header_size & endian_tag.

    Returns ``(is_valid, struct_endian_fmt, header_size)``. Used to distinguish
    memory-dumped DEX files whose 8-byte magic was zeroed/tampered by a packer
    from unrelated non-DEX blobs (ELF, ZIP, PNG, arbitrary binary data).
    """
    if len(data) < HEADER_SIZE:
        return False, "<", 0
    endian_tag = struct.unpack_from("<I", data, 40)[0]
    if endian_tag == ENDIAN_CONSTANT:
        hsize = struct.unpack_from("<I", data, 36)[0]
        if hsize in VALID_HEADER_SIZES:
            return True, "<", hsize
    elif endian_tag == REVERSE_ENDIAN_CONSTANT:
        hsize = struct.unpack_from(">I", data, 36)[0]
        if hsize in VALID_HEADER_SIZES:
            return True, ">", hsize
    return False, "<", 0


def _uleb128(data: bytes, off: int) -> tuple[int, int]:
    """Decode an unsigned 32-bit LEB128 integer at ``off`` (max 5 bytes, unrolled fast path)."""
    n = len(data)
    if off < 0 or off >= n:
        raise IndexError("truncated uleb128")
    b0 = data[off]
    if b0 < 0x80:
        return b0, off + 1

    if off + 1 >= n:
        raise IndexError("truncated uleb128")
    b1 = data[off + 1]
    res = (b0 & 0x7F) | ((b1 & 0x7F) << 7)
    if b1 < 0x80:
        return res, off + 2

    if off + 2 >= n:
        raise IndexError("truncated uleb128")
    b2 = data[off + 2]
    res |= (b2 & 0x7F) << 14
    if b2 < 0x80:
        return res, off + 3

    if off + 3 >= n:
        raise IndexError("truncated uleb128")
    b3 = data[off + 3]
    res |= (b3 & 0x7F) << 21
    if b3 < 0x80:
        return res, off + 4

    if off + 4 >= n:
        raise IndexError("truncated uleb128")
    b4 = data[off + 4]
    if (b4 & 0x80) != 0:
        raise ValueError("malformed uleb128: exceeds 5-byte DEX bound")
    if (b4 & 0xF0) != 0:
        raise ValueError("malformed uleb128: 32-bit unsigned overflow")
    return res | (b4 << 28), off + 5


def _sleb128(data: bytes, off: int) -> tuple[int, int]:
    """Decode a signed 32-bit LEB128 integer at ``off`` (max 5 bytes)."""
    n = len(data)
    if off < 0 or off >= n:
        raise IndexError("truncated sleb128")
    result = 0
    shift = 0
    for i in range(5):
        if off >= n:
            raise IndexError("truncated sleb128")
        b = data[off]
        off += 1
        if i == 4:
            if (b & 0x80) != 0:
                raise ValueError("malformed sleb128: exceeds 5-byte DEX bound")
            # Bits 4..6 on the 5th byte must sign-extend bit 3 (int32 bit 31).
            if (b & 0x78) not in (0x00, 0x78):
                raise ValueError("malformed sleb128: 32-bit signed overflow")
            result |= (b & 0x0F) << 28
            result &= 0xFFFFFFFF
            if result & 0x80000000:
                result -= 0x100000000
            return result, off

        result |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                result |= -(1 << shift)
            return result, off
    raise ValueError("malformed sleb128: exceeds 5-byte DEX bound")


_ACCESS_FLAGS_COMMON: tuple[tuple[int, str], ...] = (
    (0x0001, "public"),
    (0x0002, "private"),
    (0x0004, "protected"),
    (0x0008, "static"),
    (0x0010, "final"),
    (0x0020, "synchronized"),
    (0x0100, "native"),
    (0x0200, "interface"),
    (0x0400, "abstract"),
    (0x1000, "synthetic"),
    (0x2000, "annotation"),
    (0x4000, "enum"),
    (0x10000, "constructor"),
)


def decode_access_flags(flags: int, is_field: bool = False) -> list[str]:
    """Decode DEX access_flags bitmask into human-readable modifier names."""
    names: list[str] = []
    for bit, label in _ACCESS_FLAGS_COMMON:
        if bit == 0x0020 and is_field:
            continue
        if flags & bit:
            names.append(label)
    if is_field:
        if flags & 0x0040:
            names.append("volatile")
        if flags & 0x0080:
            names.append("transient")
    return names


@dataclass(slots=True)
class DexHeader:
    magic: bytes
    checksum: int
    signature: bytes
    file_size: int
    header_size: int
    endian_tag: int
    link_size: int
    link_off: int
    map_off: int
    string_ids_size: int
    string_ids_off: int
    type_ids_size: int
    type_ids_off: int
    proto_ids_size: int
    proto_ids_off: int
    field_ids_size: int
    field_ids_off: int
    method_ids_size: int
    method_ids_off: int
    class_defs_size: int
    class_defs_off: int
    data_size: int
    data_off: int

    @staticmethod
    def parse(data: bytes, fmt: str) -> DexHeader:
        magic = data[:8]
        checksum = struct.unpack_from(f"{fmt}I", data, 8)[0]
        signature = data[12:32]
        fields = struct.unpack_from(f"{fmt}20I", data, 32)
        return DexHeader(
            magic=magic,
            checksum=checksum,
            signature=signature,
            file_size=fields[0],
            header_size=fields[1],
            endian_tag=fields[2],
            link_size=fields[3],
            link_off=fields[4],
            map_off=fields[5],
            string_ids_size=fields[6],
            string_ids_off=fields[7],
            type_ids_size=fields[8],
            type_ids_off=fields[9],
            proto_ids_size=fields[10],
            proto_ids_off=fields[11],
            field_ids_size=fields[12],
            field_ids_off=fields[13],
            method_ids_size=fields[14],
            method_ids_off=fields[15],
            class_defs_size=fields[16],
            class_defs_off=fields[17],
            data_size=fields[18],
            data_off=fields[19],
        )


@dataclass(slots=True)
class CodeItem:
    registers_size: int
    ins_size: int
    outs_size: int
    tries_size: int
    debug_info_off: int
    insns_size: int
    insns: bytes
    offset: int  # absolute offset in dex data

    @property
    def is_nop_only(self) -> bool:
        insns = self.insns
        if self.insns_size == 0 or not insns:
            return False
        # Fast C-level check avoiding Python generator allocation on 99.9% non-NOP methods
        return insns[0] == 0 and not any(insns)


@dataclass(slots=True)
class EncodedMethod:
    method_idx: int  # absolute, not diff
    access_flags: int
    code_off: int
    code_item: CodeItem | None = None


@dataclass(slots=True)
class EncodedField:
    field_idx: int
    access_flags: int


@dataclass(slots=True)
class ClassData:
    static_fields: list[EncodedField]
    instance_fields: list[EncodedField]
    direct_methods: list[EncodedMethod]
    virtual_methods: list[EncodedMethod]


@dataclass(slots=True)
class ClassDef:
    class_idx: int
    access_flags: int
    superclass_idx: int
    interfaces_off: int
    source_file_idx: int
    annotations_off: int
    class_data_off: int
    static_values_off: int
    class_data: ClassData | None = None


@dataclass
class DexFile:
    data: bytes
    fmt: str  # '<' or '>'
    header: DexHeader
    class_defs: list[ClassDef] = field(default_factory=list)
    _code_items: list[CodeItem] = field(default_factory=list)
    _string_cache: dict[int, str | None] = field(default_factory=dict, repr=False, compare=False)
    _type_cache: dict[int, str | None] = field(default_factory=dict, repr=False, compare=False)
    _proto_sig_cache: dict[int, str] = field(default_factory=dict, repr=False, compare=False)
    _method_name_cache: dict[int, str | None] = field(default_factory=dict, repr=False, compare=False)
    _method_full_cache: dict[int, tuple[str | None, str | None]] = field(
        default_factory=dict, repr=False, compare=False
    )
    _field_full_cache: dict[int, tuple[str | None, str | None]] = field(
        default_factory=dict, repr=False, compare=False
    )

    CLASSDEF_STRUCT_SIZE: ClassVar[int] = 32

    def __post_init__(self) -> None:
        unpackers = _STRUCTS_BE if self.fmt == ">" else _STRUCTS_LE
        self._u32: Any = unpackers[0]
        self._u16: Any = unpackers[1]
        self._u3i: Any = unpackers[2]
        self._uhhi: Any = unpackers[3]
        self._u8i: Any = unpackers[4]
        self._uci: Any = unpackers[5]

    @staticmethod
    def parse(data: bytes, *, parse_class_data: bool = True) -> DexFile:
        if len(data) < HEADER_SIZE:
            raise ValueError(f"Data too small for DEX header: {len(data)} < {HEADER_SIZE}")

        endian_tag = struct.unpack_from("<I", data, 40)[0]
        if endian_tag == ENDIAN_CONSTANT:
            fmt = "<"
        elif endian_tag == REVERSE_ENDIAN_CONSTANT:
            fmt = ">"
        else:
            fmt = "<"

        header = DexHeader.parse(data, fmt)
        dex = DexFile(data=data, fmt=fmt, header=header)
        dex._parse_class_defs(parse_class_data=parse_class_data)
        return dex

    def _parse_class_defs(self, *, parse_class_data: bool = True) -> None:
        h = self.header
        data = self.data
        data_len = len(data)
        if h.class_defs_size == 0 or h.class_defs_off == 0:
            return
        if h.class_defs_off < HEADER_SIZE or h.class_defs_off >= data_len:
            return

        # Clamp count upfront so anti-parser 0x7FFFFFFF counts never spin.
        max_possible = (data_len - h.class_defs_off) // self.CLASSDEF_STRUCT_SIZE
        count = min(h.class_defs_size, max(0, max_possible))
        u8i = self._u8i
        class_defs = self.class_defs
        base_off = h.class_defs_off
        step = self.CLASSDEF_STRUCT_SIZE

        for i in range(count):
            off = base_off + i * step
            if off + step > data_len:
                break
            vals = u8i(data, off)
            cd_off = vals[6]
            cdata: ClassData | None = None
            if parse_class_data and HEADER_SIZE <= cd_off < data_len:
                try:
                    cdata = self._parse_class_data(cd_off)
                except (IndexError, ValueError, struct.error):
                    cdata = None
            class_defs.append(
                ClassDef(
                    class_idx=vals[0],
                    access_flags=vals[1],
                    superclass_idx=vals[2],
                    interfaces_off=vals[3],
                    source_file_idx=vals[4],
                    annotations_off=vals[5],
                    class_data_off=cd_off,
                    static_values_off=vals[7],
                    class_data=cdata,
                )
            )

    def _parse_class_data(self, off: int) -> ClassData:
        data = self.data
        static_fields_size, off = _uleb128(data, off)
        instance_fields_size, off = _uleb128(data, off)
        direct_methods_size, off = _uleb128(data, off)
        virtual_methods_size, off = _uleb128(data, off)

        # Upfront lower-bound check: each encoded_field needs >= 2 bytes and
        # each encoded_method needs >= 3 bytes. Rejects malformed/anti-jadx
        # count bombs in O(1) without allocating large lists.
        min_needed = (
            (static_fields_size + instance_fields_size) * 2
            + (direct_methods_size + virtual_methods_size) * 3
        )
        if off + min_needed > len(data):
            raise ValueError("class_data member counts exceed remaining DEX bytes")

        static_fields, off = (
            self._parse_encoded_fields(off, static_fields_size) if static_fields_size else ([], off)
        )
        instance_fields, off = (
            self._parse_encoded_fields(off, instance_fields_size)
            if instance_fields_size
            else ([], off)
        )
        direct_methods, off = (
            self._parse_encoded_methods(off, direct_methods_size)
            if direct_methods_size
            else ([], off)
        )
        virtual_methods, off = (
            self._parse_encoded_methods(off, virtual_methods_size)
            if virtual_methods_size
            else ([], off)
        )

        return ClassData(
            static_fields=static_fields,
            instance_fields=instance_fields,
            direct_methods=direct_methods,
            virtual_methods=virtual_methods,
        )

    def _parse_encoded_fields(self, off: int, count: int) -> tuple[list[EncodedField], int]:
        data = self.data
        if count < 0 or off + count * 2 > len(data):
            raise ValueError("encoded_fields count exceeds DEX bounds")
        fields: list[EncodedField] = []
        idx = 0
        for _ in range(count):
            idx_diff, off = _uleb128(data, off)
            access_flags, off = _uleb128(data, off)
            idx += idx_diff
            if idx > 0xFFFFFFFF:
                raise ValueError("encoded_field index overflow")
            fields.append(EncodedField(field_idx=idx, access_flags=access_flags))
        return fields, off

    def _parse_encoded_methods(self, off: int, count: int) -> tuple[list[EncodedMethod], int]:
        data = self.data
        data_len = len(data)
        if count < 0 or off + count * 3 > data_len:
            raise ValueError("encoded_methods count exceeds DEX bounds")
        methods: list[EncodedMethod] = []
        uci = self._uci
        code_items = self._code_items
        idx = 0
        for _ in range(count):
            idx_diff, off = _uleb128(data, off)
            access_flags, off = _uleb128(data, off)
            code_off, off = _uleb128(data, off)
            idx += idx_diff
            if idx > 0xFFFFFFFF:
                raise ValueError("encoded_method index overflow")
            code_item: CodeItem | None = None
            if HEADER_SIZE <= code_off <= data_len - 16:
                vals = uci(data, code_off)
                insns_size = vals[5]
                insns_off = code_off + 16
                available = data_len - insns_off
                insns_byte_count = insns_size * 2
                if insns_byte_count > available:
                    insns_byte_count = available
                code_item = CodeItem(
                    registers_size=vals[0],
                    ins_size=vals[1],
                    outs_size=vals[2],
                    tries_size=vals[3],
                    debug_info_off=vals[4],
                    insns_size=insns_size,
                    insns=data[insns_off : insns_off + insns_byte_count],
                    offset=code_off,
                )
                code_items.append(code_item)
            methods.append(
                EncodedMethod(
                    method_idx=idx,
                    access_flags=access_flags,
                    code_off=code_off,
                    code_item=code_item,
                )
            )
        return methods, off

    def _parse_code_item(self, off: int) -> CodeItem:
        data_len = len(self.data)
        if off < HEADER_SIZE or off + 16 > data_len:
            raise IndexError("code_item header out of bounds")

        vals = self._uci(self.data, off)
        insns_size = vals[5]
        insns_off = off + 16
        available = max(0, data_len - insns_off)
        insns_byte_count = min(insns_size * 2, available)
        insns = self.data[insns_off : insns_off + insns_byte_count]

        item = CodeItem(
            registers_size=vals[0],
            ins_size=vals[1],
            outs_size=vals[2],
            tries_size=vals[3],
            debug_info_off=vals[4],
            insns_size=insns_size,
            insns=insns,
            offset=off,
        )
        self._code_items.append(item)
        return item

    @property
    def code_items(self) -> list[CodeItem]:
        return list(self._code_items)

    def get_string(self, idx: int) -> str | None:
        cache = self._string_cache
        if idx in cache:
            return cache[idx]
        h = self.header
        data = self.data
        data_len = len(data)
        if idx < 0 or idx >= h.string_ids_size or h.string_ids_off < HEADER_SIZE:
            return None
        str_id_off = h.string_ids_off + idx * 4
        if str_id_off + 4 > data_len:
            return None
        data_off = self._u32(data, str_id_off)[0]
        if data_off < HEADER_SIZE or data_off >= data_len:
            cache[idx] = None
            return None
        try:
            utf16_len, pos = _uleb128(data, data_off)
            # Each UTF-16 code unit takes at most 3 bytes in MUTF-8; bound scan
            # window to prevent O(N^2) scans on adversarial non-null-terminated tails.
            window = utf16_len * 3 + 16
            if window < 256:
                window = 256
            elif window > _MAX_STRING_SCAN_BYTES:
                window = _MAX_STRING_SCAN_BYTES
            scan_cap = pos + window
            if scan_cap > data_len:
                scan_cap = data_len
            end = data.find(0, pos, scan_cap)
            if end < 0:
                cache[idx] = None
                return None
            raw = data[pos:end]
            # Handle Modified UTF-8 encoded null bytes (\xC0\x80 -> \x00) cleanly
            if b"\xc0\x80" in raw:
                raw = raw.replace(b"\xc0\x80", b"\x00")
            decoded = raw.decode("utf-8", errors="replace")
            cache[idx] = decoded
            return decoded
        except (IndexError, ValueError, UnicodeDecodeError):
            cache[idx] = None
            return None

    @staticmethod
    def iter_strings_from_bytes(
        data: bytes, limit: int | None = None
    ) -> Iterator[tuple[int, str]]:
        """Header-only fast path yielding ``(string_idx, value)`` without parsing class_defs/CodeItems."""
        if len(data) < HEADER_SIZE:
            return
        endian_tag = struct.unpack_from("<I", data, 40)[0]
        fmt = ">" if endian_tag == REVERSE_ENDIAN_CONSTANT else "<"
        string_ids_size, string_ids_off = struct.unpack_from(f"{fmt}2I", data, 56)
        data_len = len(data)
        if string_ids_size <= 0 or string_ids_off < HEADER_SIZE or string_ids_off >= data_len:
            return
        max_avail = (data_len - string_ids_off) // 4
        if max_avail <= 0:
            return
        count = min(string_ids_size, max_avail)
        if limit is not None and limit < count:
            count = limit
        offs = struct.unpack_from(f"{fmt}{count}I", data, string_ids_off)
        find = data.find
        for idx, data_off in enumerate(offs):
            if data_off < HEADER_SIZE or data_off >= data_len:
                continue
            b0 = data[data_off]
            if b0 < 0x80:
                utf16_len = b0
                pos = data_off + 1
            else:
                try:
                    utf16_len, pos = _uleb128(data, data_off)
                except (IndexError, ValueError):
                    continue
            window = utf16_len * 3 + 16
            if window < 256:
                window = 256
            elif window > _MAX_STRING_SCAN_BYTES:
                window = _MAX_STRING_SCAN_BYTES
            scan_cap = pos + window
            if scan_cap > data_len:
                scan_cap = data_len
            end = find(0, pos, scan_cap)
            if end <= pos:
                continue
            raw = data[pos:end]
            if b"\xc0\x80" in raw:
                raw = raw.replace(b"\xc0\x80", b"\x00")
            yield idx, raw.decode("utf-8", errors="replace")

    def iter_strings(self, limit: int | None = None) -> Iterator[tuple[int, str]]:
        """Yield ``(string_idx, value)`` rapidly across the DEX string pool without caching bloat."""
        return self.iter_strings_from_bytes(self.data, limit=limit)

    def get_type_name(self, idx: int) -> str | None:
        cache = self._type_cache
        if idx in cache:
            return cache[idx]
        h = self.header
        if idx < 0 or idx >= h.type_ids_size or h.type_ids_off < HEADER_SIZE:
            return None
        type_id_off = h.type_ids_off + idx * 4
        if type_id_off + 4 > len(self.data):
            return None
        string_idx = self._u32(self.data, type_id_off)[0]
        val = self.get_string(string_idx)
        cache[idx] = val
        return val

    def get_proto(self, idx: int) -> tuple[str | None, str | None, list[str]]:
        """Resolve proto_idx to (shorty, return_type, param_types)."""
        h = self.header
        data = self.data
        data_len = len(data)
        if idx < 0 or idx >= h.proto_ids_size or h.proto_ids_off < HEADER_SIZE:
            return None, None, []
        pid_off = h.proto_ids_off + idx * 12
        if pid_off + 12 > data_len:
            return None, None, []
        shorty_idx, ret_type_idx, params_off = self._u3i(data, pid_off)
        shorty = self.get_string(shorty_idx)
        ret_type = self.get_type_name(ret_type_idx)
        params: list[str] = []
        if HEADER_SIZE <= params_off <= data_len - 4:
            count = self._u32(data, params_off)[0]
            if count <= 256 and params_off + 4 + count * 2 <= data_len:
                u16 = self._u16
                for i in range(count):
                    t_idx = u16(data, params_off + 4 + i * 2)[0]
                    t_name = self.get_type_name(t_idx)
                    if t_name:
                        params.append(t_name)
        return shorty, ret_type, params

    def _get_proto_signature_str(self, idx: int) -> str:
        cached = self._proto_sig_cache.get(idx)
        if cached is not None:
            return cached
        _, ret_type, params = self.get_proto(idx)
        sig = f"({''.join(params)}){ret_type or 'V'}"
        self._proto_sig_cache[idx] = sig
        return sig

    def get_method_name(self, idx: int) -> str | None:
        """Resolve method_idx to the method's simple name."""
        cache = self._method_name_cache
        if idx in cache:
            return cache[idx]
        h = self.header
        if idx < 0 or idx >= h.method_ids_size or h.method_ids_off < HEADER_SIZE:
            return None
        mid_off = h.method_ids_off + idx * 8
        if mid_off + 8 > len(self.data):
            return None
        name_idx = self._u32(self.data, mid_off + 4)[0]
        val = self.get_string(name_idx)
        cache[idx] = val
        return val

    def get_method_full(self, idx: int) -> tuple[str | None, str | None]:
        """Resolve method_idx to (class_descriptor, method_name)."""
        cache = self._method_full_cache
        if idx in cache:
            return cache[idx]
        h = self.header
        if idx < 0 or idx >= h.method_ids_size or h.method_ids_off < HEADER_SIZE:
            return None, None
        mid_off = h.method_ids_off + idx * 8
        if mid_off + 8 > len(self.data):
            return None, None
        vals = self._uhhi(self.data, mid_off)
        res = (self.get_type_name(vals[0]), self.get_string(vals[2]))
        cache[idx] = res
        return res

    def get_method_signature(self, idx: int) -> tuple[str | None, str | None, str]:
        """Resolve method_idx to (class_descriptor, method_name, '(params)ret')."""
        h = self.header
        if idx < 0 or idx >= h.method_ids_size or h.method_ids_off < HEADER_SIZE:
            return None, None, "()?"
        mid_off = h.method_ids_off + idx * 8
        if mid_off + 8 > len(self.data):
            return None, None, "()?"
        cls_idx, proto_idx, name_idx = self._uhhi(self.data, mid_off)
        proto_str = self._get_proto_signature_str(proto_idx)
        return self.get_type_name(cls_idx), self.get_string(name_idx), proto_str

    def get_field_full(self, idx: int) -> tuple[str | None, str | None]:
        """Resolve field_idx to (class_descriptor, field_name)."""
        cache = self._field_full_cache
        if idx in cache:
            return cache[idx]
        h = self.header
        if idx < 0 or idx >= h.field_ids_size or h.field_ids_off < HEADER_SIZE:
            return None, None
        fid_off = h.field_ids_off + idx * 8
        if fid_off + 8 > len(self.data):
            return None, None
        vals = self._uhhi(self.data, fid_off)
        res = (self.get_type_name(vals[0]), self.get_string(vals[2]))
        cache[idx] = res
        return res

    def get_field_detail(self, idx: int) -> tuple[str | None, str | None, str | None]:
        """Resolve field_idx to (class_descriptor, field_name, field_type)."""
        h = self.header
        if idx < 0 or idx >= h.field_ids_size or h.field_ids_off < HEADER_SIZE:
            return None, None, None
        fid_off = h.field_ids_off + idx * 8
        if fid_off + 8 > len(self.data):
            return None, None, None
        cls_idx, type_idx, name_idx = self._uhhi(self.data, fid_off)
        return self.get_type_name(cls_idx), self.get_string(name_idx), self.get_type_name(type_idx)

    def get_interfaces(self, cdef: ClassDef) -> list[str]:
        """Resolve the interface type descriptors implemented by ``cdef``."""
        off = cdef.interfaces_off
        data_len = len(self.data)
        if off < HEADER_SIZE or off + 4 > data_len:
            return []
        count = self._u32(self.data, off)[0]
        if count > _MAX_TYPE_LIST_ENTRIES or off + 4 + count * 2 > data_len:
            return []
        interfaces: list[str] = []
        u16 = self._u16
        for i in range(count):
            t_idx = u16(self.data, off + 4 + i * 2)[0]
            t_name = self.get_type_name(t_idx)
            if t_name:
                interfaces.append(t_name)
        return interfaces

    def get_source_file(self, cdef: ClassDef) -> str | None:
        if cdef.source_file_idx == 0xFFFFFFFF:
            return None
        return self.get_string(cdef.source_file_idx)

    @property
    def all_methods(self) -> list[EncodedMethod]:
        methods: list[EncodedMethod] = []
        for cdef in self.class_defs:
            if cdef.class_data:
                methods.extend(cdef.class_data.direct_methods)
                methods.extend(cdef.class_data.virtual_methods)
        return methods

    def compute_checksum(self) -> int:
        return compute_dex_checksum(self.data)

    def compute_signature(self) -> bytes:
        return compute_dex_signature(self.data)


def compute_dex_signature(data: bytes | bytearray) -> bytes:
    """Compute the DEX SHA-1 signature over bytes ``[32:]``."""
    return hashlib.sha1(memoryview(data)[32:]).digest()


def compute_dex_checksum(data: bytes | bytearray) -> int:
    """Compute the DEX Adler32 checksum over bytes ``[12:]``."""
    return zlib.adler32(memoryview(data)[12:]) & 0xFFFFFFFF
