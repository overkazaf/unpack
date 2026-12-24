"""Native ELF (.so) binary analyzer with pure-Python ELF32/ELF64 fallback.

Inspects Android native libraries for architecture, security mitigations
(PIE, NX, RELRO, stack canary, stripped status), section Shannon entropy
(correctly skipping ``SHT_NOBITS`` ``.bss``), ``PT_LOAD`` fallback symbol/needed
recovery for section-header-stripped packer binaries, ``JNI_OnLoad`` entropy &
dynamic ``RegisterNatives`` heuristics, ``.init_array`` unpacker constructors,
UPX / custom packer section anomalies, and OLLVM control-flow flattening /
string encryption indicators.
"""

from __future__ import annotations

import hashlib
import io
import math
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from unpack.logging_config import get_logger

log = get_logger(__name__)

_MAX_APK_SO_ENTRY_BYTES = 256 * 1024 * 1024
_MAX_APK_SO_TOTAL_BYTES = 512 * 1024 * 1024
_MAX_LIEF_ENRICH_BYTES = 64 * 1024 * 1024
_MAX_LIEF_LIST_FALLBACK_BYTES = 4 * 1024 * 1024

# ELF constants
_ELF_MAGIC = b"\x7fELF"
_ELFCLASS32 = 1
_ELFCLASS64 = 2
_ELFDATA2LSB = 1
_ELFDATA2MSB = 2

_ET_EXEC = 2
_ET_DYN = 3

_PT_LOAD = 1
_PT_DYNAMIC = 2
_PT_GNU_STACK = 0x6474E551
_PT_GNU_RELRO = 0x6474E552

_PF_X = 0x1

_SHT_SYMTAB = 2
_SHT_STRTAB = 3
_SHT_DYNAMIC = 6
_SHT_NOBITS = 8
_SHT_DYNSYM = 11
_SHT_INIT_ARRAY = 14

_DT_NULL = 0
_DT_NEEDED = 1
_DT_HASH = 4
_DT_STRTAB = 5
_DT_SYMTAB = 6
_DT_STRSZ = 10
_DT_INIT = 12
_DT_BIND_NOW = 24
_DT_INIT_ARRAY = 25
_DT_INIT_ARRAYSZ = 27
_DT_FLAGS = 30
_DT_GNU_HASH = 0x6FFFFEF5
_DT_FLAGS_1 = 0x6FFFFFFB
_DF_BIND_NOW = 0x8
_DF_1_NOW = 0x1

_EM_MAP: dict[int, str] = {
    3: "x86",
    40: "armeabi-v7a",
    62: "x86_64",
    183: "arm64-v8a",
    243: "riscv64",
}

_VMP_SYMBOL_PATTERNS: tuple[str, ...] = (
    "vm_interpret", "vminterpret", "bytecode_handler",
    "vmp_entry", "vmpentry", "runvmp", "vmp_decode", "vm_exec",
    "vmp_exec", "vmp_dispatch", "vmp_handler", "vmp_bridge", "vmp_stub", "libvmp",
)
# Case-aware VMP identifier boundary matcher rejecting C++ Itanium parameter codes
# (e.g. RVmPv, EPKvmPm, JavaVMP7_JavaVM) and C functions like sqlite3_vmprintf.
_VMP_TOKEN_RE = re.compile(
    r"(?<!Java)(?<!java)(?:"
    r"(?:^|[_0-9]|(?<=[a-z]))(?:Vmp|VMP)(?:$|[_0-9]|(?=[A-Z][a-z]))"
    r"|(?:^|[_0-9])vmp(?:$|[_0-9]|(?=[A-Z])|v$)"
    r")"
)
_DEX2C_SYMBOL_PATTERNS: tuple[str, ...] = (
    "dtcloader",
)
_DEX2C_TOKEN_RE = re.compile(
    r"(?<!convert)(?:^|lib|[_0-9])(?:dex2c|java2c|native_bridge)(?:$|[_0-9]|v$)",
    re.IGNORECASE,
)
_ANTI_DEBUG_PATTERNS: tuple[str, ...] = (
    "ptrace", "inotify_add_watch", "frida", "gum-js-loop",
    "tracerpid", "android_dlopen_ext", "anti_debug", "antidebug",
)
_CRYPTO_PATTERNS: tuple[str, ...] = (
    "aes_", "evp_encrypt", "evp_decrypt", "rc4", "chacha",
    "sha256", "hmac", "rsa_", "whitebox",
)
_OLLVM_SYMBOL_PATTERNS: tuple[str, ...] = (
    "datadiv_decode", "ollvm", "hikari", "armariris", "bcf_", "fla_dispatch",
)
_SECURITY_LIB_KEYWORDS: tuple[str, ...] = (
    "jiagu", "shell", "protect", "shield", "guard", "sec", "safe",
    "vmp", "dexhelper", "chaos", "mogosec", "ijiami", "nqshield",
    "covault", "liapp", "dexprotector", "sgmain", "mobisec", "obfus",
    "pairip", "bangcle", "ydsec", "nesec",
)
_ANOMALOUS_SECTION_NAMES: tuple[str, ...] = (
    ".upx", "upx0", "upx1", ".jiagu", ".bangcle", ".sec", ".shell",
    ".vmp", ".ollvm", ".protect", ".pack", ".enc", ".ijm",
)

# Regex detecting embedded JNI RegisterNatives class descriptor + method signature tables
_JNI_CLASS_DESC_RE = re.compile(rb"L[a-zA-Z0-9_$]+(?:/[a-zA-Z0-9_$]+){1,12};\x00")
_JNI_METHOD_SIG_RE = re.compile(
    rb"\((?:[ZBCSIJFD]|\[*(?:[ZBCSIJFD]|L[a-zA-Z0-9_$/]+;))*\)"
    rb"(?:[VZBCSIJFD]|\[*(?:[ZBCSIJFD]|L[a-zA-Z0-9_$/]+;))\x00"
)


def shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (range 0.0 .. 8.0) using C-level byte counting."""
    if not data:
        return 0.0
    sample = data if len(data) <= 65536 else data[:: max(2, len(data) // 65536)]
    length = len(sample)
    count_fn = sample.count
    log2 = math.log2
    ent = 0.0
    for b in range(256):
        c = count_fn(b)
        if c:
            p = c / length
            ent -= p * log2(p)
    return round(ent, 3)


@dataclass
class ElfSectionInfo:
    name: str
    offset: int
    size: int
    entropy: float
    flags: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "offset": self.offset,
            "size": self.size,
            "entropy": self.entropy,
            "flags": self.flags,
        }


@dataclass
class NativeLibInfo:
    name: str
    path: str = ""
    abi: str = ""
    size_bytes: int = 0
    sha256: str = ""
    is_elf: bool = False
    elf_class: str = ""  # "ELF64" | "ELF32" | ""
    arch: str = ""
    is_pie: bool = False
    has_nx: bool = False
    relro: str = "none"  # "full" | "partial" | "none"
    has_canary: bool = False
    is_stripped: bool = True
    has_jni_onload: bool = False
    jni_exports: list[str] = field(default_factory=list)
    needed_libs: list[str] = field(default_factory=list)
    entropy: float = 0.0
    max_section_entropy: float = 0.0
    sections: list[ElfSectionInfo] = field(default_factory=list)
    vmp_indicators: list[str] = field(default_factory=list)
    dex2c_indicators: list[str] = field(default_factory=list)
    anti_debug_indicators: list[str] = field(default_factory=list)
    crypto_indicators: list[str] = field(default_factory=list)
    is_security_related: bool = False
    parser_backend: str = "builtin"
    risk_flags: list[str] = field(default_factory=list)
    # Additive commercial native intelligence fields
    jni_onload_entropy: float = 0.0
    uses_register_natives: bool = False
    init_array_count: int = 0
    section_headers_stripped: bool = False
    packer_indicators: list[str] = field(default_factory=list)
    ollvm_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "path": self.path,
            "abi": self.abi,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "is_elf": self.is_elf,
            "elf_class": self.elf_class,
            "arch": self.arch,
            "is_pie": self.is_pie,
            "has_nx": self.has_nx,
            "relro": self.relro,
            "has_canary": self.has_canary,
            "is_stripped": self.is_stripped,
            "has_jni_onload": self.has_jni_onload,
            "jni_exports": self.jni_exports,
            "needed_libs": self.needed_libs,
            "entropy": self.entropy,
            "max_section_entropy": self.max_section_entropy,
            "sections": [s.to_dict() for s in self.sections],
            "vmp_indicators": self.vmp_indicators,
            "dex2c_indicators": self.dex2c_indicators,
            "anti_debug_indicators": self.anti_debug_indicators,
            "crypto_indicators": self.crypto_indicators,
            "is_security_related": self.is_security_related,
            "parser_backend": self.parser_backend,
            "risk_flags": self.risk_flags,
            "jni_onload_entropy": self.jni_onload_entropy,
            "uses_register_natives": self.uses_register_natives,
            "init_array_count": self.init_array_count,
            "section_headers_stripped": self.section_headers_stripped,
            "packer_indicators": self.packer_indicators,
            "ollvm_indicators": self.ollvm_indicators,
        }


def _read_cstr(blob: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(blob):
        return ""
    end = blob.find(b"\x00", offset)
    if end == -1:
        end = min(len(blob), offset + 256)
    return blob[offset:end].decode("utf-8", errors="replace")


def _infer_abi_from_path(path: str) -> str:
    parts = path.replace("\\", "/").split("/")
    if len(parts) >= 3 and parts[0] == "lib":
        return parts[1]
    return ""


def _vaddr_to_offset(vaddr: int, load_segments: list[tuple[int, int, int]]) -> int | None:
    """Map an ELF virtual address to a file offset using ``PT_LOAD`` segments."""
    for seg_vaddr, seg_off, seg_filesz in load_segments:
        if seg_vaddr <= vaddr < seg_vaddr + seg_filesz:
            return seg_off + (vaddr - seg_vaddr)
    return None


class NativeAnalyzer:
    """Analyzes native ELF ``.so`` files from bytes, disk, or inside APKs."""

    def analyze_bytes(
        self,
        data: bytes,
        name: str,
        abi: str = "",
        path: str = "",
    ) -> NativeLibInfo:
        info = NativeLibInfo(
            name=name,
            path=path or name,
            abi=abi or _infer_abi_from_path(path),
            size_bytes=len(data),
            sha256=hashlib.sha256(data).hexdigest(),
            entropy=shannon_entropy(data[: 2 * 1024 * 1024]),
            is_security_related=any(kw in name.lower() for kw in _SECURITY_LIB_KEYWORDS),
        )

        if len(data) < 52 or data[:4] != _ELF_MAGIC:
            return info

        info.is_elf = True
        has_builtin_symbols = self._parse_elf_builtin(data, info)

        # Optional LIEF fallback enrichment when builtin parser found neither symbols nor sections
        if not has_builtin_symbols and not info.sections:
            self._try_enrich_lief(data, info)

        # Derive risk flags
        self._compute_risk_flags(info)
        return info

    def analyze_file(self, so_path: Path, abi: str = "") -> NativeLibInfo:
        data = so_path.read_bytes()
        return self.analyze_bytes(data, name=so_path.name, abi=abi, path=str(so_path))

    def analyze_apk(
        self,
        apk_path: Path,
        max_libs: int = 200,
        *,
        max_entry_bytes: int = _MAX_APK_SO_ENTRY_BYTES,
        max_total_bytes: int = _MAX_APK_SO_TOTAL_BYTES,
    ) -> list[NativeLibInfo]:
        results: list[NativeLibInfo] = []
        if not zipfile.is_zipfile(apk_path):
            return results
        total_read = [0]

        def _collect_from_zf(zf: zipfile.ZipFile, path_prefix: str = "") -> None:
            so_entries = sorted(
                e for e in zf.namelist() if e.startswith("lib/") and e.endswith(".so")
            )
            for entry in so_entries:
                if len(results) >= max_libs:
                    break
                remaining = max_total_bytes - total_read[0]
                if remaining <= 0:
                    break
                eff_limit = min(max_entry_bytes, remaining)
                try:
                    info_z = zf.getinfo(entry)
                    if info_z.file_size > eff_limit:
                        continue
                    with zf.open(info_z, "r") as fp:
                        data = fp.read(eff_limit + 1)
                    if len(data) > eff_limit:
                        log.debug("Skipping oversized/zip-bomb native lib entry %s", entry)
                        continue
                except (KeyError, ValueError, zipfile.BadZipFile, OSError):
                    continue
                total_read[0] += len(data)
                basename = entry.rsplit("/", 1)[-1]
                abi = _infer_abi_from_path(entry)
                full_path = f"{path_prefix}{entry}" if path_prefix else entry
                results.append(self.analyze_bytes(data, name=basename, abi=abi, path=full_path))

        with zipfile.ZipFile(apk_path, "r") as zf:
            _collect_from_zf(zf)
            if not results:
                # Transparent fallback for .apks / .xapk split bundles storing .so inside split_*.apk
                nested_apks = sorted(
                    (
                        i
                        for i in zf.infolist()
                        if not i.is_dir() and i.filename.lower().endswith(".apk")
                    ),
                    key=lambda i: (
                        0 if i.filename.rsplit("/", 1)[-1].lower() == "base.apk" else 1,
                        i.filename,
                    ),
                )
                for apk_info in nested_apks:
                    if len(results) >= max_libs or total_read[0] >= max_total_bytes:
                        break
                    split_cap = min(max_total_bytes - total_read[0] + 64 * 1024 * 1024, max_total_bytes)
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
                            _collect_from_zf(inner_zf, path_prefix=pref)
                    except (ValueError, zipfile.BadZipFile, OSError):
                        continue
        return results

    # -- Builtin ELF32 / ELF64 parser --------------------------------------

    def _parse_elf_builtin(self, data: bytes, info: NativeLibInfo) -> bool:
        ei_class = data[4]
        ei_data = data[5]
        if ei_class not in (_ELFCLASS32, _ELFCLASS64):
            return False
        endian = "<" if ei_data == _ELFDATA2LSB else (">" if ei_data == _ELFDATA2MSB else "<")
        is64 = ei_class == _ELFCLASS64
        ptr_sz = 8 if is64 else 4
        info.elf_class = "ELF64" if is64 else "ELF32"

        try:
            if is64:
                if len(data) < 64:
                    return False
                e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
                e_phoff, e_shoff = struct.unpack_from(f"{endian}QQ", data, 32)
                e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                    f"{endian}5H", data, 54
                )
            else:
                e_type, e_machine = struct.unpack_from(f"{endian}HH", data, 16)
                e_phoff, e_shoff = struct.unpack_from(f"{endian}II", data, 28)
                e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                    f"{endian}5H", data, 42
                )
        except struct.error:
            return False

        info.arch = _EM_MAP.get(e_machine, f"machine_{e_machine}")
        info.is_pie = e_type == _ET_DYN

        # Detect UPX magic signature anywhere in the header/stub region
        if b"UPX!" in data[:4096]:
            info.packer_indicators.append("UPX_magic")

        # Program headers: PT_LOAD (vaddr->offset), NX, RELRO, PT_DYNAMIC
        has_gnu_stack = False
        stack_exec = False
        has_relro = False
        bind_now = False
        dyn_file_off = 0
        dyn_file_size = 0
        load_segments: list[tuple[int, int, int]] = []

        if e_phoff > 0 and e_phnum > 0 and e_phentsize >= (56 if is64 else 32):
            for i in range(min(e_phnum, 256)):
                off = e_phoff + i * e_phentsize
                if off + (56 if is64 else 32) > len(data):
                    break
                if is64:
                    p_type, p_flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
                        f"{endian}IIQQQQ", data, off
                    )
                else:
                    p_type, p_offset, p_vaddr, _paddr, p_filesz, _memsz, p_flags = (
                        struct.unpack_from(f"{endian}7I", data, off)
                    )

                if p_type == _PT_LOAD and p_filesz > 0 and p_offset + p_filesz <= len(data):
                    load_segments.append((p_vaddr, p_offset, p_filesz))
                elif p_type == _PT_GNU_STACK:
                    has_gnu_stack = True
                    stack_exec = bool(p_flags & _PF_X)
                elif p_type == _PT_GNU_RELRO:
                    has_relro = True
                elif p_type == _PT_DYNAMIC:
                    dyn_file_off = p_offset
                    dyn_file_size = p_filesz

        info.has_nx = has_gnu_stack and not stack_exec

        # Section headers
        raw_sections: list[tuple[int, int, int, int, int, int, int, int]] = []
        if e_shoff > 0 and e_shnum > 0 and e_shentsize >= (64 if is64 else 40):
            for i in range(min(e_shnum, 512)):
                off = e_shoff + i * e_shentsize
                if off + (64 if is64 else 40) > len(data):
                    break
                if is64:
                    (
                        sh_name, sh_type, sh_flags, sh_addr, sh_offset,
                        sh_size, sh_link, _info, _align, sh_entsize,
                    ) = struct.unpack_from(f"{endian}IIQQQQIIQQ", data, off)
                else:
                    (
                        sh_name, sh_type, sh_flags, sh_addr, sh_offset,
                        sh_size, sh_link, _info, _align, sh_entsize,
                    ) = struct.unpack_from(f"{endian}10I", data, off)
                raw_sections.append(
                    (sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize)
                )

        if not raw_sections and (e_phnum > 0 and (dyn_file_size > 0 or load_segments)):
            info.section_headers_stripped = True
            info.packer_indicators.append("stripped_section_headers")

        shstrtab = b""
        if 0 <= e_shstrndx < len(raw_sections):
            _, _, _, _, s_off, s_size, _, _ = raw_sections[e_shstrndx]
            if s_off + s_size <= len(data):
                shstrtab = data[s_off : s_off + s_size]

        has_symtab = False
        dynsym_sec: tuple[int, int, int, int] | None = None
        symtab_sec: tuple[int, int, int, int] | None = None
        dynamic_sec: tuple[int, int, int] | None = None
        text_slice = b""
        text_sec_tuple: tuple[int, int, int] | None = None  # (sh_addr, sh_offset, sh_size)

        max_ent = 0.0
        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size, sh_link, sh_entsize in raw_sections:
            sec_name = _read_cstr(shstrtab, sh_name) if shstrtab else ""
            if sh_type == _SHT_SYMTAB:
                has_symtab = True
                symtab_sec = (sh_offset, sh_size, sh_link, sh_entsize)
            elif sh_type == _SHT_DYNSYM:
                dynsym_sec = (sh_offset, sh_size, sh_link, sh_entsize)
            elif sh_type == _SHT_DYNAMIC:
                dynamic_sec = (sh_offset, sh_size, sh_link)
            elif sh_type == _SHT_INIT_ARRAY or sec_name == ".init_array":
                info.init_array_count = max(info.init_array_count, sh_size // ptr_sz)

            if sec_name:
                low_sec = sec_name.lower()
                if any(anom in low_sec for anom in _ANOMALOUS_SECTION_NAMES):
                    tag = f"section:{sec_name}"
                    if tag not in info.packer_indicators:
                        info.packer_indicators.append(tag)

            if sec_name and sh_size > 0:
                if sh_type == _SHT_NOBITS:
                    # .bss has no file-backed payload; do not measure unrelated file bytes
                    info.sections.append(
                        ElfSectionInfo(
                            name=sec_name,
                            offset=sh_offset,
                            size=sh_size,
                            entropy=0.0,
                            flags=sh_flags,
                        )
                    )
                elif sh_offset + sh_size <= len(data):
                    sample = data[sh_offset : sh_offset + min(sh_size, 1024 * 1024)]
                    sec_ent = shannon_entropy(sample)
                    if sec_ent > max_ent:
                        max_ent = sec_ent
                    if sec_name == ".text":
                        text_slice = sample
                        text_sec_tuple = (sh_addr, sh_offset, sh_size)
                    info.sections.append(
                        ElfSectionInfo(
                            name=sec_name,
                            offset=sh_offset,
                            size=sh_size,
                            entropy=sec_ent,
                            flags=sh_flags,
                        )
                    )

        info.is_stripped = not has_symtab
        info.max_section_entropy = round(max_ent, 3)

        # Parse .dynamic for DT_BIND_NOW / DT_NEEDED / DT_INIT_ARRAY / DT_STRTAB / DT_SYMTAB
        dyn_off = dynamic_sec[0] if dynamic_sec else dyn_file_off
        dyn_sz = dynamic_sec[1] if dynamic_sec else dyn_file_size
        dynstr = b""
        if dynamic_sec and 0 <= dynamic_sec[2] < len(raw_sections):
            _, _, _, _, ds_off, ds_sz, _, _ = raw_sections[dynamic_sec[2]]
            if ds_off + ds_sz <= len(data):
                dynstr = data[ds_off : ds_off + ds_sz]

        needed_offsets: list[int] = []
        dt_strtab_vaddr = 0
        dt_strsz = 0
        dt_symtab_vaddr = 0
        dt_hash_vaddr = 0
        dt_gnu_hash_vaddr = 0
        dt_init_arraysz = 0
        has_dt_init = False

        if dyn_off > 0 and dyn_sz > 0 and dyn_off + dyn_sz <= len(data):
            entry_sz = 16 if is64 else 8
            fmt_dyn = f"{endian}qQ" if is64 else f"{endian}iI"
            for off in range(dyn_off, dyn_off + dyn_sz - entry_sz + 1, entry_sz):
                d_tag, d_val = struct.unpack_from(fmt_dyn, data, off)
                if d_tag == _DT_NULL:
                    break
                if (
                    d_tag == _DT_BIND_NOW
                    or (d_tag == _DT_FLAGS and (d_val & _DF_BIND_NOW))
                    or (d_tag == _DT_FLAGS_1 and (d_val & _DF_1_NOW))
                ):
                    bind_now = True
                elif d_tag == _DT_NEEDED:
                    needed_offsets.append(d_val)
                elif d_tag == _DT_STRTAB:
                    dt_strtab_vaddr = d_val
                elif d_tag == _DT_STRSZ:
                    dt_strsz = d_val
                elif d_tag == _DT_SYMTAB:
                    dt_symtab_vaddr = d_val
                elif d_tag == _DT_HASH:
                    dt_hash_vaddr = d_val
                elif d_tag == _DT_GNU_HASH:
                    dt_gnu_hash_vaddr = d_val
                elif d_tag == _DT_INIT and d_val > 0:
                    has_dt_init = True
                elif d_tag == _DT_INIT_ARRAYSZ:
                    dt_init_arraysz = d_val

        if dt_init_arraysz > 0:
            info.init_array_count = max(info.init_array_count, dt_init_arraysz // ptr_sz)
        elif has_dt_init and info.init_array_count == 0:
            info.init_array_count = 1

        # Fallback: recover .dynstr via PT_LOAD when section headers were stripped
        if not dynstr and dt_strtab_vaddr and dt_strsz > 0 and load_segments:
            str_foff = _vaddr_to_offset(dt_strtab_vaddr, load_segments)
            if str_foff is not None and str_foff + dt_strsz <= len(data):
                dynstr = data[str_foff : str_foff + dt_strsz]

        if dynstr and needed_offsets:
            info.needed_libs = [
                lib for lib in (_read_cstr(dynstr, off) for off in needed_offsets) if lib
            ]

        if has_relro:
            info.relro = "full" if bind_now else "partial"
        else:
            info.relro = "none"

        # Parse symbols from .dynsym / .symtab (and track JNI_OnLoad function address & size)
        symbols: set[str] = set()
        jni_onload_span: tuple[int, int] | None = None

        for sec_idx, sym_sec in enumerate((dynsym_sec, symtab_sec)):
            if not sym_sec:
                continue
            s_off, s_size, s_link, s_entsize = sym_sec
            strtab = b""
            if 0 <= s_link < len(raw_sections):
                _, _, _, _, st_off, st_sz, _, _ = raw_sections[s_link]
                if st_off + st_sz <= len(data):
                    strtab = data[st_off : st_off + st_sz]
            if not strtab and sec_idx == 0 and dynstr:
                strtab = dynstr
            if not strtab:
                continue
            ent_sz = s_entsize or (24 if is64 else 16)
            if ent_sz < 16 or s_off + s_size > len(data):
                continue
            count = min(s_size // ent_sz, 20000)
            for idx in range(count):
                pos = s_off + idx * ent_sz
                if is64:
                    st_name, _st_info, _st_other, _st_shndx, st_value, st_size = struct.unpack_from(
                        f"{endian}IBBHQQ", data, pos
                    )
                else:
                    st_name, st_value, st_size, _st_info, _st_other, _st_shndx = struct.unpack_from(
                        f"{endian}IIIBBH", data, pos
                    )
                if st_name == 0:
                    continue
                sym_name = _read_cstr(strtab, st_name)
                if sym_name:
                    symbols.add(sym_name)
                    if sym_name == "JNI_OnLoad" and st_value > 0:
                        jni_onload_span = (st_value, st_size)

        # Fallback: recover dynamic symbols via PT_LOAD + DT_SYMTAB when section headers are stripped
        if not dynsym_sec and dt_symtab_vaddr and dynstr and load_segments:
            sym_foff = _vaddr_to_offset(dt_symtab_vaddr, load_segments)
            if sym_foff is not None:
                ent_sz = 24 if is64 else 16
                sym_count = self._estimate_dynsym_count(
                    data, endian, load_segments, dt_hash_vaddr, dt_gnu_hash_vaddr, dt_symtab_vaddr, dt_strtab_vaddr, ent_sz
                )
                for idx in range(min(sym_count, 10000)):
                    pos = sym_foff + idx * ent_sz
                    if pos + ent_sz > len(data):
                        break
                    if is64:
                        st_name, _i, _o, _s, st_value, st_size = struct.unpack_from(
                            f"{endian}IBBHQQ", data, pos
                        )
                    else:
                        st_name, st_value, st_size, _i, _o, _s = struct.unpack_from(
                            f"{endian}IIIBBH", data, pos
                        )
                    if st_name == 0 or st_name >= len(dynstr):
                        continue
                    sym_name = _read_cstr(dynstr, st_name)
                    if sym_name and sym_name.isprintable():
                        symbols.add(sym_name)
                        if sym_name == "JNI_OnLoad" and st_value > 0:
                            jni_onload_span = (st_value, st_size)

        self._classify_symbols(symbols, info)

        # Measure JNI_OnLoad body entropy when symbol span maps into file
        if jni_onload_span is not None:
            sym_vaddr, sym_sz = jni_onload_span
            # Strip ARM Thumb LSB bit
            clean_vaddr = sym_vaddr & ~1
            eff_sz = min(max(sym_sz, 128), 65536)
            fn_off = _vaddr_to_offset(clean_vaddr, load_segments)
            if fn_off is None and text_sec_tuple is not None:
                t_addr, t_off, t_sz = text_sec_tuple
                if t_addr <= clean_vaddr < t_addr + t_sz:
                    fn_off = t_off + (clean_vaddr - t_addr)
            if fn_off is not None and fn_off + 16 <= len(data):
                fn_bytes = data[fn_off : min(len(data), fn_off + eff_sz)]
                info.jni_onload_entropy = shannon_entropy(fn_bytes)

        # Detect dynamic RegisterNatives usage:
        # JNI_OnLoad present with zero static Java_* exports + embedded JNI descriptor/sig tables
        has_static_java_exports = any(s.startswith("Java_") for s in info.jni_exports)
        if info.has_jni_onload and not has_static_java_exports:
            sample_blob = data[: 2 * 1024 * 1024]
            if (
                b"RegisterNatives" in sample_blob
                or (_JNI_CLASS_DESC_RE.search(sample_blob) and _JNI_METHOD_SIG_RE.search(sample_blob))
            ):
                info.uses_register_natives = True

        # Detect OLLVM AArch64 control-flow flattening / string decryptors in .text
        self._detect_ollvm_heuristics(data, text_slice, info)
        return bool(symbols)

    @staticmethod
    def _estimate_dynsym_count(
        data: bytes,
        endian: str,
        load_segments: list[tuple[int, int, int]],
        dt_hash_vaddr: int,
        dt_gnu_hash_vaddr: int,
        dt_symtab_vaddr: int,
        dt_strtab_vaddr: int,
        ent_sz: int,
    ) -> int:
        # 1. Classic SysV DT_HASH header: [nbucket (u32), nchain (u32)] where nchain == dynsym count
        if dt_hash_vaddr:
            hoff = _vaddr_to_offset(dt_hash_vaddr, load_segments)
            if hoff is not None and hoff + 8 <= len(data):
                _nbucket, nchain = struct.unpack_from(f"{endian}2I", data, hoff)
                if 0 < nchain <= 50000:
                    return nchain
        # 2. When strtab immediately follows symtab in memory
        if dt_strtab_vaddr > dt_symtab_vaddr:
            diff = (dt_strtab_vaddr - dt_symtab_vaddr) // ent_sz
            if 0 < diff <= 50000:
                return diff
        # 3. Conservative bound if only DT_GNU_HASH is present
        if dt_gnu_hash_vaddr:
            return 512
        return 256

    @staticmethod
    def _detect_ollvm_heuristics(data: bytes, text_slice: bytes, info: NativeLibInfo) -> None:
        ollvm_set = set(info.ollvm_indicators)
        sample_blob = data[: 2 * 1024 * 1024]
        if b".datadiv_decode" in sample_blob:
            ollvm_set.add("datadiv_decode_string_encryption")

        # AArch64 OLLVM Control-Flow Flattening (-fla) state-machine dispatcher signature:
        # High density of 32-bit random state loads (MOVZ + MOVK pairs) paired with
        # state comparisons (CMP/SUBS) and CSEL conditional state transitions.
        if info.arch == "arm64-v8a" and len(text_slice) >= 1024 and len(text_slice) % 4 == 0:
            insn_count = min(len(text_slice) // 4, 32768)
            movk_cnt = 0
            csel_cnt = 0
            cmp_cnt = 0
            for (word,) in struct.iter_unpack("<I", memoryview(text_slice)[: insn_count * 4]):
                # AArch64 MOVK (32/64-bit): (word & 0x7F800000) == 0x72800000
                if (word & 0x7F800000) == 0x72800000:
                    movk_cnt += 1
                # AArch64 CSEL: (word & 0x7FE00C00) == 0x1A800000
                elif (word & 0x7FE00C00) == 0x1A800000:
                    csel_cnt += 1
                # AArch64 SUBS/CMP immediate or shifted reg with Rd=WZR/XZR (0x1F)
                elif (word & 0x1F) == 0x1F and (
                    (word & 0x7F000000) == 0x71000000 or (word & 0x7F200000) == 0x6B000000
                ):
                    cmp_cnt += 1

            if (
                movk_cnt >= 24
                and csel_cnt >= 12
                and cmp_cnt >= 24
                and (movk_cnt / insn_count) >= 0.08
                and (csel_cnt / insn_count) >= 0.03
            ):
                ollvm_set.add("aarch64_cff_state_dispatcher")

        info.ollvm_indicators = sorted(ollvm_set)[:50]

    def _try_enrich_lief(self, data: bytes, info: NativeLibInfo) -> None:
        if len(data) > _MAX_LIEF_ENRICH_BYTES:
            return
        try:
            import lief  # type: ignore[import-not-found]
        except ImportError:
            return
        try:
            if hasattr(lief, "logging") and hasattr(lief.logging, "disable"):
                lief.logging.disable()
            try:
                binary = lief.ELF.parse(io.BytesIO(data))
            except TypeError:
                if len(data) > _MAX_LIEF_LIST_FALLBACK_BYTES:
                    return
                binary = lief.ELF.parse(list(data))
            if binary is None:
                return
            info.parser_backend = "lief"
            extra_syms = {s.name for s in binary.exported_symbols if s.name}
            extra_syms.update(s.name for s in binary.imported_symbols if s.name)
            self._classify_symbols(extra_syms, info)
        except Exception as exc:
            log.debug("Optional LIEF enrichment failed for %s: %s", info.name, exc)

    @staticmethod
    def _classify_symbols(symbols: set[str], info: NativeLibInfo) -> None:
        jni_set = set(info.jni_exports)
        vmp_set = set(info.vmp_indicators)
        dex2c_set = set(info.dex2c_indicators)
        antidbg_set = set(info.anti_debug_indicators)
        crypto_set = set(info.crypto_indicators)
        ollvm_set = set(info.ollvm_indicators)

        for sym in symbols:
            lower = sym.lower()
            if sym == "JNI_OnLoad":
                info.has_jni_onload = True
            if sym.startswith("Java_") or sym == "JNI_OnLoad":
                jni_set.add(sym)
            if sym in ("__stack_chk_fail", "__stack_chk_guard"):
                info.has_canary = True
            if (
                "vmp" in lower or "vm_" in lower or "vminterpret" in lower or "bytecode_handler" in lower
            ) and (
                any(pat in lower for pat in _VMP_SYMBOL_PATTERNS)
                or ("vmp" in lower and _VMP_TOKEN_RE.search(sym) is not None)
            ):
                vmp_set.add(sym)
            if (
                "dex2c" in lower
                or "java2c" in lower
                or "dtcloader" in lower
                or "native_bridge" in lower
            ) and (
                any(pat in lower for pat in _DEX2C_SYMBOL_PATTERNS)
                or _DEX2C_TOKEN_RE.search(sym) is not None
            ):
                dex2c_set.add(sym)
            for pat in _ANTI_DEBUG_PATTERNS:
                if pat in lower:
                    antidbg_set.add(sym)
                    break
            for pat in _CRYPTO_PATTERNS:
                if pat in lower:
                    crypto_set.add(sym)
                    break
            for pat in _OLLVM_SYMBOL_PATTERNS:
                if pat in lower:
                    ollvm_set.add(sym)
                    break

        info.jni_exports = sorted(jni_set)[:100]
        info.vmp_indicators = sorted(vmp_set)[:50]
        info.dex2c_indicators = sorted(dex2c_set)[:50]
        info.anti_debug_indicators = sorted(antidbg_set)[:50]
        info.crypto_indicators = sorted(crypto_set)[:50]
        info.ollvm_indicators = sorted(ollvm_set)[:50]

    @staticmethod
    def _compute_risk_flags(info: NativeLibInfo) -> None:
        flags: list[str] = []
        if info.is_elf:
            if not info.is_pie:
                flags.append("no_pie")
            if not info.has_nx:
                flags.append("executable_stack")
            if info.relro == "none":
                flags.append("no_relro")
            if not info.has_canary:
                flags.append("no_canary")
            if info.max_section_entropy >= 7.2 or info.entropy >= 7.2:
                flags.append("high_entropy_packed")
            if info.vmp_indicators:
                flags.append("vmp_symbols")
            if info.dex2c_indicators:
                flags.append("dex2c_symbols")
            if info.anti_debug_indicators:
                flags.append("anti_debug_symbols")
            if info.section_headers_stripped:
                flags.append("section_headers_stripped")
            if any(p != "stripped_section_headers" for p in info.packer_indicators):
                flags.append("custom_or_upx_packer")
            if info.ollvm_indicators:
                flags.append("ollvm_obfuscation")
            if info.uses_register_natives:
                flags.append("dynamic_register_natives")
        info.risk_flags = flags
