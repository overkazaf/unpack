from __future__ import annotations

import struct
from dataclasses import dataclass

from unpack.repair.dex_parser import (
    CDEX_MAGICS,
    ENDIAN_CONSTANT,
    HEADER_SIZE,
    REVERSE_ENDIAN_CONSTANT,
    VALID_HEADER_SIZES,
    VALID_MAGICS,
)

OAT_MAGIC = b"oat\n"
VDEX_MAGIC = b"vdex"

_OAT_INSTRUCTION_SETS: dict[int, str] = {
    0: "none",
    1: "arm",
    2: "arm_thumb2",
    3: "arm64",
    4: "x86",
    5: "x86_64",
    6: "mips",
    7: "mips64",
    8: "riscv64",
}

_MAX_EMBEDDED_DEX_BYTES = 100 * 1024 * 1024


@dataclass
class OatInfo:
    magic: bytes
    version: str
    dex_file_count: int
    instruction_set: str = ""
    is_vdex: bool = False


class OatParser:
    @staticmethod
    def is_oat(data: bytes) -> bool:
        return len(data) >= 8 and data[:4] == OAT_MAGIC

    @staticmethod
    def is_vdex(data: bytes) -> bool:
        return len(data) >= 8 and data[:4] == VDEX_MAGIC

    @staticmethod
    def parse_info(data: bytes) -> OatInfo:
        if len(data) < 24:
            raise ValueError("Data too small for OAT header")
        magic = data[:4]
        version = data[4:7].decode("ascii", errors="replace")
        if magic == VDEX_MAGIC:
            # Android VDEX header stores number_of_dex_files_ at offset 8 or 12 depending on version
            ver_num = int(version) if version.isdigit() else 0
            dex_off = 12 if ver_num >= 19 else 8
            dex_count = struct.unpack_from("<I", data, dex_off)[0]
            return OatInfo(
                magic=magic,
                version=version,
                dex_file_count=dex_count,
                is_vdex=True,
            )
        isa_code = struct.unpack_from("<I", data, 12)[0]
        dex_count = struct.unpack_from("<I", data, 20)[0]
        return OatInfo(
            magic=magic,
            version=version,
            dex_file_count=dex_count,
            instruction_set=_OAT_INSTRUCTION_SETS.get(isa_code, f"isa_{isa_code}"),
            is_vdex=False,
        )

    def extract_dex(self, data: bytes, *, include_cdex: bool = False) -> list[bytes]:
        """Scan OAT/VDEX data for embedded DEX (and optionally CDEX) files safely.

        Hardened against anti-carving spoofed ``file_size`` fields: a candidate
        header whose declared ``file_size`` exceeds the remaining buffer will not
        blind the carver from discovering valid subsequent DEX files.
        """
        results: list[bytes] = []
        data_len = len(data)
        if data_len < HEADER_SIZE:
            return results

        allowed_magics = VALID_MAGICS | (CDEX_MAGICS if include_cdex else set())
        prefixes = (b"dex\n", b"cdex") if include_cdex else (b"dex\n",)

        search_start = 0
        while search_start <= data_len - HEADER_SIZE:
            next_positions = [
                p for p in (data.find(pref, search_start) for pref in prefixes) if p >= 0
            ]
            if not next_positions:
                break
            pos = min(next_positions)
            if pos + HEADER_SIZE > data_len:
                break

            magic = data[pos : pos + 8]
            if magic not in allowed_magics:
                search_start = pos + 4
                continue

            endian_tag = struct.unpack_from("<I", data, pos + 40)[0]
            if endian_tag == ENDIAN_CONSTANT:
                fmt = "<"
                endian_ok = True
            elif endian_tag == REVERSE_ENDIAN_CONSTANT:
                fmt = ">"
                endian_ok = True
            else:
                fmt = "<"
                endian_ok = False

            if not endian_ok:
                search_start = pos + 4
                continue

            file_size, header_size = struct.unpack_from(f"{fmt}2I", data, pos + 32)
            valid_hsize = (
                header_size in VALID_HEADER_SIZES
                or (include_cdex and magic in CDEX_MAGICS and HEADER_SIZE <= header_size <= 0x100)
            )
            if (
                valid_hsize
                and HEADER_SIZE <= file_size <= _MAX_EMBEDDED_DEX_BYTES
                and pos + file_size <= data_len
            ):
                results.append(data[pos : pos + file_size])
                search_start = pos + file_size
            else:
                # Do not jump by an out-of-bounds file_size, which would skip real DEXes after a decoy
                search_start = pos + 4

        return results
