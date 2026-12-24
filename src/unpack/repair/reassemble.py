from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from unpack.logging_config import get_logger
from unpack.repair.dex_parser import DexFile, natural_dex_sort_key

log = get_logger(__name__)

# Matches classes.dex, classes2.dex, classes10.dex, ... at the root of the APK zip.
_DEX_NAME_RE = re.compile(r"^classes\d*\.dex$")
_MAX_APK_DEX_ENTRY_BYTES = 128 * 1024 * 1024
_MAX_APK_DEX_TOTAL_BYTES = 2 * 1024 * 1024 * 1024


class DexClassLister:
    """Extracts the list of class descriptors defined in a DEX file.

    Class descriptors look like ``Lcom/example/MyClass;`` (JVM/DEX type
    descriptor syntax).
    """

    def list_classes(self, dex_data: bytes) -> list[str]:
        """Parse raw DEX bytes and return the class descriptors it defines."""
        dex = DexFile.parse(dex_data, parse_class_data=False)
        names: list[str] = []
        for cdef in dex.class_defs:
            name = dex.get_type_name(cdef.class_idx)
            if name:
                names.append(name)
        return names

    def list_from_file(self, dex_path: Path) -> list[str]:
        """Parse a DEX file on disk and return its class descriptors."""
        return self.list_classes(dex_path.read_bytes())

    def list_from_apk(
        self,
        apk_path: Path,
        *,
        max_entry_bytes: int = _MAX_APK_DEX_ENTRY_BYTES,
        max_total_bytes: int = _MAX_APK_DEX_TOTAL_BYTES,
    ) -> dict[str, list[str]]:
        """Read every top-level ``classes*.dex`` entry from an APK in natural DEX order.

        Returns a mapping of DEX entry name (``classes.dex``, ``classes2.dex``, ...,
        ``classes10.dex``) to the list of class descriptors it defines.
        DEX entries that fail to parse or exceed safety caps are kept with
        an empty class list rather than raising.
        """
        result: dict[str, list[str]] = {}
        total_read = 0
        with zipfile.ZipFile(apk_path) as zf:
            dex_infos = sorted(
                (info for info in zf.infolist() if _DEX_NAME_RE.match(info.filename)),
                key=lambda info: natural_dex_sort_key(info.filename),
            )
            for info in dex_infos:
                if info.filename in result:
                    continue
                remaining = max_total_bytes - total_read
                eff_limit = min(max_entry_bytes, max(0, remaining))
                if remaining <= 0 or info.file_size > eff_limit:
                    log.debug(
                        "DexClassLister skipping oversized DEX entry %s (%d bytes)",
                        info.filename,
                        info.file_size,
                    )
                    result[info.filename] = []
                    continue
                try:
                    with zf.open(info, "r") as fp:
                        data = fp.read(eff_limit + 1)
                    if len(data) > eff_limit:
                        log.debug(
                            "DexClassLister skipping zip-bomb DEX stream %s (>%d bytes)",
                            info.filename,
                            eff_limit,
                        )
                        result[info.filename] = []
                        continue
                    total_read += len(data)
                    result[info.filename] = self.list_classes(data)
                except Exception as exc:
                    log.debug("DexClassLister skipping corrupt entry %s: %s", info.filename, exc)
                    result[info.filename] = []
        return result


class ClassMapper:
    """Maps classes found in dumped DEX files back to the original DEX
    file (within the original APK) that defined them.
    """

    def build_index(self, original: dict[str, list[str]]) -> dict[str, str]:
        """Build a reverse index: class descriptor -> original DEX name."""
        index: dict[str, str] = {}
        for dex_name, classes in original.items():
            for cls in classes:
                index.setdefault(cls, dex_name)
        return index

    def map_classes(
        self,
        original: dict[str, list[str]],
        dumped: dict[str, list[str]],
    ) -> dict[str, str | None]:
        """Map every class seen in the dumped DEX files to its original DEX."""
        index = self.build_index(original)
        mapping: dict[str, str | None] = {}
        for classes in dumped.values():
            for cls in classes:
                mapping[cls] = index.get(cls)
        return mapping


@dataclass
class ReassembleResult:
    success: bool = False
    classes_mapped: int = 0
    classes_unmapped: int = 0
    output_files: list[str] = field(default_factory=list)
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "success": self.success,
            "classes_mapped": self.classes_mapped,
            "classes_unmapped": self.classes_unmapped,
            "output_files": list(self.output_files),
            "error": self.error,
        }
