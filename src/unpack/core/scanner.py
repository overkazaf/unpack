from __future__ import annotations

import re
import struct
import warnings
import zipfile
from contextlib import ExitStack
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any

from unpack.core.signatures import (
    FRAMEWORK_SIGNATURES,
    KNOWN_FRAMEWORK_SOS,
    PACKER_SIGNATURES,
    _PackerSig,
)
from unpack.logging_config import get_logger
from unpack.utils.apk import (
    get_package_name,
    natural_dex_sort_key,
    resolve_apk_bundle,
    silence_androguard_logs,
)
from unpack.utils.fs import ZipSafetyError

logger = get_logger(__name__)

_MAX_MANIFEST_READ_BYTES = 16 * 1024 * 1024
_MAX_DEX_SCAN_BYTES = 128 * 1024 * 1024
_MAX_DEX_SAMPLE_COUNT = 6
_MAX_DEX_SAMPLE_WINDOW = 16 * 1024 * 1024
_MAX_SO_SCAN_BYTES = 64 * 1024 * 1024
_MAX_CERT_SCAN_BYTES = 256 * 1024


class ProtectionLevel(Enum):
    NONE = "none"
    DEX_ENCRYPTION = "dex_encryption"
    FUNCTION_EXTRACTION = "function_extraction"
    VMP = "vmp"
    DEX2C = "dex2c"
    UNKNOWN = "unknown"


@dataclass
class EvidenceItem:
    """Single explainable piece of packer detection evidence."""

    dimension: str
    indicator: str
    location: str
    weight: float
    detail: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "dimension": self.dimension,
            "indicator": self.indicator,
            "location": self.location,
            "weight": round(self.weight, 2),
            "detail": self.detail,
        }


@dataclass
class ScanResult:
    packer_name: str | None = None
    packer_version: str | None = None
    confidence: float = 0.0
    protection_level: ProtectionLevel = ProtectionLevel.NONE
    matched_signatures: list[str] = field(default_factory=list)
    details: str = ""

    score_breakdown: list[dict] = field(default_factory=list)
    apk_info: dict[str, Any] = field(default_factory=dict)
    all_so_files: list[str] = field(default_factory=list)
    all_so_by_abi: dict[str, list[str]] = field(default_factory=dict)
    all_dex_info: list[dict] = field(default_factory=list)
    suspicious_assets: list[str] = field(default_factory=list)
    app_class: str | None = None
    all_candidates: list[dict] = field(default_factory=list)

    # Commercial intelligence fields (additive, backward-compatible)
    evidence: list[EvidenceItem] = field(default_factory=list)
    recommended_engine: str = "memory"
    recommended_flags: list[str] = field(default_factory=list)
    strategy_reason: str = ""
    heuristic_anomalies: list[str] = field(default_factory=list)
    risk_score: int = 0
    packer_complexity_score: int = 0
    detected_frameworks: list[str] = field(default_factory=list)
    native_obfuscators: list[str] = field(default_factory=list)
    confidence_tier: str = "none"
    anti_frida_risk: str = "low"

    def __post_init__(self) -> None:
        if self.packer_complexity_score == 0 and (
            self.packer_name is not None
            or bool(self.native_obfuscators)
            or bool(self.heuristic_anomalies)
            or self.risk_score > 10
        ):
            self.packer_complexity_score = int(self.risk_score)

    def to_dict(self) -> dict[str, Any]:
        return {
            "packer_name": self.packer_name,
            "packer_version": self.packer_version,
            "confidence": round(self.confidence, 3),
            "protection_level": self.protection_level.value,
            "matched_signatures": self.matched_signatures,
            "details": self.details,
        }

    def to_verbose_dict(self) -> dict[str, Any]:
        d = self.to_dict()
        d["score_breakdown"] = self.score_breakdown
        d["apk_info"] = self.apk_info
        d["app_class"] = self.app_class
        d["all_so_files"] = self.all_so_files
        d["all_so_by_abi"] = self.all_so_by_abi
        d["all_dex_info"] = self.all_dex_info
        d["suspicious_assets"] = self.suspicious_assets
        d["all_candidates"] = self.all_candidates
        d["evidence"] = [e.to_dict() for e in self.evidence]
        d["recommended_engine"] = self.recommended_engine
        d["recommended_flags"] = self.recommended_flags
        d["strategy_reason"] = self.strategy_reason
        d["heuristic_anomalies"] = self.heuristic_anomalies
        d["risk_score"] = self.risk_score
        d["packer_complexity_score"] = self.packer_complexity_score
        d["detected_frameworks"] = self.detected_frameworks
        d["native_obfuscators"] = self.native_obfuscators
        d["confidence_tier"] = self.confidence_tier
        d["anti_frida_risk"] = self.anti_frida_risk
        return d

    def to_detailed_dict(self) -> dict[str, Any]:
        """Alias returning full explainable intelligence payload."""
        return self.to_verbose_dict()

    def to_report(self) -> str:
        lines: list[str] = []
        lines.append("=" * 72)
        lines.append("UNPACK SCAN REPORT")
        lines.append("=" * 72)

        if self.apk_info:
            lines.append("\n## APK Info")
            lines.append(f"  Package:    {self.apk_info.get('package', 'unknown')}")
            lines.append(f"  File:       {self.apk_info.get('filename', 'unknown')}")
            lines.append(f"  Size:       {self.apk_info.get('size_mb', 0):.1f} MB")
            lines.append(f"  DEX count:  {self.apk_info.get('dex_count', 0)}")
            lines.append(f"  SO count:   {self.apk_info.get('so_count', 0)}")

        lines.append("\n## Detection Result")
        if self.packer_name:
            lines.append(f"  Packer:     {self.packer_name}")
            if self.packer_version:
                lines.append(f"  Version:    {self.packer_version}")
            lines.append(f"  Confidence: {self.confidence:.0%} ({self.confidence_tier})")
            lines.append(f"  Protection: {self.protection_level.value}")
            lines.append(f"  Anti-Frida: {self.anti_frida_risk}")
            lines.append(f"  Signatures: {', '.join(self.matched_signatures)}")
        else:
            lines.append("  Result:     No known packer detected")
            lines.append(f"  Note:       {self.details}")

        if self.detected_frameworks:
            lines.append(f"  Frameworks: {', '.join(self.detected_frameworks)}")
        if self.native_obfuscators:
            lines.append(f"  Native Obf: {', '.join(self.native_obfuscators)}")

        if self.score_breakdown:
            lines.append("\n## Confidence Breakdown")
            lines.append(f"  {'Dimension':<24s} {'Score':>5s} {'Max':>5s}  Status")
            lines.append(f"  {'-' * 24} {'-' * 5} {'-' * 5}  {'-' * 8}")
            for b in self.score_breakdown:
                status = "HIT" if b["matched"] else "-"
                lines.append(f"  {b['dimension']:<24s} {b['score']:>5.1f} {b['max']:>5.1f}  {status}")
            total = sum(b["score"] for b in self.score_breakdown)
            total_max = sum(b["max"] for b in self.score_breakdown)
            conf_ratio = (total / total_max) if total_max > 0 else 0.0
            lines.append(f"  {'TOTAL':<24s} {total:>5.1f} {total_max:>5.1f}  confidence={conf_ratio:.0%}")

        if self.app_class:
            lines.append("\n## Application Class")
            lines.append(f"  {self.app_class}")

        if self.all_so_files:
            lines.append(f"\n## Native Libraries ({len(self.all_so_files)} SO files)")
            for so in self.all_so_files:
                lines.append(f"  - {so}")

        if self.all_dex_info:
            lines.append("\n## DEX Files")
            for d in self.all_dex_info:
                lines.append(f"  - {d['name']}: {d['size_kb']:.0f}KB, {d['classes']} classes")

        if self.suspicious_assets:
            lines.append("\n## Suspicious Assets")
            for a in self.suspicious_assets:
                lines.append(f"  - {a}")

        if self.all_candidates:
            lines.append("\n## All Packer Candidates")
            for c in self.all_candidates:
                lines.append(f"  - {c['name']}: score={c['score']:.1f}, sigs={c['signatures']}")

        lines.append("\n## Analysis Hints")
        if self.packer_name:
            sig = PACKER_SIGNATURES.get(self.packer_name)
            if sig:
                lines.append(f"  Known SO indicators:    {sig.so_files}")
                lines.append(f"  Known app classes:      {sig.app_classes}")
                lines.append(f"  VMP indicators:         {sig.vmp_indicators or 'none'}")
                lines.append(f"  DEX2C indicators:       {sig.dex2c_indicators or 'none'}")
                if sig.version_hints:
                    lines.append("  Version hints:")
                    for indicator, ver in sig.version_hints:
                        lines.append(f"    {indicator} → {ver}")

            if self.protection_level == ProtectionLevel.VMP:
                lines.append("\n  [!] VMP protection detected — bytecode has been virtualized.")
                lines.append("      Automatic unpacking is not possible.")
                lines.append("      Manual analysis required: dump VMP interpreter, extract PCode,")
                lines.append("      reverse handler dispatch table.")
            elif self.protection_level == ProtectionLevel.DEX2C:
                lines.append("\n  [!] DEX2C protection detected — Java methods compiled to native.")
                lines.append("      Original DEX code has been destroyed.")
                lines.append("      Analyze the corresponding SO file with IDA/Ghidra.")
            elif self.protection_level == ProtectionLevel.FUNCTION_EXTRACTION:
                lines.append("\n  [*] Function extraction detected — method bodies are NOP-filled")
                lines.append("      at rest and restored at runtime. Use FART-style active invocation")
                lines.append("      or wait for runtime decryption then memory dump.")
            elif self.protection_level == ProtectionLevel.DEX_ENCRYPTION:
                lines.append("\n  [*] DEX encryption detected — standard memory dump should work.")
                lines.append("      Use frida-dexdump style memory scan or eBPF uprobe.")
        else:
            lines.append("  App may use custom protection (non-commercial packer),")
            lines.append("  or may not be packed at all.")
            if self.all_so_files:
                sec_sos = [
                    s
                    for s in self.all_so_files
                    if any(
                        k in s.lower()
                        for k in ["secure", "protect", "shield", "safe", "guard", "crypt", "hook"]
                    )
                ]
                if sec_sos:
                    lines.append("  Security-related SOs found (possible custom protection):")
                    for s in sec_sos:
                        lines.append(f"    - {s}")

        lines.append("")
        return "\n".join(lines)


# ---------------------------------------------------------------------------
# Safe ZIP reader
# ---------------------------------------------------------------------------


def _safe_zip_read(zf: zipfile.ZipFile, entry: str, max_bytes: int) -> bytes | None:
    try:
        info = zf.getinfo(entry)
    except KeyError:
        return None
    if info.file_size > max_bytes:
        logger.debug("Skipping oversized ZIP entry %s (%d > %d)", entry, info.file_size, max_bytes)
        return None
    try:
        with zf.open(info, "r") as fp:
            payload = fp.read(max_bytes + 1)
        if len(payload) > max_bytes:
            logger.debug("Skipping spoofed-header zip-bomb entry %s (> %d bytes)", entry, max_bytes)
            return None
        return payload
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile) as exc:
        logger.debug("Failed reading ZIP entry %s: %s", entry, exc)
        return None


# ---------------------------------------------------------------------------
# Manifest extraction (androguard optional + UTF-8/UTF-16LE binary AXML fallback)
# ---------------------------------------------------------------------------


def _iter_known_app_classes() -> list[str]:
    seen: set[str] = set()
    classes: list[str] = []
    for sig in PACKER_SIGNATURES.values():
        for cls in sig.app_classes:
            if cls not in seen:
                seen.add(cls)
                classes.append(cls)
    # Sort longest first so specific application classes match before short prefixes
    classes.sort(key=len, reverse=True)
    return classes


def _extract_application_class(apk_zip: zipfile.ZipFile) -> str | None:
    manifest_raw = _safe_zip_read(apk_zip, "AndroidManifest.xml", _MAX_MANIFEST_READ_BYTES)
    if manifest_raw is None:
        return None
    try:
        silence_androguard_logs()
        from androguard.core.axml import AXMLPrinter

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            xml = AXMLPrinter(manifest_raw).get_xml_obj()
            if xml is not None:
                app_el = xml.find("application")
                if app_el is not None:
                    ns = "{http://schemas.android.com/apk/res/android}"
                    val = app_el.get(f"{ns}name") or app_el.get("name")
                    if val:
                        pkg = xml.get("package") or ""
                        sval = str(val)
                        if sval.startswith(".") and pkg:
                            return f"{pkg}{sval}"
                        return sval
    except Exception as exc:
        logger.debug("AXMLPrinter application class extraction failed for %s: %s", apk_zip.filename, exc)
    return _extract_application_class_binary(apk_zip, raw=manifest_raw)


def _extract_application_class_binary(
    apk_zip: zipfile.ZipFile, *, raw: bytes | None = None
) -> str | None:
    if raw is None:
        raw = _safe_zip_read(apk_zip, "AndroidManifest.xml", _MAX_MANIFEST_READ_BYTES)
    if not raw:
        return None
    for cls in _iter_known_app_classes():
        utf8_pat = rb"(?<![A-Za-z0-9_.$])" + re.escape(cls.encode("utf-8")) + rb"(?![A-Za-z0-9_.$])"
        if re.search(utf8_pat, raw):
            return cls
        utf16_pat = (
            rb"(?<!\.\x00)(?<!(?:[A-Za-z0-9_$]\x00[A-Za-z0-9_.$]\x00))"
            + re.escape(cls.encode("utf-16le"))
            + rb"(?!(?:[A-Za-z0-9_.$]\x00))"
        )
        if re.search(utf16_pat, raw):
            return cls
    return None


# ---------------------------------------------------------------------------
# DEX header helpers
# ---------------------------------------------------------------------------

_DEX_MAGIC = b"dex\n"


def _count_dex_classes(data: bytes) -> int | None:
    if len(data) < 100 or data[:4] != _DEX_MAGIC:
        return None
    try:
        class_defs_size = struct.unpack_from("<I", data, 96)[0]
        return class_defs_size
    except struct.error:
        return None


def _read_dex_header_prefix(zf: zipfile.ZipFile, entry: str, header_bytes: int = 112) -> tuple[int, bytes] | None:
    """Read only the first ``header_bytes`` of a DEX ZIP entry without inflating multi-MB payloads."""
    try:
        info = zf.getinfo(entry)
    except KeyError:
        return None
    if info.file_size < 0 or info.file_size > _MAX_DEX_SCAN_BYTES:
        return None
    try:
        with zf.open(info, "r") as fp:
            hdr = fp.read(header_bytes)
        return info.file_size, hdr
    except (KeyError, OSError, RuntimeError, zipfile.BadZipFile):
        return None


# ---------------------------------------------------------------------------
# Cross-platform framework & native obfuscator detection
# ---------------------------------------------------------------------------

_FRAMEWORK_SUPERSESSION: dict[str, str] = {
    "React Native (Hermes)": "React Native",
    "Unity (IL2CPP)": "Unity",
    "Kotlin / Compose": "Kotlin",
}

_OLLVM_MARKERS: tuple[tuple[bytes, str], ...] = (
    (b"Obfuscator-LLVM", "OLLVM"),
    (b"Hikari", "Hikari-LLVM"),
    (b"Armariris", "Armariris-LLVM"),
    (b".ollvm", "OLLVM"),
    (b".hikari", "Hikari-LLVM"),
    (b"Pluto-Obfuscator", "Pluto-LLVM"),
)

_SECURITY_SO_HINT_KEYWORDS: tuple[str, ...] = (
    "sec",
    "protect",
    "jiagu",
    "shell",
    "shield",
    "guard",
    "vmp",
    "dex",
    "crypt",
    "auth",
    "obf",
    "safe",
    "bridge",
    "stub",
    "pairip",
    "covault",
    "liapp",
)


def _extract_symbol_identifiers(sym: str) -> str:
    """Extract real identifier tokens from Itanium C++ mangled (``_Z...``) or plain C symbols.

    Prevents mangled parameter-type sequences such as ``RVmPv`` (``unsigned long volatile&, void*``)
    or ``SetJavaVMP7_JavaVM`` (``SetJavaVM(_JavaVM*)``) from false-matching ``"vmp"``.
    """
    if not sym.startswith("_Z"):
        return sym.lower()
    pos = 2
    if pos < len(sym) and sym[pos] == "N":
        pos += 1
    tokens: list[str] = []
    n = len(sym)
    while pos < n:
        ch = sym[pos]
        if ch.isdigit():
            end_num = pos
            while end_num < n and sym[end_num].isdigit():
                end_num += 1
            length = int(sym[pos:end_num])
            if 0 < length <= n - end_num:
                tokens.append(sym[end_num : end_num + length].lower())
                pos = end_num + length
                continue
            break
        if ch == "E":
            # Reached end of qualified function/method name; remainder is parameter types
            break
        pos += 1
    return " ".join(tokens) if tokens else ""


def _is_genuine_vmp_symbol(sym: str) -> bool:
    ident = _extract_symbol_identifiers(sym)
    if not ident:
        return False
    for explicit in (
        "vm_interpret",
        "vminterpret",
        "bytecode_handler",
        "vmp_entry",
        "vmpentry",
        "runvmp",
        "vmp_decode",
        "vm_exec",
    ):
        if explicit in ident:
            return True
    # Match "vmp" as an identifier token (excluding "javavm" / "llvm")
    cleaned = ident.replace("javavm", "").replace("llvm", "")
    return bool(re.search(r"(?:^|[^a-z0-9])vmp(?:$|[^a-z0-9]|[0-9_])|vmp(?:engine|stub|interp|run|exec|vm)", cleaned))


def _is_genuine_dex2c_symbol(sym: str) -> bool:
    ident = _extract_symbol_identifiers(sym)
    if not ident:
        return False
    if any(fp in ident for fp in ("convertjava2c", "java2cpp", "java2char", "java2cstring")):
        return False
    return any(tok in ident for tok in ("dex2c", "java2c", "dtcloader"))


def _fast_analyze_native_bytes(
    data: bytes,
    *,
    name: str,
    path: str,
):
    """Run NativeAnalyzer's builtin ELF32/ELF64 parser directly without LIEF list(bytes) overhead."""
    from unpack.analysis.native import NativeAnalyzer, NativeLibInfo
    from unpack.core.reporting.quality import _shannon_entropy

    na = NativeAnalyzer()
    info = NativeLibInfo(
        name=name,
        path=path or name,
        abi=path.split("/")[1] if path.startswith("lib/") and path.count("/") >= 2 else "",
        size_bytes=len(data),
        entropy=_shannon_entropy(data[: 2 * 1024 * 1024]),
        is_security_related=any(kw in name.lower() for kw in _SECURITY_SO_HINT_KEYWORDS),
    )
    if len(data) >= 52 and data[:4] == b"\x7fELF":
        info.is_elf = True
        na._parse_elf_builtin(data, info)
        na._compute_risk_flags(info)
    return info


def detect_frameworks(
    entries: set[str],
    so_by_basename: dict[str, list[str]],
    dex_blobs: list[tuple[str, bytes]],
) -> tuple[list[str], bool]:
    """Identify cross-platform app frameworks and whether they own primary non-DEX logic."""
    matched: list[str] = []
    owns_primary = False

    for fw in FRAMEWORK_SIGNATURES:
        hit = False
        if fw.so_files and any(so in so_by_basename for so in fw.so_files):
            hit = True
        if not hit and fw.asset_markers and any(m in entries for m in fw.asset_markers):
            hit = True
        if not hit and fw.entry_prefixes:
            for pfx in fw.entry_prefixes:
                if any(e.startswith(pfx) for e in entries):
                    hit = True
                    break
        if not hit and fw.dex_markers and dex_blobs:
            for _entry, blob in dex_blobs:
                if any(marker in blob for marker in fw.dex_markers):
                    hit = True
                    break

        if hit:
            matched.append(fw.name)
            if fw.owns_primary_logic:
                owns_primary = True

    # Also detect Kotlin via META-INF/*.kotlin_module when not already matched
    if (
        "Kotlin" not in matched
        and "Kotlin / Compose" not in matched
        and any(e.startswith("META-INF/") and e.endswith(".kotlin_module") for e in entries)
    ):
        matched.append("Kotlin")

    suppressed = {
        lower_fw
        for higher_fw, lower_fw in _FRAMEWORK_SUPERSESSION.items()
        if higher_fw in matched
    }
    deduped = [name for name in matched if name not in suppressed]
    return deduped, owns_primary


def _detect_native_obfuscators(
    all_zfs: list[zipfile.ZipFile],
    so_by_basename: dict[str, list[str]],
    known_packer_sos: set[str],
) -> list[str]:
    """Inspect native ELF libraries for UPX, OLLVM/Hikari, JNI-VMP, and DEX2C indicators."""
    findings: list[str] = []
    seen: set[str] = set()
    inspected = 0

    # Prioritize known packer SOs & security-named native libraries before alphabetical SDK SOs
    ordered_basenames = sorted(
        so_by_basename,
        key=lambda b: (
            0
            if b in known_packer_sos
            else (1 if any(k in b.lower() for k in _SECURITY_SO_HINT_KEYWORDS) else 2),
            b.lower(),
        ),
    )

    for basename in ordered_basenames:
        if basename in KNOWN_FRAMEWORK_SOS or basename.lower().startswith("libbugly"):
            continue
        if inspected >= 24:
            break
        paths = so_by_basename[basename]
        # Prefer arm64-v8a binary when multi-ABI
        chosen = next((p for p in paths if "/arm64-v8a/" in p), paths[0])

        data: bytes | None = None
        for azf in all_zfs:
            data = _safe_zip_read(azf, chosen, _MAX_SO_SCAN_BYTES)
            if data is not None:
                break
        if not data or len(data) < 64 or data[:4] != b"\x7fELF":
            continue
        inspected += 1

        head_window = data[: min(len(data), 2 * 1024 * 1024)]

        # 1. UPX native ELF compression/packing
        if b"UPX!" in head_window or (b"UPX0" in head_window and b"UPX1" in head_window):
            label = f"UPX ({basename})"
            if label not in seen:
                seen.add(label)
                findings.append(label)

        # 2. OLLVM / Hikari / Pluto compiler-level obfuscation markers
        ollvm_tagged = False
        for marker, tag in _OLLVM_MARKERS:
            if marker in head_window:
                ollvm_tagged = True
                label = f"{tag} ({basename})"
                if label not in seen:
                    seen.add(label)
                    findings.append(label)
                break

        # 3. Deep ELF / JNI-VMP / DEX2C / OLLVM analysis via NativeAnalyzer
        try:
            info = _fast_analyze_native_bytes(data, name=basename, path=chosen)
            if not ollvm_tagged and info.ollvm_indicators:
                label = f"OLLVM ({basename})"
                if label not in seen:
                    seen.add(label)
                    findings.append(label)
            if any(_is_genuine_dex2c_symbol(sym) for sym in info.dex2c_indicators):
                label = f"DEX2C ({basename})"
                if label not in seen:
                    seen.add(label)
                    findings.append(label)
            if any(_is_genuine_vmp_symbol(sym) for sym in info.vmp_indicators):
                label = f"Native-VMP ({basename})"
                if label not in seen:
                    seen.add(label)
                    findings.append(label)
            elif (
                basename not in known_packer_sos
                and info.has_jni_onload
                and not any(fn.startswith("Java_") for fn in info.jni_exports)
                and (info.uses_register_natives or b"RegisterNatives" in head_window)
                and ("high_entropy_packed" in info.risk_flags or bool(info.anti_debug_indicators))
            ):
                label = f"JNI-VMP/RegisterNatives ({basename})"
                if label not in seen:
                    seen.add(label)
                    findings.append(label)
        except Exception as exc:
            logger.debug("Native obfuscator check skipped for %s: %s", chosen, exc)

    return findings


# ---------------------------------------------------------------------------
# SO export analysis (builtin ELF + optional LIEF via NativeAnalyzer)
# ---------------------------------------------------------------------------


def _check_so_exports(apk_zips: zipfile.ZipFile | list[zipfile.ZipFile], so_entry: str) -> list[str]:
    indicators: list[str] = []
    zfs = [apk_zips] if isinstance(apk_zips, zipfile.ZipFile) else apk_zips
    data: bytes | None = None
    for azf in zfs:
        data = _safe_zip_read(azf, so_entry, _MAX_SO_SCAN_BYTES)
        if data is not None:
            break
    if not data:
        return indicators

    try:
        info = _fast_analyze_native_bytes(data, name=so_entry.rsplit("/", 1)[-1], path=so_entry)
        for sym in info.vmp_indicators:
            if _is_genuine_vmp_symbol(sym):
                indicators.append(f"vmp_export:{sym}")
        for sym in info.dex2c_indicators:
            if _is_genuine_dex2c_symbol(sym):
                indicators.append(f"dex2c_export:{sym}")
    except Exception as exc:
        logger.debug("Native export analysis failed for %s: %s", so_entry, exc)
    return indicators


# ---------------------------------------------------------------------------
# PackerScanner
# ---------------------------------------------------------------------------

_WEIGHT_SO = 3.0
_WEIGHT_ASSET = 2.0
_WEIGHT_APP_CLASS = 4.0
_WEIGHT_DEX_PREFIX = 2.0
_WEIGHT_CERT = 1.0
_WEIGHT_SMALL_DEX = 1.5

_SIGNING_META_SUFFIXES = (".rsa", ".dsa", ".ec", ".sf", ".mf")
_NON_SIGNING_META_PREFIXES = ("meta-inf/services/", "meta-inf/maven/", "meta-inf/gradle/")
_NON_SIGNING_META_SUFFIXES = (".kotlin_module", ".version", ".pro", ".properties")


def _classify_confidence_tier(confidence: float, dims: dict[str, float]) -> str:
    if confidence <= 0.0:
        return "none"
    strong_hits = sum(1 for k in ("so_files", "assets", "app_class") if dims.get(k, 0.0) > 0)
    if strong_hits >= 2 or confidence >= 0.50:
        return "confirmed"
    if (strong_hits >= 1 and len(dims) >= 2) or confidence >= 0.30:
        return "high"
    if strong_hits >= 1 or confidence >= 0.20:
        return "moderate"
    return "low"


def _recommend_strategy(
    packer_name: str | None,
    protection_level: ProtectionLevel,
    *,
    anti_frida_level: str = "low",
    detected_frameworks: list[str] | None = None,
    native_obfuscators: list[str] | None = None,
) -> tuple[str, list[str], str, int]:
    """Return (recommended_engine, recommended_flags, strategy_reason, risk_score)."""
    fw_list = detected_frameworks or []
    obf_list = native_obfuscators or []

    if not packer_name or protection_level == ProtectionLevel.NONE:
        if obf_list:
            return (
                "memory",
                ["-e", "memory"],
                (
                    f"No commercial DEX wrapper matched, but native obfuscation detected "
                    f"({', '.join(obf_list[:3])}); inspect native ELF libraries and JNI bridges."
                ),
                45,
            )
        if fw_list:
            return (
                "memory",
                [],
                (
                    f"No commercial packer detected ({', '.join(fw_list)} application); "
                    "proceed with framework-aware static analysis or JADX decompilation."
                ),
                10,
            )
        return (
            "memory",
            [],
            "No commercial packer detected; static inspection or JADX decompilation can proceed directly.",
            10,
        )

    anti_note = (
        " High anti-Frida/seccomp self-protection expected — prefer zero-injection eBPF/memory or Frida spawn guard."
        if anti_frida_level in ("high", "extreme")
        else ""
    )

    if protection_level == ProtectionLevel.DEX_ENCRYPTION:
        eng = "ebpf" if anti_frida_level == "extreme" else "memory"
        return (
            eng,
            ["-e", eng],
            f"DEX encryption packer ({packer_name}) — zero-injection {eng} dump reliably captures decrypted DEX.{anti_note}",
            55 if anti_frida_level in ("high", "extreme") else 50,
        )
    if protection_level == ProtectionLevel.FUNCTION_EXTRACTION:
        return (
            "memory",
            ["-e", "memory", "--deep"],
            (
                f"Function-extraction packer ({packer_name}) — dump skeleton via memory/eBPF then recover "
                f"NOP bodies with --deep or `unpack rescan`.{anti_note}"
            ),
            75 if anti_frida_level in ("high", "extreme") else 70,
        )
    if protection_level == ProtectionLevel.VMP:
        return (
            "ebpf",
            ["-e", "ebpf", "--deep"],
            (
                f"VMP bytecode virtualization detected ({packer_name}) — automatic unpack recovers non-VMP "
                f"classes only; analyze dispatcher stubs with `unpack vmp` and native SO.{anti_note}"
            ),
            92 if anti_frida_level == "extreme" else 90,
        )
    if protection_level == ProtectionLevel.DEX2C:
        return (
            "ebpf",
            ["-e", "ebpf"],
            (
                f"DEX2C native compilation detected ({packer_name}) — Java methods are compiled to native .so; "
                f"dump remaining DEX and analyze native ELF with IDA/Ghidra.{anti_note}"
            ),
            88 if anti_frida_level in ("high", "extreme") else 85,
        )
    return (
        "memory",
        ["-e", "memory"],
        f"Unknown protection level ({packer_name}) — start with zero-injection memory dump.{anti_note}",
        40,
    )


class PackerScanner:
    def scan(self, apk_path: Path, verbose: bool = False, extra_apks: list[Path] | None = None) -> ScanResult:
        if not zipfile.is_zipfile(apk_path):
            return ScanResult(details="Not a valid ZIP/APK file")

        with ExitStack() as stack:
            zf = stack.enter_context(zipfile.ZipFile(apk_path, "r"))
            raw_primary_names = zf.namelist()
            is_nested_bundle = (
                "AndroidManifest.xml" not in raw_primary_names
                and any(not n.endswith("/") and n.lower().endswith(".apk") for n in raw_primary_names)
            )

            bundle_info = None
            effective_primary_path = apk_path
            effective_extras: list[Path] = list(extra_apks) if extra_apks is not None else []

            if is_nested_bundle:
                try:
                    bundle_info = stack.enter_context(resolve_apk_bundle(apk_path))
                except ZipSafetyError as exc:
                    return ScanResult(details=f"Unsafe APK bundle rejected: {exc}")
                if bundle_info.is_bundle:
                    zf.close()
                    effective_primary_path = bundle_info.base_apk
                    zf = stack.enter_context(zipfile.ZipFile(effective_primary_path, "r"))
                    raw_primary_names = zf.namelist()
                    seen_extra = {effective_primary_path}
                    merged_splits: list[Path] = []
                    for sp in [*bundle_info.split_apks, *effective_extras]:
                        if sp not in seen_extra:
                            seen_extra.add(sp)
                            merged_splits.append(sp)
                    effective_extras = merged_splits
            elif extra_apks is None:
                from unpack.utils.apk import find_sibling_splits

                effective_extras = find_sibling_splits(apk_path)

            entries = set(raw_primary_names)

            extra_zfs: list[zipfile.ZipFile] = []
            if effective_extras:
                for ep in effective_extras:
                    try:
                        ezf = stack.enter_context(zipfile.ZipFile(ep, "r"))
                        entries.update(ezf.namelist())
                        extra_zfs.append(ezf)
                    except (zipfile.BadZipFile, OSError) as exc:
                        logger.debug("Skipping unreadable split APK %s: %s", ep, exc)
                        continue

            all_zfs = [zf] + extra_zfs

            # Cache manifest Application class extraction ONCE per ZIP
            cached_app_classes: list[str] = []
            for azf in all_zfs:
                cls = _extract_application_class(azf)
                if cls:
                    cached_app_classes.append(cls)

            # Pre-read bounded sample of DEX buffers in natural DEX order (classes.dex, classes2.dex, ...)
            # so 54-DEX super-apps don't buffer 450+ MB in RAM simultaneously.
            dex_candidates: list[tuple[str, zipfile.ZipFile, int]] = []
            seen_dex_names: set[str] = set()
            for azf in all_zfs:
                for e in azf.namelist():
                    if e.endswith(".dex") and e not in seen_dex_names:
                        seen_dex_names.add(e)
                        try:
                            fsize = azf.getinfo(e).file_size
                        except KeyError:
                            fsize = 0
                        dex_candidates.append((e, azf, fsize))
            dex_candidates.sort(key=lambda item: natural_dex_sort_key(item[0]))

            dex_blobs: list[tuple[str, bytes]] = []
            for idx_d, (e, owner_zf, fsize) in enumerate(dex_candidates):
                # Always include primary DEXs (up to _MAX_DEX_SAMPLE_COUNT) plus any stub-sized (<256 KB) DEX
                if idx_d >= _MAX_DEX_SAMPLE_COUNT and fsize >= 256 * 1024:
                    continue
                blob = _safe_zip_read(owner_zf, e, _MAX_DEX_SCAN_BYTES)
                if blob is not None:
                    dex_blobs.append((e, blob[:_MAX_DEX_SAMPLE_WINDOW]))

            # Pre-compute small-DEX heuristic once
            small_dex_info: tuple[int, int] | None = None
            if "classes.dex" in entries:
                try:
                    info = zf.getinfo("classes.dex")
                    if info.file_size < 50 * 1024:
                        data = _safe_zip_read(zf, "classes.dex", _MAX_DEX_SCAN_BYTES)
                        if data is not None:
                            nclasses = _count_dex_classes(data)
                            if nclasses is not None and nclasses < 10:
                                small_dex_info = (info.file_size, nclasses)
                except Exception as exc:
                    logger.debug("Small-DEX heuristic failed on classes.dex: %s", exc)

            # Build basename -> full entry paths map for exact SO matching
            so_by_basename: dict[str, list[str]] = {}
            for entry in sorted(entries):
                if entry.startswith("lib/") and entry.endswith(".so"):
                    base = entry.rsplit("/", 1)[-1]
                    so_by_basename.setdefault(base, []).append(entry)

            # Pre-read DER/PKCS7 certificate blobs once for cert keyword matching
            cert_blobs: list[tuple[str, bytes]] = []
            for azf in all_zfs:
                for e in azf.namelist():
                    el = e.lower()
                    if el.startswith("meta-inf/") and el.endswith((".rsa", ".dsa", ".ec")):
                        cblob = _safe_zip_read(azf, e, _MAX_CERT_SCAN_BYTES)
                        if cblob:
                            cert_blobs.append((e, cblob))

            # Detect cross-platform frameworks (Flutter, RN, Unity, Xamarin/MAUI, Kotlin/Compose)
            frameworks, fw_owns_primary_logic = detect_frameworks(entries, so_by_basename, dex_blobs)

            known_packer_sos: set[str] = {
                so_name for sig in PACKER_SIGNATURES.values() for so_name in sig.so_files
            }
            native_obfuscators = _detect_native_obfuscators(all_zfs, so_by_basename, known_packer_sos)

            scores: dict[str, float] = {}
            all_matches: dict[str, list[str]] = {}
            all_evidence: dict[str, list[EvidenceItem]] = {}
            dim_scores: dict[str, dict[str, float]] = {}

            for packer, sig in PACKER_SIGNATURES.items():
                score = 0.0
                matches: list[str] = []
                ev_items: list[EvidenceItem] = []
                dims: dict[str, float] = {}

                s0 = score
                score, matches = self._check_so(
                    entries,
                    sig,
                    score,
                    matches,
                    so_by_basename=so_by_basename,
                    evidence=ev_items,
                )
                if score > s0:
                    dims["so_files"] = score - s0

                s0 = score
                score, matches = self._check_assets(entries, sig, score, matches, evidence=ev_items)
                if score > s0:
                    dims["assets"] = score - s0

                s0 = score
                for app_cls in cached_app_classes:
                    score, matches = self._check_app_class_cached(
                        app_cls,
                        sig,
                        score,
                        matches,
                        evidence=ev_items,
                    )
                    if score > s0:
                        break
                if score > s0:
                    dims["app_class"] = score - s0

                has_other_signal = score > 0
                needs_dex_only = (
                    not sig.so_files
                    and not sig.so_regexes
                    and not sig.asset_files
                    and not sig.asset_prefixes
                    and not sig.app_classes
                )
                if has_other_signal or needs_dex_only:
                    s0 = score
                    score, matches = self._check_dex_classes_cached(
                        dex_blobs,
                        sig,
                        score,
                        matches,
                        evidence=ev_items,
                    )
                    if score > s0:
                        dims["dex_classes"] = score - s0

                s0 = score
                score, matches = self._check_cert(
                    entries,
                    sig,
                    score,
                    matches,
                    evidence=ev_items,
                    cert_blobs=cert_blobs,
                )
                if score > s0:
                    dims["cert"] = score - s0

                # Small-DEX heuristic only boosts a candidate with a real vendor hit,
                # and is skipped when a cross-platform engine naturally explains the thin Java bridge
                # UNLESS a strong packer indicator (SO/asset/app_class) also matched.
                has_strong_packer_hit = any(k in dims for k in ("so_files", "assets", "app_class"))
                if score > 0 and small_dex_info is not None and (has_strong_packer_hit or not fw_owns_primary_logic):
                    fsize, nclasses = small_dex_info
                    score += _WEIGHT_SMALL_DEX
                    dims["small_dex"] = _WEIGHT_SMALL_DEX
                    matches.append(f"small_dex:size={fsize},classes={nclasses}")
                    ev_items.append(
                        EvidenceItem(
                            dimension="Small DEX heuristic",
                            indicator=f"classes.dex ({fsize}B, {nclasses} classes)",
                            location="classes.dex",
                            weight=_WEIGHT_SMALL_DEX,
                            detail="Stub-sized primary DEX consistent with packed application",
                        )
                    )

                if score > 0:
                    scores[packer] = score
                    all_matches[packer] = matches
                    all_evidence[packer] = ev_items
                    dim_scores[packer] = dims

            max_possible = (
                _WEIGHT_SO
                + _WEIGHT_ASSET
                + _WEIGHT_APP_CLASS
                + _WEIGHT_DEX_PREFIX
                + _WEIGHT_CERT
                + _WEIGHT_SMALL_DEX
            )

            anomalies: list[str] = []
            if small_dex_info is not None and not scores and not fw_owns_primary_logic:
                anomalies.append(
                    f"Tiny primary classes.dex ({small_dex_info[0]} bytes, {small_dex_info[1]} classes) — possible custom packer"
                )
            for obf in native_obfuscators:
                if not scores:
                    anomalies.append(f"Native binary protection indicator: {obf}")

            if not scores:
                rec_eng, rec_flags, rec_reason, rscore = _recommend_strategy(
                    None,
                    ProtectionLevel.NONE,
                    detected_frameworks=frameworks,
                    native_obfuscators=native_obfuscators,
                )
                note = "No known packer signatures found"
                if frameworks:
                    note = f"No known packer signatures found (detected {', '.join(frameworks)})"
                if anomalies and rscore < 30:
                    rscore = 30
                result = ScanResult(
                    protection_level=ProtectionLevel.NONE,
                    details=note,
                    recommended_engine=rec_eng,
                    recommended_flags=rec_flags,
                    strategy_reason=rec_reason,
                    heuristic_anomalies=anomalies,
                    risk_score=rscore,
                    packer_complexity_score=rscore if (native_obfuscators or anomalies) else 0,
                    detected_frameworks=frameworks,
                    native_obfuscators=native_obfuscators,
                    confidence_tier="none",
                    anti_frida_risk="medium" if native_obfuscators else "low",
                )
            else:
                packer_order = {name: idx for idx, name in enumerate(PACKER_SIGNATURES)}
                best = max(
                    scores,
                    key=lambda k: (
                        scores[k],
                        sum(1 for dk in ("so_files", "assets", "app_class") if dim_scores.get(k, {}).get(dk, 0) > 0),
                        len(all_evidence.get(k, [])),
                        -packer_order.get(k, 999),
                    ),
                )
                best_score = scores[best]
                best_sig = PACKER_SIGNATURES[best]
                confidence = min(best_score / max_possible, 1.0)
                dims = dim_scores.get(best, {})
                has_structural_hit = any(
                    dims.get(dk, 0.0) > 0.0 for dk in ("so_files", "assets", "app_class", "dex_classes")
                )
                protection = self._determine_protection_level(
                    zf,
                    entries,
                    best,
                    cached_app_classes,
                    all_zfs=all_zfs,
                    inspect_exports=has_structural_hit,
                )
                version = self._detect_version(entries, best, cached_app_classes)
                version_str = f" {version}" if version else ""

                breakdown = []
                dim_labels = {
                    "so_files": ("SO files", _WEIGHT_SO),
                    "assets": ("Assets", _WEIGHT_ASSET),
                    "app_class": ("Application class", _WEIGHT_APP_CLASS),
                    "dex_classes": ("DEX class prefixes", _WEIGHT_DEX_PREFIX),
                    "cert": ("Certificate keywords", _WEIGHT_CERT),
                    "small_dex": ("Small DEX heuristic", _WEIGHT_SMALL_DEX),
                }
                for dim_key, (label, max_w) in dim_labels.items():
                    got = dims.get(dim_key, 0.0)
                    breakdown.append(
                        {
                            "dimension": label,
                            "score": got,
                            "max": max_w,
                            "matched": got > 0,
                        }
                    )

                anti_frida = best_sig.anti_frida_level or "low"
                tier = _classify_confidence_tier(confidence, dims)
                rec_eng, rec_flags, rec_reason, rscore = _recommend_strategy(
                    best,
                    protection,
                    anti_frida_level=anti_frida,
                    detected_frameworks=frameworks,
                    native_obfuscators=native_obfuscators,
                )
                if not has_structural_hit and confidence < 0.10:
                    rscore = 15 if not native_obfuscators else 45
                result = ScanResult(
                    packer_name=best,
                    packer_version=version,
                    confidence=confidence,
                    protection_level=protection,
                    matched_signatures=all_matches[best],
                    score_breakdown=breakdown,
                    evidence=all_evidence.get(best, []),
                    recommended_engine=rec_eng,
                    recommended_flags=rec_flags,
                    strategy_reason=rec_reason,
                    heuristic_anomalies=anomalies,
                    risk_score=rscore,
                    packer_complexity_score=rscore,
                    detected_frameworks=frameworks,
                    native_obfuscators=native_obfuscators,
                    confidence_tier=tier,
                    anti_frida_risk=anti_frida,
                    details=(f"Detected {best}{version_str} (score {best_score:.1f}/{max_possible:.1f})"),
                )

            if verbose:
                self._populate_verbose(
                    result,
                    zf,
                    apk_path,
                    entries,
                    scores,
                    all_matches,
                    cached_app_class=cached_app_classes[0] if cached_app_classes else None,
                    all_zfs=all_zfs,
                    primary_apk_path=effective_primary_path,
                    bundle_info=bundle_info,
                )

            return result

    def _populate_verbose(
        self,
        result: ScanResult,
        zf: zipfile.ZipFile,
        apk_path: Path,
        entries: set[str],
        scores: dict[str, float],
        all_matches: dict[str, list[str]],
        cached_app_class: str | None = None,
        all_zfs: list[zipfile.ZipFile] | None = None,
        primary_apk_path: Path | None = None,
        bundle_info: Any = None,
    ) -> None:
        zfs_for_lookup = all_zfs or [zf]
        pkg_target = primary_apk_path or apk_path
        result.apk_info = {
            "filename": apk_path.name,
            "size_mb": apk_path.stat().st_size / 1024 / 1024,
            "dex_count": sum(1 for e in entries if e.endswith(".dex")),
            "so_count": sum(1 for e in entries if e.endswith(".so")),
            "frameworks": list(result.detected_frameworks),
        }
        if bundle_info is not None and getattr(bundle_info, "is_bundle", False):
            result.apk_info["is_bundle"] = True
            result.apk_info["bundle_format"] = bundle_info.bundle_format
            result.apk_info["bundle_splits"] = [p.name for p in bundle_info.split_apks]

        result.apk_info["package"] = get_package_name(pkg_target) or "unknown"

        # Group native libs by ABI, and include all ABIs in all_so_by_abi
        so_by_abi: dict[str, list[str]] = {}
        all_sos = sorted(e for e in entries if e.startswith("lib/") and e.endswith(".so"))
        for e in all_sos:
            parts = e.split("/")
            abi = parts[1] if len(parts) >= 3 else "unknown"
            so_by_abi.setdefault(abi, []).append(e)
        result.all_so_by_abi = so_by_abi
        result.all_so_files = so_by_abi.get("arm64-v8a", all_sos)

        result.all_dex_info = []
        dex_entries = sorted((e for e in entries if e.endswith(".dex")), key=natural_dex_sort_key)
        for e in dex_entries:
            hdr_pair: tuple[int, bytes] | None = None
            for azf in zfs_for_lookup:
                hdr_pair = _read_dex_header_prefix(azf, e, 112)
                if hdr_pair is not None:
                    break
            if hdr_pair is None:
                continue
            fsize, hdr = hdr_pair
            classes = 0
            if len(hdr) >= 100 and hdr[:4] == _DEX_MAGIC:
                classes = struct.unpack_from("<I", hdr, 96)[0]
            result.all_dex_info.append(
                {
                    "name": e,
                    "size_kb": fsize / 1024,
                    "classes": classes,
                }
            )

        sus_keywords = {
            "shell",
            "jiagu",
            "protect",
            "sec",
            "shield",
            "guard",
            "stub",
            "encrypt",
            "reinforce",
            "mogosec",
            "ijiami",
            "promon",
            "dexprotector",
            "liapp",
            "appsealing",
            "virbox",
        }
        result.suspicious_assets = sorted(
            e for e in entries if e.startswith("assets/") and any(k in e.lower() for k in sus_keywords)
        )

        result.app_class = cached_app_class if cached_app_class is not None else _extract_application_class(zf)

        result.all_candidates = sorted(
            [{"name": name, "score": score, "signatures": all_matches[name]} for name, score in scores.items()],
            key=lambda x: x["score"],
            reverse=True,
        )

    def _check_so(
        self,
        entries: set[str],
        sig: _PackerSig,
        score: float,
        matches: list[str],
        so_by_basename: dict[str, list[str]] | None = None,
        evidence: list[EvidenceItem] | None = None,
    ) -> tuple[float, list[str]]:
        hit_any = False
        matched_basenames: set[str] = set()
        if so_by_basename is None:
            so_by_basename = {}
            for entry in sorted(entries):
                if entry.startswith("lib/") and entry.endswith(".so"):
                    base = entry.rsplit("/", 1)[-1]
                    so_by_basename.setdefault(base, []).append(entry)

        for so_name in sig.so_files:
            paths = so_by_basename.get(so_name)
            if paths:
                matched_basenames.add(so_name)
                first = paths[0]
                matches.append(f"so:{first}")
                if evidence is not None:
                    evidence.append(
                        EvidenceItem(
                            dimension="SO files",
                            indicator=so_name,
                            location=first,
                            weight=_WEIGHT_SO if not hit_any else 0.0,
                            detail=f"Matched across {len(paths)} ABI(s)",
                        )
                    )
                if not hit_any:
                    score += _WEIGHT_SO
                    hit_any = True

        for pattern in sig.so_regexes:
            rx = re.compile(pattern)
            for base, paths in so_by_basename.items():
                if base in matched_basenames:
                    continue
                if rx.match(base):
                    matched_basenames.add(base)
                    first = paths[0]
                    matches.append(f"so:{first}")
                    if evidence is not None:
                        evidence.append(
                            EvidenceItem(
                                dimension="SO files",
                                indicator=base,
                                location=first,
                                weight=_WEIGHT_SO if not hit_any else 0.0,
                                detail=f"Pattern {pattern} matched across {len(paths)} ABI(s)",
                            )
                        )
                    if not hit_any:
                        score += _WEIGHT_SO
                        hit_any = True

        return score, matches

    def _check_assets(
        self,
        entries: set[str],
        sig: _PackerSig,
        score: float,
        matches: list[str],
        evidence: list[EvidenceItem] | None = None,
    ) -> tuple[float, list[str]]:
        hit_any = False
        matched_paths: set[str] = set()
        for asset_name in sig.asset_files:
            candidate = f"assets/{asset_name}"
            if candidate in entries:
                matched_paths.add(candidate)
                matches.append(f"asset:{candidate}")
                if evidence is not None:
                    evidence.append(
                        EvidenceItem(
                            dimension="Assets",
                            indicator=asset_name,
                            location=candidate,
                            weight=_WEIGHT_ASSET if not hit_any else 0.0,
                            detail="Packer payload/configuration asset present",
                        )
                    )
                if not hit_any:
                    score += _WEIGHT_ASSET
                    hit_any = True

        if sig.asset_prefixes:
            for pfx in sig.asset_prefixes:
                full_pfx = pfx if pfx.startswith("assets/") else f"assets/{pfx}"
                hit_entry = next(
                    (e for e in sorted(entries) if e.startswith(full_pfx) and e not in matched_paths),
                    None,
                )
                if hit_entry:
                    matched_paths.add(hit_entry)
                    matches.append(f"asset:{hit_entry}")
                    if evidence is not None:
                        evidence.append(
                            EvidenceItem(
                                dimension="Assets",
                                indicator=pfx,
                                location=hit_entry,
                                weight=_WEIGHT_ASSET if not hit_any else 0.0,
                                detail="Packer asset directory/prefix present",
                            )
                        )
                    if not hit_any:
                        score += _WEIGHT_ASSET
                        hit_any = True

        return score, matches

    def _check_app_class_cached(
        self,
        app_class: str,
        sig: _PackerSig,
        score: float,
        matches: list[str],
        evidence: list[EvidenceItem] | None = None,
    ) -> tuple[float, list[str]]:
        if not sig.app_classes or not app_class:
            return score, matches
        clean_cls = app_class.strip()
        for known in sig.app_classes:
            # Short obfuscated names (e.g. "c.b.c.b") require exact match to avoid
            # substring collisions inside unrelated package names.
            is_match = (clean_cls == known) if len(known) <= 8 else (clean_cls == known or known in clean_cls)
            if is_match:
                score += _WEIGHT_APP_CLASS
                matches.append(f"app_class:{clean_cls}")
                if evidence is not None:
                    evidence.append(
                        EvidenceItem(
                            dimension="Application class",
                            indicator=known,
                            location="AndroidManifest.xml",
                            weight=_WEIGHT_APP_CLASS,
                            detail=f"android:name={clean_cls}",
                        )
                    )
                return score, matches
        return score, matches

    def _check_app_class(
        self,
        zf: zipfile.ZipFile,
        sig: _PackerSig,
        score: float,
        matches: list[str],
    ) -> tuple[float, list[str]]:
        if not sig.app_classes:
            return score, matches
        app_class = _extract_application_class(zf)
        if app_class:
            return self._check_app_class_cached(app_class, sig, score, matches)
        return score, matches

    def _check_dex_classes_cached(
        self,
        dex_blobs: list[tuple[str, bytes]],
        sig: _PackerSig,
        score: float,
        matches: list[str],
        evidence: list[EvidenceItem] | None = None,
    ) -> tuple[float, list[str]]:
        if not sig.dex_class_prefixes:
            return score, matches
        hit_any = False
        for entry, data in dex_blobs:
            for prefix in sig.dex_class_prefixes:
                if prefix.encode("utf-8") in data:
                    tag = f"dex_class:{prefix}"
                    if tag not in matches:
                        matches.append(tag)
                        if evidence is not None:
                            evidence.append(
                                EvidenceItem(
                                    dimension="DEX class prefixes",
                                    indicator=prefix,
                                    location=entry,
                                    weight=_WEIGHT_DEX_PREFIX if not hit_any else 0.0,
                                    detail=f"Stub class prefix found in {entry}",
                                )
                            )
                    if not hit_any:
                        score += _WEIGHT_DEX_PREFIX
                        hit_any = True
        return score, matches

    def _check_dex_classes(
        self,
        zf: zipfile.ZipFile,
        entries: set[str],
        sig: _PackerSig,
        score: float,
        matches: list[str],
    ) -> tuple[float, list[str]]:
        if not sig.dex_class_prefixes:
            return score, matches
        for entry in entries:
            if not entry.endswith(".dex"):
                continue
            data = _safe_zip_read(zf, entry, _MAX_DEX_SCAN_BYTES)
            if data is None:
                continue
            for prefix in sig.dex_class_prefixes:
                if prefix.encode("utf-8") in data:
                    score += _WEIGHT_DEX_PREFIX
                    matches.append(f"dex_class:{prefix}")
                    return score, matches
        return score, matches

    def _check_cert(
        self,
        entries: set[str],
        sig: _PackerSig,
        score: float,
        matches: list[str],
        evidence: list[EvidenceItem] | None = None,
        cert_blobs: list[tuple[str, bytes]] | None = None,
    ) -> tuple[float, list[str]]:
        if not sig.cert_keywords:
            return score, matches

        # Restrict META-INF entry name matching to genuine signing artifacts
        # (excluding META-INF/services/*, *.kotlin_module, *.version, etc.)
        signing_entries: list[str] = []
        for e in entries:
            if not e.startswith("META-INF/"):
                continue
            el = e.lower()
            if el.startswith(_NON_SIGNING_META_PREFIXES) or el.endswith(_NON_SIGNING_META_SUFFIXES):
                continue
            if "/" in e[len("META-INF/") :]:
                continue
            if el.endswith(_SIGNING_META_SUFFIXES):
                signing_entries.append(e)

        meta_lower = " ".join(signing_entries).lower()
        for kw in sig.cert_keywords:
            kw_low = kw.lower()
            if kw_low in meta_lower:
                score += _WEIGHT_CERT
                matches.append(f"cert_keyword:{kw}")
                if evidence is not None:
                    evidence.append(
                        EvidenceItem(
                            dimension="Certificate keywords",
                            indicator=kw,
                            location="META-INF/",
                            weight=_WEIGHT_CERT,
                            detail="Keyword matched in META-INF signing metadata",
                        )
                    )
                return score, matches

        # Inspect DER/PKCS7 certificate DN strings ONLY as a corroborating boost
        # when at least one structural packer indicator (SO/asset/app_class/dex)
        # already matched, so first-party developer certs (e.g. O=Tencent on QQMusic)
        # never trigger a bogus packer verdict on clean apps.
        if cert_blobs and score > 0:
            for cert_entry, cblob in cert_blobs:
                clow = cblob.decode("latin-1", errors="ignore").lower()
                for kw in sig.cert_keywords:
                    if len(kw) >= 4 and kw.lower() in clow:
                        score += _WEIGHT_CERT
                        matches.append(f"cert_keyword:{kw}")
                        if evidence is not None:
                            evidence.append(
                                EvidenceItem(
                                    dimension="Certificate keywords",
                                    indicator=kw,
                                    location=cert_entry,
                                    weight=_WEIGHT_CERT,
                                    detail=f"Keyword matched inside X.509 signing block ({cert_entry})",
                                )
                            )
                        return score, matches

        return score, matches

    def _check_small_dex(
        self,
        zf: zipfile.ZipFile,
        entries: set[str],
        score: float,
        matches: list[str],
        packer: str,
    ) -> tuple[float, list[str]]:
        del packer
        if "classes.dex" not in entries:
            return score, matches
        info = zf.getinfo("classes.dex")
        if info.file_size < 50 * 1024:
            data = _safe_zip_read(zf, "classes.dex", _MAX_DEX_SCAN_BYTES)
            if data is not None:
                nclasses = _count_dex_classes(data)
                if nclasses is not None and nclasses < 10:
                    score += _WEIGHT_SMALL_DEX
                    matches.append(f"small_dex:size={info.file_size},classes={nclasses}")
        return score, matches

    def _determine_protection_level(
        self,
        zf: zipfile.ZipFile,
        entries: set[str],
        packer: str,
        app_classes: list[str] | None = None,
        *,
        all_zfs: list[zipfile.ZipFile] | None = None,
        inspect_exports: bool = True,
    ) -> ProtectionLevel:
        del app_classes
        sig = PACKER_SIGNATURES.get(packer)
        if sig is None:
            return ProtectionLevel.UNKNOWN

        so_basenames = {
            e.rsplit("/", 1)[-1]
            for e in entries
            if e.startswith("lib/") and e.endswith(".so")
        }
        asset_relnames = {
            e[len("assets/") :]
            for e in entries
            if e.startswith("assets/")
        }

        for dex2c_so in sig.dex2c_indicators:
            if dex2c_so in so_basenames or dex2c_so in asset_relnames:
                return ProtectionLevel.DEX2C

        for vmp_so in sig.vmp_indicators:
            if vmp_so in so_basenames or vmp_so in asset_relnames:
                return ProtectionLevel.VMP

        rx_list = [re.compile(p) for p in sig.so_regexes]
        if inspect_exports:
            zfs_to_search = all_zfs or [zf]
            packer_owned_sos: list[str] = []
            for entry in sorted(entries):
                if not entry.startswith("lib/") or not entry.endswith(".so"):
                    continue
                basename = entry.rsplit("/", 1)[-1]
                if basename in KNOWN_FRAMEWORK_SOS or basename.lower().startswith("libbugly"):
                    continue
                if (sig.so_files and basename in sig.so_files) or any(rx.match(basename) for rx in rx_list):
                    packer_owned_sos.append(entry)
            # Check exports of matched packer SOs across base + split APKs (one ABI per basename)
            checked_bases: set[str] = set()
            for entry in sorted(packer_owned_sos, key=lambda p: (0 if "/arm64-v8a/" in p else 1, p)):
                base = entry.rsplit("/", 1)[-1]
                if base in checked_bases:
                    continue
                checked_bases.add(base)
                indicators = _check_so_exports(zfs_to_search, entry)
                for ind in indicators:
                    if ind.startswith("dex2c_export:"):
                        return ProtectionLevel.DEX2C
                    if ind.startswith("vmp_export:"):
                        return ProtectionLevel.VMP

        if sig.default_protection:
            try:
                return ProtectionLevel(sig.default_protection)
            except ValueError:
                pass

        for basename in so_basenames:
            if (sig.so_files and basename in sig.so_files) or any(rx.match(basename) for rx in rx_list):
                return ProtectionLevel.FUNCTION_EXTRACTION

        return ProtectionLevel.DEX_ENCRYPTION

    def _detect_version(
        self,
        entries: set[str],
        packer: str,
        app_classes: list[str] | None = None,
    ) -> str | None:
        sig = PACKER_SIGNATURES.get(packer)
        if sig is None or not sig.version_hints:
            return None

        basenames = {e.rsplit("/", 1)[-1] for e in entries}
        asset_relnames = {e[len("assets/") :] for e in entries if e.startswith("assets/")}
        app_cls_joined = " ".join(app_classes or [])

        for indicator, version_label in sig.version_hints:
            if (
                indicator in basenames
                or indicator in asset_relnames
                or indicator in entries
                or (app_cls_joined and indicator in app_cls_joined)
            ):
                return version_label
        return None


__all__ = [
    "EvidenceItem",
    "PACKER_SIGNATURES",
    "PackerScanner",
    "ProtectionLevel",
    "ScanResult",
    "detect_frameworks",
]
