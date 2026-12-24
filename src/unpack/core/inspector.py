"""Deep offline APK security & structural inspector.

Extracts manifest metadata, permissions with risk classification, Android
components with exported-surface detection, APK v1/v2/v3/v3.1 signing schemes
and X.509 certificate metadata, native ELF libraries across all ABIs, embedded
DEX metrics, and rule-based mobile security findings with a 0-100 risk score
and letter grade.

Works offline without a device. Uses ``androguard`` and ``cryptography`` when
available, with graceful pure-Python fallbacks for air-gapped or minimal
installations.
"""

from __future__ import annotations

import hashlib
import re
import struct
import warnings
import zipfile
from contextlib import ExitStack
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from unpack.analysis.native import NativeAnalyzer, NativeLibInfo
from unpack.core.errors import ApkValidationError, ErrorCode, UnpackError
from unpack.core.reporting.quality import _shannon_entropy, fast_verify_dex_bytes
from unpack.core.scanner import (
    PackerScanner,
    _extract_application_class_binary,
    _fast_analyze_native_bytes,
    detect_frameworks,
)
from unpack.logging_config import get_logger
from unpack.repair.verifier import DexVerifier
from unpack.utils.apk import (
    get_package_name,
    natural_dex_sort_key,
    resolve_apk_bundle,
    silence_androguard_logs,
)
from unpack.utils.fs import ZipSafetyError, file_sha256

logger = get_logger(__name__)

_MAX_INSPECT_ENTRY_BYTES = 256 * 1024 * 1024
_MAX_CERT_ENTRY_BYTES = 2 * 1024 * 1024

# Unified finding severity weights (aligned 1:1 with unpack.core.reporting.audit)
INSPECT_SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 30,
    "high": 18,
    "medium": 9,
    "low": 4,
    "info": 1,
}


def score_to_risk_grade(score: int) -> str:
    """Map a 0..100 unified risk score to letter grade A..F (aligned across Inspect & AuditReport)."""
    if score <= 15:
        return "A"
    if score <= 35:
        return "B"
    if score <= 55:
        return "C"
    if score <= 75:
        return "D"
    return "F"


def compute_unified_risk_score(
    manifest_security_score: int,
    *,
    packer_complexity_score: int = 0,
    packer_name: str | None = None,
    protection_level: str = "none",
    has_native_obfuscators: bool = False,
    anomaly_count: int = 0,
) -> int:
    """Compute unified 0..100 risk score fusing static security findings and packer complexity."""
    sec = max(0, min(100, int(manifest_security_score)))
    pcs = max(0, min(100, int(packer_complexity_score)))
    packer_bonus = 0
    if packer_name:
        lvl = (protection_level or "none").lower()
        if lvl in ("vmp", "dex2c"):
            packer_bonus += 18
        elif lvl == "function_extraction":
            packer_bonus += 9
        else:
            packer_bonus += 4
        packer_bonus += max(0, int(anomaly_count))
    if has_native_obfuscators:
        packer_bonus += 9
    return min(100, max(pcs, sec + packer_bonus))


# Android dangerous permissions (AOSP protectionLevel=dangerous)
_DANGEROUS_PERMISSIONS: dict[str, tuple[str, str]] = {
    "android.permission.READ_SMS": ("high", "Read SMS messages"),
    "android.permission.SEND_SMS": ("high", "Send SMS messages"),
    "android.permission.RECEIVE_SMS": ("high", "Intercept incoming SMS"),
    "android.permission.READ_CALL_LOG": ("high", "Read call history"),
    "android.permission.PROCESS_OUTGOING_CALLS": ("high", "Monitor/redirect outgoing calls"),
    "android.permission.RECORD_AUDIO": ("high", "Record microphone audio"),
    "android.permission.CAMERA": ("medium", "Access device camera"),
    "android.permission.ACCESS_FINE_LOCATION": ("high", "Access precise GPS location"),
    "android.permission.ACCESS_COARSE_LOCATION": ("medium", "Access approximate location"),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("high", "Access location in background"),
    "android.permission.READ_CONTACTS": ("high", "Read user contacts"),
    "android.permission.WRITE_CONTACTS": ("medium", "Modify user contacts"),
    "android.permission.READ_EXTERNAL_STORAGE": ("medium", "Read shared external storage"),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("medium", "Write shared external storage"),
    "android.permission.MANAGE_EXTERNAL_STORAGE": ("high", "All-files storage access"),
    "android.permission.READ_PHONE_STATE": ("medium", "Read phone state & device identifiers"),
    "android.permission.READ_PHONE_NUMBERS": ("medium", "Read phone number"),
    "android.permission.CALL_PHONE": ("medium", "Initiate phone calls"),
    "android.permission.SYSTEM_ALERT_WINDOW": ("high", "Draw overlays over other apps"),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("high", "Request installation of APKs"),
    "android.permission.REQUEST_DELETE_PACKAGES": ("medium", "Request uninstallation of packages"),
    "android.permission.QUERY_ALL_PACKAGES": ("medium", "Enumerate all installed packages"),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("high", "Accessibility service control"),
    "android.permission.BIND_DEVICE_ADMIN": ("high", "Device administrator control"),
    "android.permission.GET_ACCOUNTS": ("medium", "Discover device accounts"),
    "android.permission.BODY_SENSORS": ("medium", "Access body sensors"),
}

_SIGNATURE_PERMISSIONS: frozenset[str] = frozenset({
    "android.permission.WRITE_SETTINGS",
    "android.permission.INSTALL_PACKAGES",
    "android.permission.DELETE_PACKAGES",
    "android.permission.MOUNT_UNMOUNT_FILESYSTEMS",
    "android.permission.READ_LOGS",
    "android.permission.DUMP",
    "android.permission.PACKAGE_USAGE_STATS",
})

_SUSPICIOUS_ASSET_KEYWORDS: tuple[str, ...] = (
    "shell", "jiagu", "protect", "sec", "shield", "guard",
    "stub", "encrypt", "reinforce", "mogosec", "ijiami",
    "vmp", "dex.dat", ".dgc", "aliprotect",
)

# APK Signing Block magic & scheme IDs
_APK_SIG_BLOCK_MAGIC = b"APK Sig Block 42"
_SCHEME_V2_ID = 0x7109871A
_SCHEME_V3_ID = 0xF05368C0
_SCHEME_V31_ID = 0x1B93AD61

_DEX_ROOT_RE = re.compile(r"^classes\d*\.dex$")
_CERT_ENTRY_RE = re.compile(r"^META-INF/.*\.(?:RSA|DSA|EC)$", re.IGNORECASE)


def _format_colon_fingerprint(hex_digest: str) -> str:
    h = (hex_digest or "").strip().upper()
    if len(h) < 2 or len(h) % 2 != 0:
        return h
    return ":".join(h[i : i + 2] for i in range(0, len(h), 2))


@dataclass
class ManifestInfo:
    package: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: int | None = None
    target_sdk: int | None = None
    compile_sdk: int | None = None
    app_name: str = ""
    application_class: str = ""
    debuggable: bool = False
    allow_backup: bool = True
    uses_cleartext_traffic: bool | None = None
    network_security_config: str = ""
    extract_native_libs: bool | None = None
    is_split_apk: bool = False
    sibling_splits: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "package": self.package,
            "version_name": self.version_name,
            "version_code": self.version_code,
            "min_sdk": self.min_sdk,
            "target_sdk": self.target_sdk,
            "compile_sdk": self.compile_sdk,
            "app_name": self.app_name,
            "application_class": self.application_class,
            "debuggable": self.debuggable,
            "allow_backup": self.allow_backup,
            "uses_cleartext_traffic": self.uses_cleartext_traffic,
            "network_security_config": self.network_security_config,
            "extract_native_libs": self.extract_native_libs,
            "is_split_apk": self.is_split_apk,
            "sibling_splits": self.sibling_splits,
        }


@dataclass
class PermissionInfo:
    name: str
    short_name: str
    protection_level: str  # "dangerous" | "signature" | "normal" | "custom"
    risk: str  # "high" | "medium" | "low" | "info"
    description: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "short_name": self.short_name,
            "protection_level": self.protection_level,
            "risk": self.risk,
            "description": self.description,
        }


@dataclass
class ComponentInfo:
    name: str
    component_type: str  # "activity" | "service" | "receiver" | "provider"
    exported: bool = False
    permission: str = ""
    intent_filters: list[str] = field(default_factory=list)
    is_launcher: bool = False
    risk_flag: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "type": self.component_type,
            "exported": self.exported,
            "permission": self.permission,
            "intent_filters": self.intent_filters,
            "is_launcher": self.is_launcher,
            "risk_flag": self.risk_flag,
        }


@dataclass
class ComponentsInfo:
    activities: list[ComponentInfo] = field(default_factory=list)
    services: list[ComponentInfo] = field(default_factory=list)
    receivers: list[ComponentInfo] = field(default_factory=list)
    providers: list[ComponentInfo] = field(default_factory=list)

    @property
    def exported_count(self) -> int:
        all_c = self.activities + self.services + self.receivers + self.providers
        return sum(1 for c in all_c if c.exported)

    @property
    def unprotected_exported_count(self) -> int:
        all_c = self.activities + self.services + self.receivers + self.providers
        return sum(1 for c in all_c if c.exported and not c.permission and not c.is_launcher)

    def to_dict(self) -> dict[str, Any]:
        return {
            "activities": [c.to_dict() for c in self.activities],
            "services": [c.to_dict() for c in self.services],
            "receivers": [c.to_dict() for c in self.receivers],
            "providers": [c.to_dict() for c in self.providers],
            "counts": {
                "activities": len(self.activities),
                "services": len(self.services),
                "receivers": len(self.receivers),
                "providers": len(self.providers),
                "exported": self.exported_count,
                "unprotected_exported": self.unprotected_exported_count,
            },
        }


@dataclass
class CertificateInfo:
    subject: str = ""
    issuer: str = ""
    serial_number: str = ""
    sha256: str = ""
    sha1: str = ""
    not_before: str = ""
    not_after: str = ""
    key_algorithm: str = ""
    key_size: int = 0
    is_debug_cert: bool = False
    sha256_fingerprint: str = ""
    not_valid_before: str = ""
    not_valid_after: str = ""
    validity_status: str = "unknown"
    is_expired: bool = False
    is_self_signed: bool = False
    signature_algorithm: str = ""

    def __post_init__(self) -> None:
        if self.sha256 and not self.sha256_fingerprint:
            self.sha256_fingerprint = _format_colon_fingerprint(self.sha256)
        if self.not_before and not self.not_valid_before:
            self.not_valid_before = self.not_before
        elif self.not_valid_before and not self.not_before:
            self.not_before = self.not_valid_before
        if self.not_after and not self.not_valid_after:
            self.not_valid_after = self.not_after
        elif self.not_valid_after and not self.not_after:
            self.not_after = self.not_valid_after
        if self.subject and self.issuer and not self.is_self_signed:
            self.is_self_signed = self.subject == self.issuer

    def to_dict(self) -> dict[str, Any]:
        return {
            "subject": self.subject,
            "issuer": self.issuer,
            "serial_number": self.serial_number,
            "sha256": self.sha256,
            "sha256_fingerprint": self.sha256_fingerprint,
            "sha1": self.sha1,
            "not_before": self.not_before,
            "not_after": self.not_after,
            "not_valid_before": self.not_valid_before,
            "not_valid_after": self.not_valid_after,
            "validity_status": self.validity_status,
            "is_expired": self.is_expired,
            "is_self_signed": self.is_self_signed,
            "key_algorithm": self.key_algorithm,
            "key_size": self.key_size,
            "signature_algorithm": self.signature_algorithm,
            "is_debug_cert": self.is_debug_cert,
        }


@dataclass
class SigningInfo:
    v1_signed: bool = False
    v2_signed: bool = False
    v3_signed: bool = False
    v31_signed: bool = False
    schemes: list[str] = field(default_factory=list)
    is_debug_cert: bool = False
    certificates: list[CertificateInfo] = field(default_factory=list)
    certificate_sha256: str = ""
    sha256_fingerprint: str = ""
    not_valid_before: str = ""
    not_valid_after: str = ""
    validity_status: str = "unsigned"

    def to_dict(self) -> dict[str, Any]:
        return {
            "v1_signed": self.v1_signed,
            "v2_signed": self.v2_signed,
            "v3_signed": self.v3_signed,
            "v31_signed": self.v31_signed,
            "schemes": self.schemes,
            "is_debug_cert": self.is_debug_cert,
            "certificate_sha256": self.certificate_sha256,
            "sha256_fingerprint": self.sha256_fingerprint,
            "not_valid_before": self.not_valid_before,
            "not_valid_after": self.not_valid_after,
            "validity_status": self.validity_status,
            "certificates": [c.to_dict() for c in self.certificates],
        }


SignatureInfo = SigningInfo


@dataclass
class DexSummary:
    name: str
    size_bytes: int
    sha256: str
    version: str = ""
    class_count: int = 0
    method_count: int = 0
    field_count: int = 0
    string_count: int = 0
    methods_with_code: int = 0
    nop_methods: int = 0
    code_coverage: float = 0.0
    entropy: float = 0.0
    health_score: float = 100.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "size_bytes": self.size_bytes,
            "sha256": self.sha256,
            "version": self.version,
            "class_count": self.class_count,
            "method_count": self.method_count,
            "field_count": self.field_count,
            "string_count": self.string_count,
            "methods_with_code": self.methods_with_code,
            "nop_methods": self.nop_methods,
            "code_coverage": round(self.code_coverage, 4),
            "entropy": self.entropy,
            "health_score": round(self.health_score, 2),
        }


@dataclass
class SecurityFinding:
    rule_id: str
    severity: str  # "critical" | "high" | "medium" | "low" | "info"
    category: str
    title: str
    description: str
    evidence: str = ""
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "category": self.category,
            "title": self.title,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ApkInspectResult:
    file: str
    sha256: str
    size_bytes: int
    manifest: ManifestInfo = field(default_factory=ManifestInfo)
    signing: SigningInfo = field(default_factory=SigningInfo)
    permissions: list[PermissionInfo] = field(default_factory=list)
    components: ComponentsInfo = field(default_factory=ComponentsInfo)
    native_libs: list[NativeLibInfo] = field(default_factory=list)
    dex_files: list[DexSummary] = field(default_factory=list)
    assets_count: int = 0
    suspicious_assets: list[str] = field(default_factory=list)
    findings: list[SecurityFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_grade: str = "A"
    manifest_security_score: int = 0
    packer_complexity_score: int = 0
    packer_name: str | None = None
    protection_level: str = "none"
    warnings: list[str] = field(default_factory=list)
    frameworks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "file": self.file,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "manifest": self.manifest.to_dict(),
            "signing": self.signing.to_dict(),
            "permissions": [p.to_dict() for p in self.permissions],
            "components": self.components.to_dict(),
            "native_libs": [n.to_dict() for n in self.native_libs],
            "dex_files": [d.to_dict() for d in self.dex_files],
            "assets_count": self.assets_count,
            "suspicious_assets": self.suspicious_assets,
            "findings": [f.to_dict() for f in self.findings],
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "manifest_security_score": self.manifest_security_score,
            "packer_complexity_score": self.packer_complexity_score,
            "packer_name": self.packer_name,
            "protection_level": self.protection_level,
            "warnings": self.warnings,
            "frameworks": list(self.frameworks),
        }


_file_sha256 = file_sha256


def _extract_der_certs_from_sig_scheme_block(payload: bytes) -> list[bytes]:
    """Extract raw DER X.509 certificate blobs from an APK Signature Scheme v2/v3/v3.1 block."""
    der_certs: list[bytes] = []
    if len(payload) < 16:
        return der_certs
    try:
        signers_len = struct.unpack_from("<I", payload, 0)[0]
        if signers_len <= 0 or 4 + signers_len > len(payload):
            return der_certs
        s_pos = 4
        s_end = 4 + signers_len
        while s_pos + 4 <= s_end:
            signer_len = struct.unpack_from("<I", payload, s_pos)[0]
            s_pos += 4
            if signer_len < 12 or s_pos + signer_len > s_end:
                break
            signed_data_len = struct.unpack_from("<I", payload, s_pos)[0]
            sd_pos = s_pos + 4
            if signed_data_len < 8 or sd_pos + signed_data_len > s_pos + signer_len:
                s_pos += signer_len
                continue
            digests_len = struct.unpack_from("<I", payload, sd_pos)[0]
            certs_hdr_pos = sd_pos + 4 + digests_len
            if digests_len < 0 or certs_hdr_pos + 4 > sd_pos + signed_data_len:
                s_pos += signer_len
                continue
            certs_len = struct.unpack_from("<I", payload, certs_hdr_pos)[0]
            c_pos = certs_hdr_pos + 4
            c_end = c_pos + certs_len
            if certs_len < 0 or c_end > sd_pos + signed_data_len:
                s_pos += signer_len
                continue
            while c_pos + 4 <= c_end:
                cert_len = struct.unpack_from("<I", payload, c_pos)[0]
                c_pos += 4
                if cert_len <= 0 or c_pos + cert_len > c_end:
                    break
                der_certs.append(payload[c_pos : c_pos + cert_len])
                c_pos += cert_len
            s_pos += signer_len
    except struct.error:
        return der_certs
    return der_certs


def _scan_apk_sig_block(apk_path: Path) -> tuple[bool, bool, bool, list[bytes]]:
    """Scan ZIP APK Signing Block via seek-based pair traversal for v2/v3/v3.1 IDs & DER certs."""
    v2 = v3 = v31 = False
    scheme_der_certs: list[bytes] = []
    try:
        size = apk_path.stat().st_size
        if size < 64:
            return False, False, False, []
        with apk_path.open("rb") as f:
            tail_len = min(size, 65557)
            f.seek(size - tail_len)
            tail = f.read(tail_len)
            eocd_pos = tail.rfind(b"PK\x05\x06")
            if eocd_pos < 0 or eocd_pos + 22 > len(tail):
                return False, False, False, []
            cd_offset = struct.unpack_from("<I", tail, eocd_pos + 16)[0]
            if cd_offset < 32 or cd_offset > size:
                return False, False, False, []
            f.seek(cd_offset - 24)
            footer = f.read(24)
            if len(footer) != 24 or footer[8:24] != _APK_SIG_BLOCK_MAGIC:
                return False, False, False, []
            block_size = struct.unpack_from("<Q", footer, 0)[0]
            if block_size < 24 or block_size > cd_offset:
                return False, False, False, []
            block_start = cd_offset - block_size - 8
            if block_start < 0:
                return False, False, False, []

            pos = block_start + 8
            end = cd_offset - 24
            pairs_seen = 0
            while pos + 12 <= end and pairs_seen < 64:
                f.seek(pos)
                hdr = f.read(12)
                if len(hdr) < 12:
                    break
                pair_len, scheme_id = struct.unpack("<QI", hdr)
                if pair_len < 4 or pos + 8 + pair_len > end:
                    break
                pairs_seen += 1
                val_len = pair_len - 4
                if scheme_id in (_SCHEME_V2_ID, _SCHEME_V3_ID, _SCHEME_V31_ID):
                    if scheme_id == _SCHEME_V2_ID:
                        v2 = True
                    elif scheme_id == _SCHEME_V3_ID:
                        v3 = True
                    elif scheme_id == _SCHEME_V31_ID:
                        v31 = True
                    if 0 < val_len <= _MAX_CERT_ENTRY_BYTES:
                        scheme_payload = f.read(val_len)
                        if len(scheme_payload) == val_len:
                            scheme_der_certs.extend(_extract_der_certs_from_sig_scheme_block(scheme_payload))
                pos += 8 + pair_len
    except OSError:
        return False, False, False, []
    return v2, v3, v31, scheme_der_certs


def _detect_apk_sig_block_schemes(apk_path: Path) -> tuple[bool, bool, bool]:
    """Scan ZIP APK Signing Block before Central Directory for v2/v3/v3.1 IDs."""
    v2, v3, v31, _ = _scan_apk_sig_block(apk_path)
    return v2, v3, v31


def _bounded_zip_read(zf: zipfile.ZipFile, entry: str, max_bytes: int) -> tuple[bytes | None, str]:
    """Read a ZIP member safely via bounded streaming; returns (data, reason) where reason is '' | 'oversized' | 'corrupt'."""
    try:
        info = zf.getinfo(entry)
    except KeyError:
        return None, ""
    if info.file_size > max_bytes:
        return None, "oversized"
    try:
        with zf.open(info, "r") as fp:
            payload = fp.read(max_bytes + 1)
        if len(payload) > max_bytes:
            return None, "oversized"
        return payload, ""
    except zipfile.BadZipFile:
        return None, "corrupt"
    except (KeyError, OSError, RuntimeError):
        return None, ""


def _safe_x509_name_str(name_obj: Any) -> str:
    """Format an X.509 Name to RFC4514 string while suppressing cryptography non-standard OID length warnings."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        try:
            return str(name_obj.rfc4514_string())
        except Exception:
            parts: list[str] = []
            try:
                for attr in name_obj:
                    oid_name = getattr(attr.oid, "_name", None) or getattr(attr.oid, "dotted_string", "OID")
                    parts.append(f"{oid_name}={attr.value}")
            except Exception:
                return ""
            return ",".join(parts)


def _cert_obj_to_info(cert: Any, hashes_mod: Any, *, now_utc: datetime | None = None) -> CertificateInfo:
    """Convert a ``cryptography.x509.Certificate`` to ``CertificateInfo`` with zero stderr warnings."""
    ref_now = now_utc or datetime.now(timezone.utc)
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        sha256 = cert.fingerprint(hashes_mod.SHA256()).hex()
        sha1 = cert.fingerprint(hashes_mod.SHA1()).hex()
        subject = _safe_x509_name_str(cert.subject)
        issuer = _safe_x509_name_str(cert.issuer)
        is_debug = "android debug" in subject.lower() or "android debug" in issuer.lower()

        key_algo = ""
        key_size = 0
        try:
            pub = cert.public_key()
            key_algo = type(pub).__name__.replace("_", "").replace("PublicKey", "")
            key_size = int(getattr(pub, "key_size", 0) or 0)
        except Exception:
            pass

        sig_algo = ""
        try:
            sig_oid = getattr(cert, "signature_algorithm_oid", None)
            sig_algo = str(getattr(sig_oid, "_name", "") or "")
            if not sig_algo or sig_algo == "Unknown OID":
                sh = getattr(cert, "signature_hash_algorithm", None)
                sig_algo = str(getattr(sh, "name", "") or "")
        except Exception:
            sig_algo = ""

        nb_dt = None
        na_dt = None
        try:
            nb_dt = getattr(cert, "not_valid_before_utc", None)
            if nb_dt is None:
                raw_nb = getattr(cert, "not_valid_before", None)
                if isinstance(raw_nb, datetime):
                    nb_dt = raw_nb if raw_nb.tzinfo else raw_nb.replace(tzinfo=timezone.utc)
        except Exception:
            nb_dt = None

        try:
            na_dt = getattr(cert, "not_valid_after_utc", None)
            if na_dt is None:
                raw_na = getattr(cert, "not_valid_after", None)
                if isinstance(raw_na, datetime):
                    na_dt = raw_na if raw_na.tzinfo else raw_na.replace(tzinfo=timezone.utc)
        except Exception:
            na_dt = None

        validity_status = "unknown"
        is_expired = False
        if nb_dt is not None and na_dt is not None:
            if ref_now > na_dt:
                validity_status = "expired"
                is_expired = True
            elif ref_now < nb_dt:
                validity_status = "not_yet_valid"
            else:
                validity_status = "valid"

        nb_str = nb_dt.isoformat() if hasattr(nb_dt, "isoformat") else (str(nb_dt) if nb_dt else "")
        na_str = na_dt.isoformat() if hasattr(na_dt, "isoformat") else (str(na_dt) if na_dt else "")
        serial_hex = format(int(getattr(cert, "serial_number", 0) or 0), "x")

    return CertificateInfo(
        subject=subject,
        issuer=issuer,
        serial_number=serial_hex,
        sha256=sha256,
        sha256_fingerprint=_format_colon_fingerprint(sha256),
        sha1=sha1,
        not_before=nb_str,
        not_after=na_str,
        not_valid_before=nb_str,
        not_valid_after=na_str,
        validity_status=validity_status,
        is_expired=is_expired,
        is_self_signed=bool(subject and subject == issuer),
        key_algorithm=key_algo,
        key_size=key_size,
        signature_algorithm=sig_algo,
        is_debug_cert=is_debug,
    )


def _parse_v1_certs(
    zf: zipfile.ZipFile,
    entries: list[str],
    *,
    extra_der_certs: list[bytes] | None = None,
) -> list[CertificateInfo]:
    certs: list[CertificateInfo] = []
    cert_entries = [e for e in entries if _CERT_ENTRY_RE.match(e)]
    if not cert_entries and not extra_der_certs:
        return certs

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.serialization import pkcs7
    except ImportError:
        return certs

    now_utc = datetime.now(timezone.utc)
    seen_fp: set[str] = set()

    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        for entry in cert_entries:
            raw, reason = _bounded_zip_read(zf, entry, _MAX_CERT_ENTRY_BYTES)
            if reason or not raw:
                continue
            loaded: list[Any] = []
            try:
                loaded = list(pkcs7.load_der_pkcs7_certificates(raw))
            except Exception as exc:
                try:
                    loaded = [x509.load_der_x509_certificate(raw)]
                except Exception:
                    logger.debug("Failed parsing PKCS7/DER certificate %s: %s", entry, exc)
                    continue
            for cert in loaded:
                cinfo = _cert_obj_to_info(cert, hashes, now_utc=now_utc)
                if cinfo.sha256 in seen_fp:
                    continue
                seen_fp.add(cinfo.sha256)
                certs.append(cinfo)

        for der_blob in extra_der_certs or []:
            if not der_blob:
                continue
            try:
                cert = x509.load_der_x509_certificate(der_blob)
            except Exception as exc:
                logger.debug("Failed parsing v2/v3 signing-block DER certificate: %s", exc)
                continue
            cinfo = _cert_obj_to_info(cert, hashes, now_utc=now_utc)
            if cinfo.sha256 in seen_fp:
                continue
            seen_fp.add(cinfo.sha256)
            certs.append(cinfo)

    return certs


def _safe_int(val: Any) -> int | None:
    if val is None or val == "":
        return None
    try:
        return int(str(val))
    except (ValueError, TypeError):
        return None


def _parse_bool_attr(val: Any, default: bool | None = None) -> bool | None:
    if val is None:
        return default
    if isinstance(val, bool):
        return val
    s = str(val).strip().lower()
    if s in ("true", "1", "-1", "0xffffffff"):
        return True
    if s in ("false", "0"):
        return False
    return default


def _classify_permission(perm: str) -> PermissionInfo:
    short = perm.rsplit(".", 1)[-1]
    if perm in _DANGEROUS_PERMISSIONS:
        risk, desc = _DANGEROUS_PERMISSIONS[perm]
        return PermissionInfo(
            name=perm,
            short_name=short,
            protection_level="dangerous",
            risk=risk,
            description=desc,
        )
    if perm in _SIGNATURE_PERMISSIONS:
        return PermissionInfo(
            name=perm,
            short_name=short,
            protection_level="signature",
            risk="medium",
            description="Privileged/signature Android permission",
        )
    if perm.startswith("android.permission."):
        return PermissionInfo(
            name=perm,
            short_name=short,
            protection_level="normal",
            risk="low",
            description="",
        )
    return PermissionInfo(
        name=perm,
        short_name=short,
        protection_level="custom",
        risk="info",
        description="Custom or third-party permission",
    )


class ApkInspector:
    """Deep offline structural & security inspector for Android APK & Split-APK bundle files."""

    def __init__(self) -> None:
        self._native = NativeAnalyzer()
        self._verifier = DexVerifier()

    def inspect(
        self,
        apk_path: Path,
        deep_elf: bool = True,
        include_dex_metrics: bool = True,
        scan_result: Any = None,
    ) -> ApkInspectResult:
        if not apk_path.exists():
            raise UnpackError(
                f"APK not found: {apk_path}",
                code=ErrorCode.FILE_NOT_FOUND,
                exit_code=5,
            )
        if not zipfile.is_zipfile(apk_path):
            raise ApkValidationError(f"Not a valid ZIP/APK archive: {apk_path}")

        size_bytes = apk_path.stat().st_size
        sha256 = _file_sha256(apk_path)
        result = ApkInspectResult(
            file=apk_path.name,
            sha256=sha256,
            size_bytes=size_bytes,
        )

        with ExitStack() as stack:
            try:
                bundle = stack.enter_context(resolve_apk_bundle(apk_path))
            except ZipSafetyError as exc:
                raise ApkValidationError(f"Unsafe APK bundle rejected: {exc}") from exc

            primary_apk = bundle.base_apk
            split_apks = list(bundle.split_apks)
            result.manifest.sibling_splits = [s.name for s in split_apks]
            result.manifest.is_split_apk = bool(split_apks) or bundle.is_bundle

            primary_zf = stack.enter_context(zipfile.ZipFile(primary_apk, "r"))
            split_zfs: list[zipfile.ZipFile] = []
            for sp in split_apks:
                try:
                    split_zfs.append(stack.enter_context(zipfile.ZipFile(sp, "r")))
                except (zipfile.BadZipFile, OSError) as exc:
                    result.warnings.append(f"Skipped unreadable split APK {sp.name}: {exc}")

            all_zfs = [primary_zf, *split_zfs]
            primary_entries = primary_zf.namelist()

            merged_entries_list: list[str] = []
            entry_owner: dict[str, zipfile.ZipFile] = {}
            for azf in all_zfs:
                for name in azf.namelist():
                    if name not in entry_owner:
                        entry_owner[name] = azf
                        merged_entries_list.append(name)

            assets = [e for e in merged_entries_list if e.startswith("assets/")]
            result.assets_count = len(assets)
            result.suspicious_assets = sorted(
                e for e in assets
                if any(kw in e.lower() for kw in _SUSPICIOUS_ASSET_KEYWORDS)
            )

            # 1. Manifest, permissions, components (from base.apk)
            self._inspect_manifest(primary_apk, primary_zf, result)

            # 2. Signing schemes & certificates (from base.apk + v2/v3/v3.1 Signing Block)
            self._inspect_signing(primary_apk, primary_zf, primary_entries, result)

            # 3. Native libraries across base + ABI split APKs
            self._inspect_native_libs(entry_owner, merged_entries_list, result, deep_elf=deep_elf)

            # 4. Embedded DEX metrics & cross-platform framework fingerprint
            dex_blobs_sample: list[tuple[str, bytes]] = []
            if include_dex_metrics:
                dex_blobs_sample = self._inspect_dex_files(entry_owner, merged_entries_list, result)

            so_by_basename: dict[str, list[str]] = {}
            for entry in merged_entries_list:
                if entry.startswith("lib/") and entry.endswith(".so"):
                    so_by_basename.setdefault(entry.rsplit("/", 1)[-1], []).append(entry)
            fws, _ = detect_frameworks(set(merged_entries_list), so_by_basename, dex_blobs_sample)
            result.frameworks = fws

            # Resolve packer intelligence if not pre-supplied so standalone `inspect` and
            # fused `scan + inspect` always compute identical calibrated risk scores.
            effective_scan = scan_result
            if effective_scan is None:
                try:
                    effective_scan = PackerScanner().scan(primary_apk, verbose=False, extra_apks=split_apks)
                except Exception as exc:
                    logger.debug("Fallback packer scan during inspect skipped: %s", exc)
                    effective_scan = None

        # 5. Security findings & unified composite risk scoring
        self._evaluate_findings(result, scan_result=effective_scan)
        return result

    def _inspect_manifest(
        self,
        apk_path: Path,
        zf: zipfile.ZipFile,
        result: ApkInspectResult,
    ) -> None:
        andro_ok = False
        manifest_raw, manifest_err = _bounded_zip_read(zf, "AndroidManifest.xml", 16 * 1024 * 1024)
        if manifest_err == "oversized":
            result.warnings.append("Skipped oversized AndroidManifest.xml (> 16 MB)")
            return
        if manifest_err == "corrupt":
            result.warnings.append("Skipped corrupt or tampered AndroidManifest.xml")
            return
        if manifest_raw is not None:
            try:
                silence_androguard_logs()
                from androguard.core.axml import AXMLPrinter

                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    xml = AXMLPrinter(manifest_raw).get_xml_obj()
                if xml is not None:
                    andro_ok = True
                    ns = "{http://schemas.android.com/apk/res/android}"
                    m = result.manifest
                    m.package = str(xml.get("package") or "")
                    m.version_name = str(xml.get(f"{ns}versionName") or xml.get("versionName") or "")
                    m.version_code = str(xml.get(f"{ns}versionCode") or xml.get("versionCode") or "")
                    m.compile_sdk = _safe_int(
                        xml.get(f"{ns}compileSdkVersion") or xml.get("compileSdkVersion")
                    )

                    uses_sdk = xml.find("uses-sdk")
                    if uses_sdk is not None:
                        m.min_sdk = _safe_int(uses_sdk.get(f"{ns}minSdkVersion"))
                        m.target_sdk = _safe_int(uses_sdk.get(f"{ns}targetSdkVersion"))

                    app_el = xml.find("application")
                    raw_label = ""
                    if app_el is not None:
                        raw_label = str(app_el.get(f"{ns}label") or "")
                        if raw_label and not raw_label.startswith("@"):
                            m.app_name = raw_label
                        app_cls = str(app_el.get(f"{ns}name") or "")
                        if app_cls.startswith(".") and m.package:
                            app_cls = f"{m.package}{app_cls}"
                        m.application_class = app_cls
                        m.debuggable = bool(
                            _parse_bool_attr(app_el.get(f"{ns}debuggable"), False)
                        )
                        m.allow_backup = bool(
                            _parse_bool_attr(app_el.get(f"{ns}allowBackup"), True)
                        )
                        m.uses_cleartext_traffic = _parse_bool_attr(
                            app_el.get(f"{ns}usesCleartextTraffic"), None
                        )
                        m.network_security_config = str(
                            app_el.get(f"{ns}networkSecurityConfig") or ""
                        )
                        m.extract_native_libs = _parse_bool_attr(
                            app_el.get(f"{ns}extractNativeLibs"), None
                        )

                    # Resolve @string/... app_name via AndroAPK only on compact APKs (< 80 MiB)
                    # to avoid multi-second resources.arsc parsing on 300+ MiB super-apps.
                    if raw_label.startswith("@") and apk_path.stat().st_size <= 80 * 1024 * 1024:
                        try:
                            from androguard.core.apk import APK as AndroAPK

                            with warnings.catch_warnings():
                                warnings.simplefilter("ignore")
                                m.app_name = str(AndroAPK(str(apk_path)).get_app_name() or "")
                        except Exception:
                            m.app_name = ""

                    # Permissions (uses-permission & uses-permission-sdk-23)
                    perm_names: set[str] = set()
                    for ptag in ("uses-permission", "uses-permission-sdk-23"):
                        for pel in xml.findall(ptag):
                            pname = pel.get(f"{ns}name")
                            if pname:
                                perm_names.add(str(pname))
                    result.permissions = [_classify_permission(p) for p in sorted(perm_names)]

                    # Components with exported & intent-filter analysis
                    self._extract_components_xml(xml, result)
            except ImportError:
                result.warnings.append(
                    "androguard not installed — manifest inspection used minimal binary fallback"
                )
            except Exception as exc:
                result.warnings.append(f"androguard manifest parse fallback: {exc}")

        if not result.manifest.package:
            result.manifest.package = get_package_name(apk_path) or ""
        if not result.manifest.application_class and manifest_raw:
            result.manifest.application_class = _extract_application_class_binary(zf, raw=manifest_raw) or ""

        if not andro_ok:
            from unpack.engines.rescan import ComponentExtractor

            ext = ComponentExtractor()
            strings = ext.extract_manifest_strings(apk_path)
            for s in strings:
                if s.startswith("android.permission."):
                    result.permissions.append(_classify_permission(s))
            seen_p: set[str] = set()
            deduped: list[PermissionInfo] = []
            for p in result.permissions:
                if p.name not in seen_p:
                    seen_p.add(p.name)
                    deduped.append(p)
            result.permissions = sorted(deduped, key=lambda x: x.name)

    @classmethod
    def _extract_components_androguard(cls, a, result: ApkInspectResult) -> None:
        xml = a.get_android_manifest_xml()
        if xml is not None:
            cls._extract_components_xml(xml, result)

    @staticmethod
    def _extract_components_xml(xml: Any, result: ApkInspectResult) -> None:
        ns = "{http://schemas.android.com/apk/res/android}"
        app_el = xml.find("application")
        if app_el is None:
            return

        mapping = [
            ("activity", "activity", result.components.activities),
            ("activity-alias", "activity", result.components.activities),
            ("service", "service", result.components.services),
            ("receiver", "receiver", result.components.receivers),
            ("provider", "provider", result.components.providers),
        ]

        for tag, comp_type, bucket in mapping:
            for el in app_el.findall(tag):
                name = el.get(f"{ns}name") or ""
                if not name:
                    continue
                if name.startswith(".") and result.manifest.package:
                    name = result.manifest.package + name
                perm = el.get(f"{ns}permission") or ""
                if not perm and comp_type == "provider":
                    perm = el.get(f"{ns}readPermission") or el.get(f"{ns}writePermission") or ""
                exported_raw = el.get(f"{ns}exported")

                actions: list[str] = []
                is_launcher = False
                has_filter = False
                for flt in el.findall("intent-filter"):
                    has_filter = True
                    for act in flt.findall("action"):
                        aname = act.get(f"{ns}name")
                        if aname:
                            actions.append(aname)
                            if aname == "android.intent.action.MAIN":
                                for cat in flt.findall("category"):
                                    if cat.get(f"{ns}name") == "android.intent.category.LAUNCHER":
                                        is_launcher = True

                if exported_raw is not None:
                    exported = bool(_parse_bool_attr(exported_raw, False))
                else:
                    # Pre-Android 12 implicit exported when intent-filter present
                    exported = has_filter

                risk_flag = ""
                if exported and not perm and not is_launcher:
                    risk_flag = "unprotected_exported"

                bucket.append(
                    ComponentInfo(
                        name=name,
                        component_type=comp_type,
                        exported=exported,
                        permission=perm,
                        intent_filters=actions[:10],
                        is_launcher=is_launcher,
                        risk_flag=risk_flag,
                    )
                )

    @staticmethod
    def _inspect_signing(
        apk_path: Path,
        zf: zipfile.ZipFile,
        entries: list[str],
        result: ApkInspectResult,
    ) -> None:
        sig = result.signing
        sig.v1_signed = any(_CERT_ENTRY_RE.match(e) for e in entries)
        sig.v2_signed, sig.v3_signed, sig.v31_signed, scheme_der_certs = _scan_apk_sig_block(apk_path)

        schemes: list[str] = []
        if sig.v1_signed:
            schemes.append("v1")
        if sig.v2_signed:
            schemes.append("v2")
        if sig.v3_signed:
            schemes.append("v3")
        if sig.v31_signed:
            schemes.append("v3.1")
        sig.schemes = schemes

        certs = _parse_v1_certs(zf, entries, extra_der_certs=scheme_der_certs)
        sig.certificates = certs
        sig.is_debug_cert = any(c.is_debug_cert for c in certs)
        if certs:
            primary = certs[0]
            sig.certificate_sha256 = primary.sha256
            sig.sha256_fingerprint = primary.sha256_fingerprint
            sig.not_valid_before = primary.not_valid_before
            sig.not_valid_after = primary.not_valid_after
            sig.validity_status = primary.validity_status
        elif schemes:
            sig.validity_status = "signed_unparsed"
        else:
            sig.validity_status = "unsigned"

    def _inspect_native_libs(
        self,
        zf_or_map: zipfile.ZipFile | dict[str, zipfile.ZipFile],
        entries: list[str],
        result: ApkInspectResult,
        deep_elf: bool,
    ) -> None:
        so_entries = sorted(
            (e for e in entries if e.startswith("lib/") and e.endswith(".so")),
            key=lambda p: (0 if "/arm64-v8a/" in p else 1, p),
        )
        for entry in so_entries[:200]:
            owner_zf = zf_or_map[entry] if isinstance(zf_or_map, dict) else zf_or_map
            parts = entry.split("/")
            abi = parts[1] if len(parts) >= 3 else ""
            basename = parts[-1]
            try:
                info_z = owner_zf.getinfo(entry)
            except KeyError:
                continue
            if not deep_elf:
                result.native_libs.append(
                    NativeLibInfo(
                        name=basename,
                        path=entry,
                        abi=abi,
                        size_bytes=info_z.file_size,
                    )
                )
                continue
            data, err_reason = _bounded_zip_read(owner_zf, entry, _MAX_INSPECT_ENTRY_BYTES)
            if err_reason == "oversized":
                result.warnings.append(f"Skipped deep ELF parse on oversized entry {entry}")
                result.native_libs.append(
                    NativeLibInfo(
                        name=basename,
                        path=entry,
                        abi=abi,
                        size_bytes=info_z.file_size,
                    )
                )
                continue
            if err_reason == "corrupt":
                result.warnings.append(f"Skipped corrupt or tampered ELF entry {entry}")
                continue
            if data is None:
                continue
            lib_info = _fast_analyze_native_bytes(data, name=basename, path=entry)
            if not lib_info.abi:
                lib_info.abi = abi
            if not lib_info.sha256:
                lib_info.sha256 = hashlib.sha256(data).hexdigest()
            result.native_libs.append(lib_info)

    def _inspect_dex_files(
        self,
        zf_or_map: zipfile.ZipFile | dict[str, zipfile.ZipFile],
        entries: list[str],
        result: ApkInspectResult,
    ) -> list[tuple[str, bytes]]:
        dex_entries = sorted(
            (e for e in entries if _DEX_ROOT_RE.match(e)),
            key=natural_dex_sort_key,
        )
        sampled: list[tuple[str, bytes]] = []
        for entry in dex_entries:
            owner_zf = zf_or_map[entry] if isinstance(zf_or_map, dict) else zf_or_map
            data, err_reason = _bounded_zip_read(owner_zf, entry, _MAX_INSPECT_ENTRY_BYTES)
            if err_reason == "oversized":
                result.warnings.append(f"Skipped oversized DEX entry {entry}")
                continue
            if err_reason == "corrupt":
                result.warnings.append(f"Skipped corrupt or tampered DEX entry {entry}")
                continue
            if data is None:
                continue
            if len(sampled) < 6:
                sampled.append((entry, data[: 16 * 1024 * 1024]))
            vr_fast = fast_verify_dex_bytes(data)
            vstats = vr_fast["stats"]
            version = data[4:7].decode("ascii", errors="replace") if len(data) >= 8 and data[:4] == b"dex\n" else ""
            result.dex_files.append(
                DexSummary(
                    name=entry,
                    size_bytes=len(data),
                    sha256=hashlib.sha256(data).hexdigest(),
                    version=version,
                    class_count=int(vstats.get("class_count", 0)),
                    method_count=int(vstats.get("method_count", 0)),
                    field_count=int(vstats.get("field_count", 0)),
                    string_count=int(vstats.get("string_count", 0)),
                    methods_with_code=int(vstats.get("methods_with_code", 0)),
                    nop_methods=int(vstats.get("nop_only_methods", 0)),
                    code_coverage=float(vstats.get("code_coverage", 0.0)),
                    entropy=_shannon_entropy(data[: 2 * 1024 * 1024]),
                    health_score=float(vr_fast["health_score"]),
                )
            )
        return sampled

    @staticmethod
    def _evaluate_findings(result: ApkInspectResult, *, scan_result: Any = None) -> None:
        findings: list[SecurityFinding] = []
        m = result.manifest
        s = result.signing

        if m.debuggable:
            findings.append(
                SecurityFinding(
                    rule_id="APK-MANIFEST-001",
                    severity="high",
                    category="manifest",
                    title="Application is debuggable",
                    description='android:debuggable="true" allows arbitrary JDWP attachment and memory inspection on non-rooted devices.',
                    evidence="AndroidManifest.xml: android:debuggable=true",
                    remediation="Remove android:debuggable or set it to false for release builds.",
                )
            )

        if m.allow_backup:
            findings.append(
                SecurityFinding(
                    rule_id="APK-MANIFEST-002",
                    severity="medium",
                    category="manifest",
                    title="Application allows ADB backup",
                    description="android:allowBackup is enabled, potentially exposing private app data via adb backup on older Android versions.",
                    evidence="AndroidManifest.xml: android:allowBackup=true",
                    remediation='Set android:allowBackup="false" or define strict dataExtractionRules.',
                )
            )

        if m.uses_cleartext_traffic is True:
            findings.append(
                SecurityFinding(
                    rule_id="APK-MANIFEST-003",
                    severity="medium",
                    category="network",
                    title="Cleartext HTTP traffic explicitly permitted",
                    description='android:usesCleartextTraffic="true" allows unencrypted HTTP connections vulnerable to MitM.',
                    evidence="AndroidManifest.xml: usesCleartextTraffic=true",
                    remediation='Set android:usesCleartextTraffic="false" and enforce TLS via networkSecurityConfig.',
                )
            )

        if m.target_sdk is not None and m.target_sdk < 28:
            findings.append(
                SecurityFinding(
                    rule_id="APK-MANIFEST-004",
                    severity="medium",
                    category="manifest",
                    title=f"Outdated targetSdkVersion ({m.target_sdk})",
                    description="Targeting API < 28 disables modern Android security defaults (cleartext restrictions, stricter exported rules).",
                    evidence=f"targetSdkVersion={m.target_sdk}",
                    remediation="Upgrade targetSdkVersion to a supported modern Android API level (>= 33).",
                )
            )

        if s.is_debug_cert:
            findings.append(
                SecurityFinding(
                    rule_id="APK-SIGN-001",
                    severity="high",
                    category="signing",
                    title="Signed with Android Debug certificate",
                    description="APK is signed with a development/debug key rather than a production release key.",
                    evidence=", ".join(c.subject for c in s.certificates if c.is_debug_cert),
                    remediation="Sign release APKs with a dedicated production keystore.",
                )
            )

        if s.v1_signed and not (s.v2_signed or s.v3_signed or s.v31_signed):
            findings.append(
                SecurityFinding(
                    rule_id="APK-SIGN-002",
                    severity="medium",
                    category="signing",
                    title="v1 JAR signature only (Janus-exposed on legacy Android)",
                    description="APK uses only v1 JAR signing without v2/v3/v3.1 full-archive APK Signature Scheme.",
                    evidence=f"schemes={s.schemes}",
                    remediation="Sign APK with APK Signature Scheme v2/v3 via apksigner.",
                )
            )

        unprotected = result.components.unprotected_exported_count
        if unprotected > 0:
            samples = [
                c.name
                for c in (
                    result.components.activities
                    + result.components.services
                    + result.components.receivers
                    + result.components.providers
                )
                if c.exported and not c.permission and not c.is_launcher
            ][:5]
            findings.append(
                SecurityFinding(
                    rule_id="APK-COMP-001",
                    severity="medium" if unprotected < 5 else "high",
                    category="components",
                    title=f"{unprotected} exported component(s) without permission guard",
                    description="Exported components without an android:permission attribute can be invoked by arbitrary third-party apps.",
                    evidence=", ".join(samples),
                    remediation='Set android:exported="false" or protect sensitive components with signature-level permissions.',
                )
            )

        exposed_providers = [
            p.name for p in result.components.providers if p.exported and not p.permission
        ]
        if exposed_providers:
            findings.append(
                SecurityFinding(
                    rule_id="APK-COMP-002",
                    severity="high",
                    category="components",
                    title=f"{len(exposed_providers)} unprotected exported ContentProvider(s)",
                    description="World-accessible ContentProviders expose query/openFile URI surfaces to SQL injection and path traversal.",
                    evidence=", ".join(exposed_providers[:5]),
                    remediation='Set android:exported="false" or guard providers with android:readPermission / android:writePermission.',
                )
            )

        high_perms = [p.short_name for p in result.permissions if p.risk == "high"]
        if len(high_perms) >= 3:
            findings.append(
                SecurityFinding(
                    rule_id="APK-PERM-001",
                    severity="medium",
                    category="permissions",
                    title=f"Requests {len(high_perms)} high-sensitivity permissions",
                    description="Broad high-risk permission footprint increases attack surface and privacy impact.",
                    evidence=", ".join(high_perms[:8]),
                    remediation="Apply least-privilege principle and remove unused dangerous permissions.",
                )
            )

        high_ent_sos = [n.name for n in result.native_libs if "high_entropy_packed" in n.risk_flags]
        if high_ent_sos:
            findings.append(
                SecurityFinding(
                    rule_id="APK-NATIVE-001",
                    severity="info",
                    category="native",
                    title=f"{len(high_ent_sos)} high-entropy native library(ies) detected",
                    description="ELF sections with Shannon entropy >= 7.2 strongly indicate packed, encrypted, or obfuscated native code (common in commercial packers/VMP).",
                    evidence=", ".join(high_ent_sos[:6]),
                    remediation="Inspect with dynamic memory dump (`unpack dump -e memory`) or native reverse engineering.",
                )
            )

        weak_elf = [
            n.name for n in result.native_libs
            if n.is_elf and (not n.is_pie or not n.has_nx or n.relro == "none")
        ]
        if weak_elf:
            findings.append(
                SecurityFinding(
                    rule_id="APK-NATIVE-002",
                    severity="low",
                    category="native",
                    title=f"{len(weak_elf)} native library(ies) missing standard ELF mitigations",
                    description="One or more ELF shared libraries lack PIE, NX stack, or RELRO hardening.",
                    evidence=", ".join(weak_elf[:6]),
                    remediation="Compile native libraries with `-fPIE -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack`.",
                )
            )

        nop_total = sum(d.nop_methods for d in result.dex_files)
        if nop_total > 0:
            findings.append(
                SecurityFinding(
                    rule_id="APK-DEX-001",
                    severity="info",
                    category="packing",
                    title=f"{nop_total} NOP-filled method(s) in APK DEX",
                    description="Methods whose bytecode is zeroed (NOP-only) at rest indicate function-extraction packing.",
                    evidence=f"nop_methods={nop_total}",
                    remediation="Use `unpack dump --deep` or `unpack rescan` to recover decrypted CodeItems at runtime.",
                )
            )

        result.findings = findings

        manifest_sec_score = min(
            100,
            sum(INSPECT_SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings),
        )
        result.manifest_security_score = manifest_sec_score

        packer_name: str | None = None
        prot_level = "none"
        packer_complexity = 0
        has_nat_obf = False
        anomaly_cnt = 0

        if scan_result is not None:
            if isinstance(scan_result, dict):
                raw_pname = scan_result.get("packer_name")
                conf = float(scan_result.get("confidence") or 0.0)
                if raw_pname and conf >= 0.10:
                    packer_name = str(raw_pname)
                    prot_level = str(scan_result.get("protection_level") or "unknown")
                nat_obfs = scan_result.get("native_obfuscators") or []
                anoms = scan_result.get("heuristic_anomalies") or []
                has_nat_obf = bool(nat_obfs)
                anomaly_cnt = len(anoms)
                raw_pcs = scan_result.get("packer_complexity_score")
                raw_rscore = int(scan_result.get("risk_score") or 0)
                if isinstance(raw_pcs, (int, float)) and raw_pcs > 0:
                    packer_complexity = int(raw_pcs) if (packer_name or has_nat_obf or anomaly_cnt) else 0
                elif packer_name or has_nat_obf or anomaly_cnt:
                    packer_complexity = raw_rscore if raw_rscore > 10 else 0
                if not result.frameworks and scan_result.get("detected_frameworks"):
                    result.frameworks = list(scan_result["detected_frameworks"])
            else:
                raw_pname = getattr(scan_result, "packer_name", None)
                conf = float(getattr(scan_result, "confidence", 0.0) or 0.0)
                if raw_pname and conf >= 0.10:
                    packer_name = str(raw_pname)
                    prot_obj = getattr(scan_result, "protection_level", None)
                    prot_level = str(getattr(prot_obj, "value", prot_obj or "unknown"))
                nat_obfs = getattr(scan_result, "native_obfuscators", None) or []
                anoms = getattr(scan_result, "heuristic_anomalies", None) or []
                has_nat_obf = bool(nat_obfs)
                anomaly_cnt = len(anoms)
                raw_rscore = int(getattr(scan_result, "risk_score", 0) or 0)
                raw_pcs = int(getattr(scan_result, "packer_complexity_score", 0) or 0)
                if packer_name or has_nat_obf or anomaly_cnt:
                    packer_complexity = raw_pcs or (raw_rscore if raw_rscore > 10 else 0)
                if not result.frameworks and getattr(scan_result, "detected_frameworks", None):
                    result.frameworks = list(scan_result.detected_frameworks)

        result.packer_name = packer_name
        result.protection_level = prot_level
        result.packer_complexity_score = packer_complexity
        result.risk_score = compute_unified_risk_score(
            manifest_sec_score,
            packer_complexity_score=packer_complexity,
            packer_name=packer_name,
            protection_level=prot_level,
            has_native_obfuscators=has_nat_obf,
            anomaly_count=anomaly_cnt,
        )
        result.risk_grade = score_to_risk_grade(result.risk_score)
