"""Cross-reference index for DEX files.

Walks every method body in a DEX file with :class:`DalvikDecoder` in full
256-opcode ISA + variable-payload mode (preventing desynchronization across
multi-word immediates and ``packed-switch``/``sparse-switch``/``array-data``
tables) and builds a static cross-reference index for string literals, method
calls, field accesses, type references, and reflection / dynamic code loading
call sites.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from unpack.analysis.disasm import DalvikDecoder, Instruction
from unpack.analysis.ioc import classify_ioc
from unpack.logging_config import get_logger
from unpack.repair.dex_parser import DexFile

log = get_logger(__name__)

# (class_descriptor, method_name) pairs that are reflection / dynamic-loading sinks.
REFLECTION_SIGNATURES: frozenset[tuple[str, str]] = frozenset(
    {
        ("Ljava/lang/Class;", "forName"),
        ("Ljava/lang/Class;", "newInstance"),
        ("Ljava/lang/Class;", "getMethod"),
        ("Ljava/lang/Class;", "getDeclaredMethod"),
        ("Ljava/lang/Class;", "getConstructor"),
        ("Ljava/lang/Class;", "getDeclaredConstructor"),
        ("Ljava/lang/Class;", "getField"),
        ("Ljava/lang/Class;", "getDeclaredField"),
        ("Ljava/lang/reflect/Method;", "invoke"),
        ("Ljava/lang/reflect/Constructor;", "newInstance"),
        ("Ljava/lang/reflect/Field;", "get"),
        ("Ljava/lang/reflect/Field;", "set"),
        ("Ljava/lang/reflect/AccessibleObject;", "setAccessible"),
        ("Ljava/lang/invoke/MethodHandles$Lookup;", "findVirtual"),
        ("Ljava/lang/invoke/MethodHandles$Lookup;", "findStatic"),
        ("Ljava/lang/invoke/MethodHandles$Lookup;", "findSpecial"),
        ("Ljava/lang/invoke/MethodHandles$Lookup;", "findConstructor"),
        ("Ljava/lang/invoke/MethodHandle;", "invoke"),
        ("Ljava/lang/invoke/MethodHandle;", "invokeExact"),
        ("Ljava/lang/ClassLoader;", "loadClass"),
        ("Ldalvik/system/DexClassLoader;", "<init>"),
        ("Ldalvik/system/DexClassLoader;", "loadClass"),
        ("Ldalvik/system/PathClassLoader;", "<init>"),
        ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"),
        ("Ldalvik/system/DelegateLastClassLoader;", "<init>"),
        ("Ldalvik/system/BaseDexClassLoader;", "<init>"),
        ("Ldalvik/system/DexFile;", "loadDex"),
        ("Ldalvik/system/DexFile;", "loadClass"),
    }
)


@dataclass
class CallerRef:
    """A single call-site location: which method a reference was found in."""

    class_name: str
    method_name: str

    def to_dict(self) -> dict[str, str]:
        return {"class": self.class_name, "method": self.method_name}


@dataclass
class ReflectionCall:
    """A detected reflection / dynamic-class-loading call site."""

    caller: CallerRef
    target: str
    offset: int

    def to_dict(self) -> dict[str, Any]:
        return {"caller": self.caller.to_dict(), "target": self.target, "offset": self.offset}


@dataclass
class XrefReport:
    """Aggregate cross-reference index for one or more DEX files."""

    string_refs: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    method_calls: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    field_refs: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    reflection_calls: list[dict[str, Any]] = field(default_factory=list)
    type_refs: dict[str, list[dict[str, str]]] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        """Backward-compatible 4-key serialization."""
        return {
            "string_refs": self.string_refs,
            "method_calls": self.method_calls,
            "field_refs": self.field_refs,
            "reflection_calls": self.reflection_calls,
        }

    def to_detailed_dict(self) -> dict[str, Any]:
        """Extended serialization including resolved type cross-references."""
        d = self.to_dict()
        d["type_refs"] = self.type_refs
        return d

    def summary(self, limit: int = 100) -> dict[str, Any]:
        """Bounded, noise-filtered summary suitable for Web UI and CLI tables."""
        sensitive_categories: dict[str, tuple[str, ...]] = {
            "crypto": (
                "Ljavax/crypto/",
                "Ljava/security/MessageDigest;",
                "Ljava/security/Cipher;",
                "Ljava/security/Signature;",
                "Ljava/security/KeyStore;",
            ),
            "network": (
                "Ljava/net/URL;",
                "Ljava/net/HttpURLConnection;",
                "Ljava/net/Socket;",
                "Lokhttp3/",
                "Lretrofit2/",
                "Ljavax/net/ssl/",
                "Landroid/webkit/WebView;->loadUrl",
            ),
            "exec": (
                "Ljava/lang/Runtime;->exec",
                "Ljava/lang/ProcessBuilder;",
            ),
            "dynamic_load": (
                "Ldalvik/system/DexClassLoader;",
                "Ldalvik/system/InMemoryDexClassLoader;",
                "Ldalvik/system/DelegateLastClassLoader;",
                "Ldalvik/system/PathClassLoader;",
                "Ldalvik/system/DexFile;",
                "Ljava/lang/System;->load",
                "Ljava/lang/Runtime;->load",
            ),
        }

        sensitive_apis: dict[str, list[dict[str, Any]]] = {k: [] for k in sensitive_categories}
        for target, callers in self.method_calls.items():
            for cat, prefixes in sensitive_categories.items():
                if any(p in target for p in prefixes):
                    if len(sensitive_apis[cat]) < limit:
                        sensitive_apis[cat].append(
                            {
                                "target": target,
                                "caller_count": len(callers),
                                "callers": callers[:10],
                            }
                        )
                    break

        urls: list[dict[str, Any]] = []
        ips: list[dict[str, Any]] = []
        anti_analysis: list[dict[str, Any]] = []
        secrets: list[dict[str, Any]] = []
        weak_crypto: list[dict[str, Any]] = []
        domains: list[dict[str, Any]] = []

        for s, callers in self.string_refs.items():
            finding = classify_ioc(s)
            if finding is None:
                continue
            entry = {
                "value": s[:256],
                "subcategory": finding.subcategory,
                "severity": finding.severity,
                "caller_count": len(callers),
                "callers": callers[:5],
            }
            ext = finding.extended_category
            if ext == "url" and len(urls) < limit:
                urls.append(entry)
            elif ext == "anti_analysis" and len(anti_analysis) < limit:
                anti_analysis.append(entry)
            elif ext == "ip" and len(ips) < limit:
                ips.append(entry)
            elif ext == "secret" and len(secrets) < limit:
                secrets.append(entry)
            elif ext == "weak_crypto" and len(weak_crypto) < limit:
                weak_crypto.append(entry)
            elif ext == "domain" and len(domains) < limit:
                domains.append(entry)

        top_strings = [
            {"value": k[:256], "caller_count": len(v)}
            for k, v in sorted(self.string_refs.items(), key=lambda kv: -len(kv[1]))[:limit]
        ]
        top_callees = [
            {"target": k, "caller_count": len(v)}
            for k, v in sorted(self.method_calls.items(), key=lambda kv: -len(kv[1]))[:limit]
        ]

        return {
            "counts": {
                "strings": len(self.string_refs),
                "method_calls": len(self.method_calls),
                "field_refs": len(self.field_refs),
                "type_refs": len(self.type_refs),
                "reflection_calls": len(self.reflection_calls),
            },
            "reflection_calls": self.reflection_calls[:limit],
            "sensitive_apis": sensitive_apis,
            "iocs": {
                "urls": urls,
                "ips": ips,
                "anti_analysis": anti_analysis,
                "secrets": secrets,
                "weak_crypto": weak_crypto,
                "domains": domains,
            },
            "top_strings": top_strings,
            "top_callees": top_callees,
        }


class XrefBuilder:
    """Builds a cross-reference index across one or more DEX files."""

    def __init__(self) -> None:
        # Full 256-opcode ISA prevents desynchronization on multi-word immediates and switch tables
        self._decoder = DalvikDecoder(full_isa=True)

    def build_dex(self, dex: DexFile) -> XrefReport:
        """Build a cross-reference report for an already-parsed DexFile."""
        report = XrefReport()

        for cdef in dex.class_defs:
            if not cdef.class_data:
                continue
            class_name = dex.get_type_name(cdef.class_idx) or f"class#{cdef.class_idx}"
            methods = list(cdef.class_data.direct_methods) + list(cdef.class_data.virtual_methods)
            for method in methods:
                code_item = method.code_item
                if code_item is None:
                    continue

                method_name = dex.get_method_name(method.method_idx) or ""
                caller = CallerRef(class_name=class_name, method_name=method_name)

                instructions = self._decoder.decode(code_item.insns, code_item.insns_size)
                self._index_instructions(instructions, dex, caller, report)

        return report

    def _index_instructions(
        self,
        instructions: list[Instruction],
        dex: DexFile,
        caller: CallerRef,
        report: XrefReport,
    ) -> None:
        caller_dict = caller.to_dict()
        for insn in instructions:
            if insn.string_idx is not None:
                value = dex.get_string(insn.string_idx)
                if value is not None:
                    report.string_refs.setdefault(value, []).append(caller_dict)

            if insn.type_idx is not None:
                type_name = dex.get_type_name(insn.type_idx)
                if type_name is not None:
                    report.type_refs.setdefault(type_name, []).append(caller_dict)

            if insn.method_idx is not None:
                target_cls, target_name = dex.get_method_full(insn.method_idx)
                target_full = f"{target_cls or ''}->{target_name or ''}"
                report.method_calls.setdefault(target_full, []).append(caller_dict)

                if target_cls and target_name and (target_cls, target_name) in REFLECTION_SIGNATURES:
                    report.reflection_calls.append(
                        ReflectionCall(
                            caller=caller, target=target_full, offset=insn.offset
                        ).to_dict()
                    )

            if insn.field_idx is not None:
                field_cls, field_name = dex.get_field_full(insn.field_idx)
                field_full = f"{field_cls or ''}->{field_name or ''}"
                report.field_refs.setdefault(field_full, []).append(caller_dict)

    def build(self, dex_data: bytes) -> XrefReport:
        """Build a cross-reference report from raw DEX bytes."""
        try:
            dex = DexFile.parse(dex_data)
        except Exception as exc:
            log.debug("XrefBuilder.build parse failed: %s", exc)
            return XrefReport()
        return self.build_dex(dex)

    def build_file(self, dex_path: Path) -> XrefReport:
        """Build a cross-reference report for a DEX file on disk."""
        data = dex_path.read_bytes()
        return self.build(data)

    @staticmethod
    def merge(reports: list[XrefReport]) -> XrefReport:
        """Merge multiple per-DEX reports into one combined report."""
        merged = XrefReport()
        for report in reports:
            for key, callers in report.string_refs.items():
                merged.string_refs.setdefault(key, []).extend(callers)
            for key, callers in report.method_calls.items():
                merged.method_calls.setdefault(key, []).extend(callers)
            for key, callers in report.field_refs.items():
                merged.field_refs.setdefault(key, []).extend(callers)
            for key, callers in report.type_refs.items():
                merged.type_refs.setdefault(key, []).extend(callers)
            merged.reflection_calls.extend(report.reflection_calls)
        return merged
