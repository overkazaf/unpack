"""Core analysis, DEX browsing, verification, repair, and VMP/Xref/IOC services."""

from __future__ import annotations

import inspect as _py_inspect
import shutil
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from unpack.cli.common import CONFIDENCE_HIDE_THRESHOLD, dex_natural_sort_key

_IOC_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def scan_apk_rich(apk_path: Path) -> dict[str, Any]:
    from unpack.core.scanner import PackerScanner

    res = PackerScanner().scan(apk_path, verbose=True)
    d = res.to_detailed_dict()
    if isinstance(d.get("all_dex_info"), list):
        d["all_dex_info"] = sorted(
            d["all_dex_info"],
            key=lambda entry: dex_natural_sort_key(str(entry.get("name") or "")),
        )
    # Match CLI gate_low_confidence (<10%) so sub-threshold single-cert hits do not false-positive in Studio
    if d.get("packer_name") and float(d.get("confidence") or 0.0) < CONFIDENCE_HIDE_THRESHOLD:
        obfs = list(d.get("native_obfuscators") or [])
        fws = list(d.get("detected_frameworks") or [])
        d["packer_name"] = None
        d["packer_version"] = None
        d["protection_level"] = "none"
        d["confidence"] = 0.0
        d["confidence_tier"] = "none"
        d["matched_signatures"] = []
        d["recommended_engine"] = "memory"
        d["recommended_flags"] = ["-e", "memory"] if obfs else []
        d["anti_frida_risk"] = "medium" if obfs else "low"
        d["risk_score"] = 45 if obfs else 10
        d["details"] = "No high-confidence packer detected"
        if fws:
            d["strategy_reason"] = (
                f"No commercial packer detected ({', '.join(fws)} application); "
                "proceed with framework-aware static analysis or JADX decompilation."
            )
        else:
            d["strategy_reason"] = (
                "No commercial packer detected; static inspection or JADX decompilation can proceed directly."
            )
    return d


def inspect_apk_rich(apk_path: Path, scan_result: Any = None) -> dict[str, Any]:
    from unpack.core.inspector import ApkInspector

    inspector = ApkInspector()
    kwargs: dict[str, Any] = {"deep_elf": True, "include_dex_metrics": True}
    if scan_result is not None and "scan_result" in _py_inspect.signature(inspector.inspect).parameters:
        kwargs["scan_result"] = scan_result
    d = inspector.inspect(apk_path, **kwargs).to_dict()
    if isinstance(d.get("dex_files"), list):
        d["dex_files"] = sorted(
            d["dex_files"],
            key=lambda entry: dex_natural_sort_key(str(entry.get("name") or "")),
        )
    return d


def run_doctor_rich(check_devices: bool = True) -> dict[str, Any]:
    from unpack.core.doctor import run_doctor

    return run_doctor(check_devices=check_devices).to_dict()


def verify_dex_rich(dex_path: Path) -> dict[str, Any]:
    from unpack.repair.verifier import DexVerifier

    data = DexVerifier().verify(dex_path).to_dict()
    data.setdefault("file", dex_path.name)
    return data


def repair_dex_with_diff(dex_path: Path, out_dir: Path) -> tuple[dict[str, Any], Path | None]:
    """Copy DEX to ``out_dir`` and run ``DexRepairPipeline.repair_with_diff``."""
    from unpack.repair.dex_repair import DexRepairPipeline

    work_copy = out_dir / dex_path.name
    shutil.copy2(dex_path, work_copy)
    diff = DexRepairPipeline().repair_with_diff(work_copy, in_place=True)
    data = diff.to_dict()
    data.setdefault("file", dex_path.name)
    out_path = Path(diff.repair.output_path) if getattr(diff.repair, "output_path", None) else work_copy
    return data, out_path


def analyze_vmp_dex_bytes(dex_bytes: bytes, dex_name: str) -> dict[str, Any]:
    from unpack.analysis.vmp import VmpDetector

    data = VmpDetector().analyze_dex(dex_bytes).to_detailed_dict()
    data["dex"] = dex_name
    return data


def aggregate_vmp_analysis(
    dex_items: Iterable[tuple[str, bytes]],
    *,
    total_dex: int,
) -> dict[str, Any]:
    """Deduplicated VMP aggregator shared by the REST API and offline pipeline."""
    total_methods = normal_count = nop_count = vmp_count = 0
    all_vmp_methods: list[dict[str, Any]] = []
    all_call_graph: list[dict[str, Any]] = []
    dispatcher_counts: dict[str, int] = {}
    class_counts: dict[str, int] = {}
    per_dex: list[dict[str, Any]] = []

    for dname, raw in dex_items:
        try:
            rep = analyze_vmp_dex_bytes(raw, dname)
        except Exception:
            continue
        total_methods += rep["total_methods"]
        normal_count += rep["normal_count"]
        nop_count += rep["nop_count"]
        vmp_count += rep["vmp_count"]
        per_dex.append(
            {
                "dex": dname,
                "total_methods": rep["total_methods"],
                "normal_count": rep["normal_count"],
                "nop_count": rep["nop_count"],
                "vmp_count": rep["vmp_count"],
                "vmp_ratio": rep.get("vmp_ratio", 0.0),
            }
        )
        method_target_hits = 0
        for m in rep.get("vmp_methods", []):
            cls = m.get("class_name") or m.get("class") or "unknown"
            meth = m.get("method_name") or m.get("method") or ""
            if len(all_vmp_methods) < 300:
                all_vmp_methods.append(
                    {**m, "class": cls, "class_name": cls, "method": meth, "method_name": meth, "dex": dname}
                )
            class_counts[cls] = class_counts.get(cls, 0) + 1
            if m.get("target"):
                tgt = m["target"]
                dispatcher_counts[tgt] = dispatcher_counts.get(tgt, 0) + 1
                method_target_hits += 1
        for edge in rep.get("call_graph", []):
            if len(all_call_graph) < 300:
                all_call_graph.append({**edge, "dex": dname})
            if method_target_hits == 0:
                tgt = edge.get("target") or edge.get("callee") or "unknown"
                dispatcher_counts[tgt] = dispatcher_counts.get(tgt, 0) + 1

    vmp_ratio = round(vmp_count / max(1, total_methods), 4)
    risk_score = min(100, int(round(vmp_ratio * 250 + (20 if vmp_count > 0 else 0))))
    verdict = "heavy_vmp" if vmp_ratio >= 0.15 else "partial_vmp" if vmp_count > 0 else "clean"

    return {
        "dex_analyzed": len(per_dex),
        "total_dex": total_dex,
        "total_methods": total_methods,
        "normal_count": normal_count,
        "nop_count": nop_count,
        "vmp_count": vmp_count,
        "vmp_ratio": vmp_ratio,
        "risk_score": risk_score,
        "verdict": verdict,
        "vmp_methods": all_vmp_methods,
        "call_graph": all_call_graph,
        "dispatchers": [
            {"target": k, "call_count": v}
            for k, v in sorted(dispatcher_counts.items(), key=lambda x: -x[1])[:30]
        ],
        "class_density": [
            {"class": k, "vmp_methods": v}
            for k, v in sorted(class_counts.items(), key=lambda x: -x[1])[:30]
        ],
        "per_dex": per_dex,
    }


def analyze_xref_dex_bytes(dex_bytes: bytes, limit: int = 100) -> dict[str, Any]:
    from unpack.analysis.xref import XrefBuilder

    return XrefBuilder().build(dex_bytes).summary(limit=limit)


_ALL_EXTENDED_IOC_CATEGORIES: tuple[str, ...] = (
    "secret",
    "url",
    "anti_analysis",
    "ip",
    "weak_crypto",
    "dynamic_loading",
    "domain",
)


def aggregate_ioc_items(
    dex_browsers: Iterable[tuple[str, DexBrowserSession | bytes]],
    *,
    query: str = "",
    category: str = "",
    limit: int = 200,
) -> dict[str, Any]:
    """Scan DEX string pools via single-pass ``classify_ioc`` in ``O(1-DEX)`` streaming memory."""
    from unpack.analysis.ioc import classify_ioc
    from unpack.repair.dex_parser import DexFile

    target_cats = (
        frozenset((category,))
        if category in _ALL_EXTENDED_IOC_CATEGORIES
        else frozenset(_ALL_EXTENDED_IOC_CATEGORIES)
    )
    q_low = query.strip().lower()
    counts = dict.fromkeys(_ALL_EXTENDED_IOC_CATEGORIES, 0)
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    matched_items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    first_invalid: InvalidDexError | None = None
    parsed_any = False

    def _record_finding(dex_name: str, str_idx: int, raw_val: str) -> None:
        finding = classify_ioc(raw_val)
        if finding is None:
            return
        ext_cat = str(finding.extended_category or finding.category)
        if ext_cat not in target_cats:
            return
        clean_val = str(
            getattr(finding, "matched_value", None)
            or getattr(finding, "value", None)
            or raw_val
        ).strip()[:512]
        if not clean_val:
            return
        if q_low and q_low not in clean_val.lower() and q_low not in raw_val.lower():
            return
        dedup_key = (ext_cat, clean_val)
        if dedup_key in seen:
            return
        seen.add(dedup_key)
        counts[ext_cat] = counts.get(ext_cat, 0) + 1
        sev = str(finding.severity or "medium").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1
        matched_items.append(
            {
                "dex": dex_name,
                "index": str_idx,
                "category": ext_cat,
                "base_category": finding.category or ext_cat,
                "subcategory": finding.subcategory or "",
                "severity": sev,
                "confidence": round(float(finding.confidence), 2),
                "value": clean_val,
                "length": len(clean_val),
            }
        )

    import struct as _struct

    fast_iter_fn = getattr(DexFile, "iter_strings_from_bytes", None)
    for dex_name, source in dex_browsers:
        if isinstance(source, (bytes, bytearray, memoryview)):
            raw_bytes = bytes(source)
            try:
                validate_parseable_dex_bytes(raw_bytes, name=dex_name)
            except InvalidDexError as exc:
                if first_invalid is None:
                    first_invalid = exc
                continue

            string_iter: Any = None
            if callable(fast_iter_fn) and len(raw_bytes) >= 0x70 and raw_bytes[:4] == b"dex\n":
                endian_tag = _struct.unpack_from("<I", raw_bytes, 40)[0]
                fmt_c = ">" if endian_tag == 0x78563412 else "<"
                s_sz, s_off = _struct.unpack_from(f"{fmt_c}2I", raw_bytes, 56)
                if s_sz == 0 or (s_off >= 0x70 and s_off + s_sz * 4 <= len(raw_bytes)):
                    parsed_any = True
                    string_iter = fast_iter_fn(raw_bytes, limit=200_000) if s_sz > 0 else ()

            if string_iter is None:
                try:
                    dex = DexFile.parse(raw_bytes)
                except Exception as exc:
                    if first_invalid is None:
                        first_invalid = InvalidDexError(
                            f"DEX '{dex_name}' is encrypted, truncated, or structurally malformed: {exc}"
                        )
                    continue
                parsed_any = True
                str_count = min(dex.header.string_ids_size, 200_000)
                string_iter = (
                    dex.iter_strings(limit=200_000)
                    if hasattr(dex, "iter_strings")
                    else ((i, dex.get_string(i)) for i in range(str_count))
                )

            for idx, val in string_iter:
                if val:
                    _record_finding(dex_name, idx, val)
        else:
            parsed_any = True
            dex_obj = getattr(getattr(source, "_inspector", None), "_dex", None)
            if dex_obj is not None and hasattr(dex_obj, "iter_strings"):
                for idx, val in dex_obj.iter_strings(limit=200_000):
                    if val:
                        _record_finding(dex_name, idx, val)
            elif dex_obj is not None and hasattr(dex_obj, "get_string"):
                str_count = min(dex_obj.header.string_ids_size, 200_000)
                for idx in range(str_count):
                    val = dex_obj.get_string(idx)
                    if val:
                        _record_finding(dex_name, idx, val)
            else:
                for cat in target_cats:
                    for h in source.search_strings(query=query, category=cat, limit=limit):
                        val = str(h.get("value") or "")
                        _record_finding(dex_name, int(h.get("index", 0)), val)

    if not parsed_any and first_invalid is not None:
        raise first_invalid

    matched_items.sort(
        key=lambda item: (-_IOC_SEVERITY_RANK.get(item["severity"], 0), item["category"], item["index"])
    )
    return {
        "total": sum(counts.values()),
        "counts": counts,
        "severity_counts": severity_counts,
        "items": matched_items[: max(1, limit)],
    }


class InvalidDexError(ValueError):
    """Raised when a DEX binary is encrypted, truncated, or structurally malformed."""


def validate_parseable_dex_bytes(dex_bytes: bytes, name: str = "classes.dex") -> None:
    """Ensure ``dex_bytes`` has a non-truncated, structurally sane DEX/CDEX header before parsing."""
    import struct

    if len(dex_bytes) < 0x40 or dex_bytes[:4] not in (b"dex\n", b"cdex"):
        raise InvalidDexError(
            f"DEX '{name}' does not have a valid DEX/CDEX header (encrypted or truncated)"
        )
    if dex_bytes[:4] == b"dex\n":
        if len(dex_bytes) < 0x70:
            raise InvalidDexError(f"DEX '{name}' is truncated ({len(dex_bytes)} < 112 bytes)")
        endian_tag = struct.unpack_from("<I", dex_bytes, 40)[0]
        if endian_tag not in (0x12345678, 0x78563412):
            raise InvalidDexError(
                f"DEX '{name}' has invalid endian_tag 0x{endian_tag:08x} (encrypted or corrupted header)"
            )


class DexBrowserSession:
    """Thin UI-normalized facade over ``unpack.analysis.dex_inspector.DexInspector``."""

    def __init__(self, dex_bytes: bytes, name: str):
        from unpack.analysis.dex_inspector import DexInspector

        validate_parseable_dex_bytes(dex_bytes, name=name)
        self.name = name
        try:
            self._inspector = DexInspector.from_bytes(dex_bytes, name=name)
        except Exception as exc:
            raise InvalidDexError(
                f"DEX '{name}' is encrypted, truncated, or structurally malformed: {exc}"
            ) from exc

    def summary(self) -> dict[str, Any]:
        return self._inspector.summary().to_dict()

    def list_classes(
        self, query: str = "", package: str = "", health: str = "", offset: int = 0, limit: int = 100
    ) -> dict[str, Any]:
        health_map = {"ok": "normal", "vmp": "vmp_stub", "nop": "nop", "empty": "empty"}
        mapped_health = health_map.get(health.strip().lower(), health.strip().lower())
        page = self._inspector.list_classes(
            query=query, package=package, health=mapped_health, offset=offset, limit=limit
        ).to_dict()
        norm_classes = []
        for c in page.get("items", []):
            raw_h = c.get("health", "normal")
            ui_h = "ok" if raw_h == "normal" else ("vmp" if raw_h == "vmp_stub" else raw_h)
            desc = c.get("descriptor") or c.get("name", "")
            norm_classes.append(
                {
                    **c,
                    "name": desc,
                    "descriptor": desc,
                    "nop_methods": c.get("nop_count", c.get("nop_methods", 0)),
                    "vmp_methods": c.get("vmp_count", c.get("vmp_methods", 0)),
                    "health": ui_h,
                }
            )
        page["classes"] = norm_classes
        page["packages"] = [p.to_dict() for p in self._inspector.package_tree()[:80]]
        return page

    def inspect_class(self, class_name: str) -> dict[str, Any] | None:
        res = self._inspector.inspect_class(class_name)
        if res is None:
            return None
        d = res.to_dict()
        desc = d.get("descriptor") or d.get("name", class_name)
        d["name"] = desc
        d["descriptor"] = desc
        d["methods"] = [
            {
                **m,
                "kind": m.get("kind") or ("direct" if m.get("is_direct") else "virtual"),
                "health": "ok" if m.get("health", "normal") == "normal" else m.get("health"),
            }
            for m in d.get("methods", [])
        ]
        d["fields"] = [
            {**f, "kind": f.get("kind") or ("static" if f.get("is_static") else "instance")}
            for f in d.get("fields", [])
        ]
        return d

    def disassemble_method(
        self,
        class_name: str,
        method_name: str,
        method_idx: int | None = None,
        max_insns: int = 500,
    ) -> dict[str, Any] | None:
        res = self._inspector.disassemble_method(
            class_name, method_name, method_idx=method_idx, max_insns=max_insns
        )
        if res is None:
            return None
        d = res.to_dict()
        cls_info = self._inspector.inspect_class(class_name)
        if cls_info is not None:
            d["class_descriptor"] = cls_info.descriptor
        else:
            d["class_descriptor"] = (
                class_name if class_name.startswith("L") and class_name.endswith(";") else f"L{class_name.replace('.', '/')};"
            )
        if "code_off" not in d:
            code_off = 0
            if cls_info is not None:
                for m in cls_info.methods:
                    if m.method_idx == d.get("method_idx") or (
                        method_idx is None and m.name == d.get("method_name")
                    ):
                        code_off = m.code_off
                        break
            d["code_off"] = code_off
        norm_insns = []
        for ins in d.get("instructions", []):
            raw_hex = ins.get("raw_hex") or ins.get("hex") or ""
            spaced_hex = (
                " ".join(raw_hex[i : i + 2] for i in range(0, len(raw_hex), 2))
                if raw_hex and " " not in raw_hex
                else raw_hex
            )
            off_hex = ins.get("offset_hex")
            off_str = (
                f"0x{off_hex}"
                if off_hex is not None
                else (ins["offset"] if isinstance(ins.get("offset"), str) else f"0x{int(ins.get('offset', 0)):04x}")
            )
            operand = ins.get("operands") or ins.get("operand") or ins.get("resolved_ref") or ""
            norm_insns.append(
                {
                    **ins,
                    "offset": off_str,
                    "offset_int": ins.get("offset", 0) if isinstance(ins.get("offset"), int) else 0,
                    "hex": spaced_hex,
                    "operand": operand,
                    "ref_kind": ins.get("ref_kind") or "",
                }
            )
        d["instructions"] = norm_insns
        return d

    def search_strings(self, query: str = "", limit: int = 100, category: str = "") -> list[dict[str, Any]]:
        from unpack.analysis.ioc import classify_ioc

        out = []
        for hit in self._inspector.search_strings(query=query, category=category, limit=limit):
            h = hit.to_dict()
            val = h.get("value", "")
            idx = h.get("string_idx", h.get("index", 0))
            finding = classify_ioc(val)
            base_cat = finding.category if finding else h.get("category", "plain")
            ext_cat = finding.extended_category if finding else base_cat
            subcat = finding.subcategory if finding else h.get("subcategory", "")
            sev = finding.severity if finding else h.get("severity", "info")
            conf = round(finding.confidence, 2) if finding else 0.0
            disp_val = (
                str(getattr(finding, "matched_value", None) or getattr(finding, "value", None) or val)
                if (finding is not None and category != "plain")
                else val
            )
            out.append(
                {
                    **h,
                    "index": idx,
                    "string_idx": idx,
                    "value": disp_val,
                    "length": len(disp_val),
                    "category": ext_cat,
                    "base_category": base_cat,
                    "extended_category": ext_cat,
                    "subcategory": subcat,
                    "severity": sev,
                    "confidence": conf,
                }
            )
        return out
