"""Post-unpack & static reverse-engineering analysis commands: ``vmp``, ``xref``, ``ioc``, ``disasm``."""

from __future__ import annotations

import json
import tempfile
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

import typer

from unpack import __version__
from unpack.cli import common
from unpack.cli.format import (
    C_DIM,
    C_OK,
    g_check,
    g_dash,
    print_disasm_result,
    print_inspect_dex,
    print_ioc_summary,
    print_vmp_summary,
    print_xref_summary,
    render_next_steps,
    safe,
)
from unpack.i18n import t

_SEVERITY_RANK: dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}


def _ioc_severity_for(category: str, value: str) -> str:
    """Assign semantic security severity to an IOC string match."""
    cat = category.lower()
    if cat in ("secret", "credential", "api_key", "private_key", "jwt"):
        return "critical"
    if cat in ("anti_analysis", "exec", "dynamic_loading", "c2"):
        return "high"
    if cat in ("crypto", "weak_crypto"):
        return "high" if "ecb" in value.lower() else "medium"
    if cat == "url":
        return "high" if value.strip().lower().startswith("http://") else "medium"
    if cat == "ip":
        return "medium"
    if cat == "domain":
        return "low"
    return "info"


def _render_ioc_sarif(report: dict[str, Any]) -> str:
    """Render IOC intelligence hits as valid SARIF 2.1.0 for GitHub Code Scanning / CI."""
    rules_seen: dict[str, int] = {}
    rules: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []
    sev_to_level = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    sev_to_score = {
        "critical": "9.0",
        "high": "7.5",
        "medium": "5.0",
        "low": "3.0",
        "info": "1.0",
    }

    for item in report.get("items") or []:
        cat = str(item.get("category") or "ioc")
        sev = str(item.get("severity") or "info")
        rule_id = f"UNPACK-IOC-{cat.upper()}"
        if rule_id not in rules_seen:
            rules_seen[rule_id] = len(rules)
            rules.append(
                {
                    "id": rule_id,
                    "name": f"Ioc{cat.title().replace('_', '')}",
                    "shortDescription": {"text": f"DEX string indicator ({cat})"},
                    "properties": {"security-severity": sev_to_score.get(sev, "5.0")},
                }
            )
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": rules_seen[rule_id],
                "level": sev_to_level.get(sev, "note"),
                "message": {
                    "text": f"[{sev.upper()}] {cat} indicator in {item.get('dex_file')} (string#{item.get('string_idx')}): {item.get('value')}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": str(item.get("dex_file") or report.get("target") or "classes.dex")}
                        }
                    }
                ],
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "UNPACK IOC Scanner",
                        "version": __version__,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _render_ioc_markdown(report: dict[str, Any], *, lang: str) -> str:
    """Render IOC intelligence hits as clean Markdown."""
    title = t("fmt.title.ioc_card", lang)
    lines = [
        f"# {title} {g_dash()} `{report.get('target', '')}`",
        "",
        f"- **{t('fmt.ioc.dex_scanned', lang)}**: {report.get('dex_count', 0)}",
        f"- **{t('fmt.ioc.strings_scanned', lang)}**: {report.get('total_strings_scanned', 0):,}",
        f"- **{t('fmt.ioc.total_hits', lang)}**: {report.get('total_iocs', 0):,}",
        "",
    ]
    items = report.get("items") or []
    if not items:
        lines.append(f"_{t('fmt.ioc.none', lang)}_")
        return "\n".join(lines) + "\n"

    lines.extend(
        [
            f"| {t('fmt.col.sev', lang)} | {t('fmt.col.category', lang)} | {t('fmt.col.source_dex', lang)} | {t('fmt.col.string_id', lang)} | {t('fmt.col.ioc_value', lang)} |",
            "| --- | --- | --- | ---: | --- |",
        ]
    )
    for it in items:
        val = str(it.get("value") or "").replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {str(it.get('severity', '')).upper()} | `{it.get('category', '')}` | `{it.get('dex_file', '')}` | #{it.get('string_idx', 0)} | `{val[:160]}` |"
        )
    return "\n".join(lines) + "\n"


def vmp(
    dex_dir: Annotated[Path, typer.Argument(help="APK file, single DEX file, or directory of DEX files")],
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save VMP report as JSON (use - for stdout)"),
    ] = None,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter displayed VMP stubs by class/method/dispatcher"),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum VMP stub rows to display in table"),
    ] = 15,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json | markdown | html | sarif"),
    ] = "table",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write --format report output to file"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display/report language: en | zh | auto"),
    ] = None,
) -> None:
    """Classify methods as normal / NOP / VMP-stub across DEX or APK targets."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "markdown", "md", "html", "sarif"):
        common.fail_error(
            f"Unsupported format: {fmt}",
            hint="Use --format table | json | markdown | html | sarif",
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    report_fmt = fmt_l in ("markdown", "md", "html", "sarif")
    plain_stderr = report_fmt and (out is None or str(out) == "-")
    pipe_mode = json_stdout or plain_stderr

    try:
        dex_stream = common.iter_dex_blobs(
            dex_dir,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )
        est_count = max(1, common.count_dex_blobs(dex_dir))
        from unpack.analysis.vmp import VmpDetector

        detector = VmpDetector()
        all_vmp_methods: list[dict[str, Any]] = []
        all_call_graph: list[dict[str, Any]] = []
        per_dex: list[dict[str, Any]] = []
        total = normal = nop = vmp_total = 0

        with common.spinner(t("cli.spinner.vmp", eff, count=est_count), enabled=not pipe_mode):
            for dex_name, blob in dex_stream:
                report = detector.analyze_dex(blob)
                total += report.total_methods
                normal += report.normal_count
                nop += report.nop_count
                vmp_total += report.vmp_count
                all_vmp_methods.extend({**m, "dex_file": dex_name} for m in report.vmp_methods)
                all_call_graph.extend({**c, "dex_file": dex_name} for c in report.call_graph)
                per_dex.append(
                    {
                        "file": dex_name,
                        "normal": report.normal_count,
                        "nop": report.nop_count,
                        "vmp": report.vmp_count,
                    }
                )
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=dex_dir,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    # Exact 6-key JSON contract preserved!
    data = {
        "total_methods": total,
        "normal_count": normal,
        "nop_count": nop,
        "vmp_count": vmp_total,
        "vmp_methods": all_vmp_methods,
        "call_graph": all_call_graph,
    }

    if pipe_mode:
        if report_fmt:
            from unpack.core.reporter import Reporter, ReportGenerator

            audit = Reporter().build_audit_report(dex_dir, vmp=data, lang=eff)
            print(ReportGenerator.render(audit, fmt_l, lang=eff))
        else:
            print(json.dumps(data, indent=2, ensure_ascii=False))
        return

    shown_stubs = all_vmp_methods
    if search:
        q = search.strip().lower()
        shown_stubs = [
            m
            for m in all_vmp_methods
            if q in str(m.get("class_name") or m.get("class") or "").lower()
            or q in str(m.get("method_name") or m.get("method") or "").lower()
            or q in str(m.get("target") or "").lower()
        ]

    if report_fmt and out is not None:
        from unpack.core.reporter import Reporter, ReportGenerator

        audit = Reporter().build_audit_report(dex_dir, vmp=data, lang=eff)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportGenerator.render(audit, fmt_l, lang=eff), encoding="utf-8")
        common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
    else:
        print_vmp_summary(
            common.console,
            per_dex,
            {"total_methods": total, "normal_count": normal, "nop_count": nop, "vmp_count": vmp_total},
            vmp_methods=shown_stubs,
            limit=max(1, limit),
            lang=eff,
        )

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
    elif fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")

    if not common.is_quiet() and not report_fmt:
        lf = " --lang zh" if eff == "zh" else ""
        steps: list[tuple[str, str]] = []
        if shown_stubs:
            first = shown_stubs[0]
            cls_s = first.get("class_name") or first.get("class") or ""
            meth_s = first.get("method_name") or first.get("method") or ""
            if cls_s and meth_s:
                steps.append((f"unpack disasm {dex_dir} '{cls_s}::{meth_s}'{lf}", t("cli.next.vmp_disasm", eff)))
            steps.append((f"unpack ai analyze {dex_dir} -m vmp{lf}", t("cli.next.vmp_ai", eff)))
        steps.append((f"unpack xref {dex_dir}{lf}", t("cli.next.ioc_xref", eff)))
        render_next_steps(common.console, steps, lang=eff)


def xref(
    dex_dir: Annotated[Path, typer.Argument(help="APK file, single DEX file, or directory of DEX files")],
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save xref report as JSON (use - for stdout)"),
    ] = None,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Search reflection sites, string literals & method calls"),
    ] = None,
    sensitive: Annotated[
        bool,
        typer.Option("--sensitive", help="Highlight crypto, network, exec & dynamic-loading API call sites"),
    ] = False,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum rows per XRef table"),
    ] = 30,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json | markdown | html | sarif"),
    ] = "table",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write --format report output to file"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display/report language: en | zh | auto"),
    ] = None,
) -> None:
    """Build a cross-reference index: strings, method calls, fields, reflection."""
    from unpack.analysis.xref import XrefBuilder

    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "markdown", "md", "html", "sarif"):
        common.fail_error(
            f"Unsupported format: {fmt}",
            hint="Use --format table | json | markdown | html | sarif",
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    report_fmt = fmt_l in ("markdown", "md", "html", "sarif")
    plain_stderr = report_fmt and (out is None or str(out) == "-")
    pipe_mode = json_stdout or plain_stderr

    dex_file_count = 0
    try:
        dex_stream = common.iter_dex_blobs(
            dex_dir,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )
        est_count = max(1, common.count_dex_blobs(dex_dir))
        builder = XrefBuilder()
        with common.spinner(t("cli.spinner.xref", eff, count=est_count), enabled=not pipe_mode):
            reports = []
            if hasattr(builder, "build"):
                for _, blob in dex_stream:
                    dex_file_count += 1
                    reports.append(builder.build(blob))
            else:
                with tempfile.TemporaryDirectory() as td:
                    for idx, (fname, blob) in enumerate(dex_stream):
                        dex_file_count += 1
                        tp = Path(td) / f"{idx}_{Path(fname).name}"
                        tp.write_bytes(blob)
                        reports.append(builder.build_file(tp))
                        tp.unlink(missing_ok=True)
            merged = XrefBuilder.merge(reports)
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=dex_dir,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    if pipe_mode:
        if report_fmt:
            from unpack.core.reporter import Reporter, ReportGenerator

            audit = Reporter().build_audit_report(dex_dir, xref=merged, lang=eff)
            print(ReportGenerator.render(audit, fmt_l, lang=eff))
        else:
            print(json.dumps(merged.to_dict(), indent=2, ensure_ascii=False))
        return

    if report_fmt and out is not None:
        from unpack.core.reporter import Reporter, ReportGenerator

        audit = Reporter().build_audit_report(dex_dir, xref=merged, lang=eff)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportGenerator.render(audit, fmt_l, lang=eff), encoding="utf-8")
        common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
    else:
        print_xref_summary(
            common.console,
            merged,
            file_count=dex_file_count,
            search=search,
            show_sensitive=sensitive,
            limit=max(1, limit),
            lang=eff,
        )

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(merged.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
    elif fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(merged.to_dict(), indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")

    if not common.is_quiet() and not report_fmt:
        lf = " --lang zh" if eff == "zh" else ""
        render_next_steps(
            common.console,
            [
                (f"unpack ioc {dex_dir}{lf}", t("cli.next.xref_ioc", eff)),
                (f"unpack report {dex_dir} --xref -F html -o audit.html{lf}", t("cli.next.commercial_report", eff)),
            ],
            lang=eff,
        )


def ioc(
    target: Annotated[Path, typer.Argument(help="APK file, single DEX file, or directory of DEX files")],
    category: Annotated[
        str | None,
        typer.Option(
            "--category",
            "-c",
            help="Filter by category (comma-separated): secret, url, ip, anti_analysis, plain",
        ),
    ] = None,
    severity: Annotated[
        str | None,
        typer.Option(
            "--severity",
            "-S",
            help="Minimum or comma-separated severity: critical | high | medium | low | info",
        ),
    ] = None,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter indicator values by case-insensitive substring"),
    ] = None,
    include_plain: Annotated[
        bool,
        typer.Option("--include-plain", help="Include plain string literals in addition to classified IOCs"),
    ] = False,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum IOC hits to return"),
    ] = 100,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save IOC report as JSON (use - for stdout)"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json | sarif | markdown"),
    ] = "table",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write formatted IOC report to file"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display/report language: en | zh | auto"),
    ] = None,
) -> None:
    """Extract & classify high-signal IOCs (secrets, C2 URLs, IPs, anti-analysis indicators)."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "sarif", "markdown", "md"):
        common.fail_error(
            t("err.unsupported_format", eff, fmt=fmt),
            hint=t("err.valid_formats", eff, valid="table | json | sarif | markdown"),
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    report_fmt = fmt_l in ("sarif", "markdown", "md")
    plain_stderr = report_fmt and (out is None or str(out) == "-")
    pipe_mode = json_stdout or plain_stderr

    wanted_cats: set[str] | None = None
    if category:
        wanted_cats = {c.strip().lower() for c in category.split(",") if c.strip()}
        if "all" in wanted_cats:
            wanted_cats = None

    wanted_sevs: set[str] | None = None
    if severity:
        parts = [s.strip().lower() for s in severity.split(",") if s.strip()]
        invalid_s = [s for s in parts if s not in _SEVERITY_RANK]
        if invalid_s:
            common.fail_error(
                t("err.invalid_severity", eff, sev=", ".join(invalid_s)),
                json_stdout=json_stdout,
                plain_stderr=plain_stderr,
                hint=t("err.valid_severities", eff, valid="critical, high, medium, low, info"),
                error_code="INVALID_SEVERITY",
            )
        if len(parts) == 1:
            min_rank = _SEVERITY_RANK[parts[0]]
            wanted_sevs = {k for k, r in _SEVERITY_RANK.items() if r >= min_rank}
        else:
            wanted_sevs = set(parts)

    dex_count = 0
    try:
        dex_stream = common.iter_dex_blobs(
            target,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )
        est_count = max(1, common.count_dex_blobs(target))
        from unpack.analysis import ioc as _ioc_mod
        from unpack.repair.dex_parser import DexFile

        classify_fn = getattr(_ioc_mod, "classify_ioc", None)
        categorize_fn = _ioc_mod.categorize_string
        want_plain = include_plain or (wanted_cats is not None and "plain" in wanted_cats)

        q = (search or "").strip().lower()
        total_strings = 0
        all_hits: list[dict[str, Any]] = []
        by_sev: Counter[str] = Counter()
        by_cat: Counter[str] = Counter()
        seen_dedup: set[tuple[str, str]] = set()
        first_parse_err: Exception | None = None
        parsed_any_dex = False

        import struct as _struct

        fast_iter_fn = getattr(DexFile, "iter_strings_from_bytes", None)
        with common.spinner(t("cli.spinner.ioc", eff, count=est_count), enabled=not pipe_mode):
            for dex_name, blob in dex_stream:
                dex_count += 1
                string_iter: Any = None
                str_count = 0
                if callable(fast_iter_fn) and len(blob) >= 0x70 and blob[:4] == b"dex\n":
                    endian_tag = _struct.unpack_from("<I", blob, 40)[0]
                    if endian_tag in (0x12345678, 0x78563412):
                        fmt_c = ">" if endian_tag == 0x78563412 else "<"
                        s_sz, s_off = _struct.unpack_from(f"{fmt_c}2I", blob, 56)
                        if s_sz == 0 or (s_off >= 0x70 and s_off + s_sz * 4 <= len(blob)):
                            parsed_any_dex = True
                            str_count = min(s_sz, 200_000)
                            string_iter = fast_iter_fn(blob, limit=200_000) if s_sz > 0 else ()

                if string_iter is None:
                    try:
                        dex = DexFile.parse(blob)
                    except Exception as parse_exc:
                        if first_parse_err is None:
                            first_parse_err = parse_exc
                        continue
                    parsed_any_dex = True
                    str_count = min(dex.header.string_ids_size, 200_000)
                    string_iter = (
                        dex.iter_strings(limit=200_000)
                        if hasattr(dex, "iter_strings")
                        else ((i, dex.get_string(i)) for i in range(str_count))
                    )

                total_strings += str_count
                for idx, val in string_iter:
                    if not val:
                        continue
                    subcat = ""
                    conf = 0.8
                    display_val = val
                    if callable(classify_fn):
                        finding = classify_fn(val)
                        if finding is not None:
                            cat = str(getattr(finding, "extended_category", None) or finding.category)
                            display_val = str(
                                getattr(finding, "matched_value", None)
                                or getattr(finding, "value", None)
                                or val
                            )
                            sev = str(getattr(finding, "severity", None) or _ioc_severity_for(cat, display_val))
                            subcat = str(getattr(finding, "subcategory", "") or "")
                            conf = float(getattr(finding, "confidence", 0.9))
                        else:
                            if not want_plain:
                                continue
                            cat = "plain"
                            sev = "info"
                    else:
                        cat = categorize_fn(val)
                        if cat == "plain" and not want_plain:
                            continue
                        sev = _ioc_severity_for(cat, val)

                    if cat == "plain" and not want_plain:
                        continue
                    if wanted_cats is not None and cat.lower() not in wanted_cats and (
                        not subcat or subcat.lower() not in wanted_cats
                    ):
                        continue
                    if q and q not in display_val.lower() and q not in val.lower():
                        continue
                    if wanted_sevs is not None and sev not in wanted_sevs:
                        continue
                    clean_val = display_val.strip()[:512]
                    if not clean_val:
                        continue
                    dedup_key = (cat, clean_val)
                    if dedup_key in seen_dedup:
                        continue
                    seen_dedup.add(dedup_key)
                    by_sev[sev] += 1
                    by_cat[cat] += 1
                    hit_item: dict[str, Any] = {
                        "dex_file": dex_name,
                        "string_idx": idx,
                        "category": cat,
                        "severity": sev,
                        "value": clean_val,
                    }
                    if subcat:
                        hit_item["subcategory"] = subcat
                    hit_item["confidence"] = round(conf, 2)
                    all_hits.append(hit_item)
        if not parsed_any_dex and first_parse_err is not None:
            raise first_parse_err
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=target,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    all_hits.sort(key=lambda item: (-_SEVERITY_RANK.get(item["severity"], 0), item["category"], item["string_idx"]))
    bounded_hits = all_hits[: max(1, limit)]

    report_payload: dict[str, Any] = {
        "target": target.name,
        "dex_count": dex_count,
        "total_strings_scanned": total_strings,
        "total_iocs": len(all_hits),
        "by_severity": {s: by_sev.get(s, 0) for s in ("critical", "high", "medium", "low", "info")},
        "by_category": dict(sorted(by_cat.items())),
        "items": bounded_hits,
    }
    json_payload = json.dumps(report_payload, indent=2, ensure_ascii=False)

    if json_stdout:
        print(json_payload)
        return

    if report_fmt:
        rendered = (
            _render_ioc_sarif(report_payload)
            if fmt_l == "sarif"
            else _render_ioc_markdown(report_payload, lang=eff)
        )
        if out is not None and str(out) != "-":
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
        else:
            print(rendered, end="" if rendered.endswith("\n") else "\n")
        return

    if fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json_payload, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        return

    print_ioc_summary(common.console, report_payload, lang=eff)
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json_payload, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")

    if not common.is_quiet():
        lf = " --lang zh" if eff == "zh" else ""
        steps: list[tuple[str, str]] = [
            (f"unpack xref {target} --sensitive{lf}", t("cli.next.ioc_xref", eff)),
            (f"unpack ioc {target} -F sarif -o ioc.sarif{lf}", t("cli.next.ioc_sarif", eff)),
        ]
        render_next_steps(common.console, steps, lang=eff)


def _format_smali_text(dis: dict[str, Any]) -> str:
    """Format disassembly dict into clean copy-pasteable smali text."""
    flags = " ".join(dis.get("access_flags") or [])
    header = f".method {flags} {dis.get('method_name', '')}{dis.get('signature', '')}".strip()
    lines = [
        f"# class: {dis.get('class_name', '')} ({dis.get('dex_file', 'classes.dex')})",
        header,
        f"    .registers {int(dis.get('registers_size') or 0)}",
    ]
    for ins in dis.get("instructions") or []:
        off = f"{int(ins.get('offset') or 0):04x}"
        mnem = str(ins.get("mnemonic") or "")
        ops = str(ins.get("operands") or "")
        body = f"{mnem} {ops}".strip()
        lines.append(f"    {off}: {body}")
    lines.append(".end method\n")
    return "\n".join(lines)


def disasm(
    target: Annotated[Path, typer.Argument(help="APK file, single DEX file, or directory of DEX files")],
    method_arg: Annotated[
        str | None,
        typer.Argument(
            help="Target method (`ClassName::methodName` or `Lcom/pkg/Cls;->method`), optional if --method/--class used",
        ),
    ] = None,
    method: Annotated[
        str | None,
        typer.Option("--method", "-m", help="Target method (`ClassName::methodName` or `Lcom/pkg/Cls;->method`)"),
    ] = None,
    cls_name_opt: Annotated[
        str | None,
        typer.Option("--class", "-c", help="List all methods and health badges of a class"),
    ] = None,
    max_insns: Annotated[
        int,
        typer.Option("--max-insns", "-n", help="Maximum Dalvik instructions to decode"),
    ] = 200,
    raw_hex: Annotated[
        bool,
        typer.Option("--raw-hex/--no-raw-hex", help="Display raw bytecode hex bytes column"),
    ] = True,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter instructions by mnemonic or operand substring"),
    ] = None,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save disassembly as JSON (use - for stdout)"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json | smali"),
    ] = "table",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write formatted disassembly output to file"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Disassemble a Dalvik method (or list class methods) across APK or DEX targets."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "smali"):
        common.fail_error(
            f"Unsupported format: {fmt}",
            hint="Use --format table | json | smali",
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    smali_stdout = fmt_l == "smali" and (out is None or str(out) == "-")
    pipe_mode = json_stdout or smali_stdout

    effective_spec = method or method_arg
    if not effective_spec and not cls_name_opt:
        common.fail_error(
            t("err.method_format", eff, spec=""),
            json_stdout=json_stdout,
            plain_stderr=smali_stdout,
            hint=t("err.method_format_hint", eff),
            error_code="INVALID_METHOD_SPEC",
        )

    parsed_spec: tuple[str, str] | None = None
    if effective_spec:
        parsed_spec = common.parse_method_spec(effective_spec)
        if parsed_spec is None:
            # Convenience: if user passed just a class name without ::/-> and no --class, treat as --class!
            if cls_name_opt is None and (
                "." in effective_spec
                or (effective_spec.startswith("L") and effective_spec.endswith(";"))
            ):
                cls_name_opt = effective_spec
            else:
                common.fail_error(
                    t("err.method_format", eff, spec=effective_spec),
                    json_stdout=json_stdout,
                    plain_stderr=smali_stdout,
                    hint=t("err.method_format_hint", eff),
                    error_code="INVALID_METHOD_SPEC",
                )

    try:
        dex_stream = common.iter_dex_blobs(
            target,
            json_stdout=json_stdout,
            plain_stderr=smali_stdout,
        )
        from unpack.analysis.dex_inspector import DexInspector

        # Mode A: --class listing
        if parsed_spec is None and cls_name_opt:
            found_detail: dict[str, Any] | None = None
            found_overview: dict[str, Any] | None = None
            first_err: Exception | None = None
            parsed_any = False
            for dex_name, blob in dex_stream:
                try:
                    insp = DexInspector.from_bytes(blob, name=dex_name)
                except Exception as parse_exc:
                    if first_err is None:
                        first_err = parse_exc
                    continue
                parsed_any = True
                cd = insp.inspect_class(cls_name_opt)
                if cd is not None:
                    found_detail = cd.to_dict()
                    found_detail["dex_file"] = dex_name
                    found_overview = insp.summary().to_dict()
                    break
            if not parsed_any and first_err is not None:
                raise first_err
            if found_detail is None:
                q_hint = cls_name_opt.rsplit(".", 1)[-1].rstrip(";")
                common.fail_error(
                    t("err.class_not_found", eff, cls=cls_name_opt, target=target.name),
                    json_stdout=json_stdout,
                    plain_stderr=smali_stdout,
                    hint=t("err.class_not_found_hint", eff, target=target, query=q_hint),
                    code=common.EXIT_NOT_FOUND,
                    error_code="CLASS_NOT_FOUND",
                )
            payload_str = json.dumps(found_detail, indent=2, ensure_ascii=False)
            if json_stdout:
                print(payload_str)
                return
            if fmt_l == "json" and out is not None:
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(payload_str, encoding="utf-8")
                common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
                return
            print_inspect_dex(
                common.console,
                found_overview or {},
                class_detail=found_detail,
                lang=eff,
            )
            if output_json:
                output_json.parent.mkdir(parents=True, exist_ok=True)
                output_json.write_text(payload_str, encoding="utf-8")
                common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
            return

        # Mode B: Method disassembly
        assert parsed_spec is not None
        cls_target, meth_target = parsed_spec
        disasm_dict: dict[str, Any] | None = None
        available_methods: list[str] = []
        eff_max = 5000 if max_insns <= 0 else max_insns
        first_err_m: Exception | None = None
        parsed_any_m = False

        with common.spinner(
            t("cli.spinner.disasm", eff, method=f"{cls_target}::{meth_target}", name=target.name),
            enabled=not pipe_mode,
        ):
            for dex_name, blob in dex_stream:
                try:
                    insp = DexInspector.from_bytes(blob, name=dex_name)
                except Exception as parse_exc:
                    if first_err_m is None:
                        first_err_m = parse_exc
                    continue
                parsed_any_m = True
                md = insp.disassemble_method(cls_target, meth_target, max_insns=eff_max)
                if md is not None:
                    disasm_dict = md.to_dict()
                    disasm_dict["dex_file"] = dex_name
                    break
                cd = insp.inspect_class(cls_target)
                if cd is not None and not available_methods:
                    available_methods = [m.name for m in cd.methods[:12]]
        if not parsed_any_m and first_err_m is not None:
            raise first_err_m
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=target,
            json_stdout=json_stdout,
            plain_stderr=smali_stdout,
        )

    if disasm_dict is None:
        if available_methods:
            avail_str = ", ".join(available_methods)
            common.fail_error(
                t("err.method_not_found_with_list", eff, method=meth_target, cls=cls_target, available=avail_str),
                json_stdout=json_stdout,
                plain_stderr=smali_stdout,
                hint=f"unpack disasm {target} '{cls_target}::{available_methods[0]}'",
                code=common.EXIT_NOT_FOUND,
                error_code="METHOD_NOT_FOUND",
            )
        q_hint = cls_target.rsplit(".", 1)[-1].rsplit("/", 1)[-1].rstrip(";")
        common.fail_error(
            t("ai.method.not_found", eff, method=f"{cls_target}::{meth_target}", target=target.name),
            json_stdout=json_stdout,
            plain_stderr=smali_stdout,
            hint=t("err.class_not_found_hint", eff, target=target, query=q_hint),
            code=common.EXIT_NOT_FOUND,
            error_code="METHOD_NOT_FOUND",
        )

    if search:
        q = search.strip().lower()
        disasm_dict["instructions"] = [
            ins
            for ins in (disasm_dict.get("instructions") or [])
            if q in str(ins.get("mnemonic") or "").lower()
            or q in str(ins.get("operands") or "").lower()
            or q in str(ins.get("resolved_ref") or "").lower()
        ]

    payload = json.dumps(disasm_dict, indent=2, ensure_ascii=False)
    if json_stdout:
        print(payload)
        return

    if fmt_l == "smali":
        smali_txt = _format_smali_text(disasm_dict)
        if out is not None and str(out) != "-":
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(smali_txt, encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        else:
            print(smali_txt, end="")
        return

    if fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        return

    print_disasm_result(
        common.console,
        disasm_dict,
        show_hex=raw_hex,
        show_card=True,
        max_rows=eff_max,
        lang=eff,
    )
    for dest in (output_json, out):
        if dest is not None and str(dest) != "-":
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest == out and fmt_l == "table":
                dest.write_text(_format_smali_text(disasm_dict), encoding="utf-8")
            else:
                dest.write_text(payload, encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=dest))}[/]")

    if not common.is_quiet():
        lf = " --lang zh" if eff == "zh" else ""
        spec_clean = f"{disasm_dict.get('class_name')}::{disasm_dict.get('method_name')}"
        render_next_steps(
            common.console,
            [
                (
                    f"unpack ai analyze {target} -m method --method '{spec_clean}'{lf}",
                    t("cli.next.disasm_ai", eff),
                ),
                (f"unpack xref {target} -s '{disasm_dict.get('method_name')}'{lf}", t("cli.next.ioc_xref", eff)),
            ],
            lang=eff,
        )
