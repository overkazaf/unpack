"""DEX repair, verification, export, repack, and reassemble commands."""

from __future__ import annotations

import json
import zipfile
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

import typer

from unpack.cli import common
from unpack.cli.format import (
    C_DIM,
    C_OK,
    C_WARN,
    g_check,
    print_repair_summary,
    print_verify_summary,
    render_error,
    render_kv_card,
    render_next_steps,
    render_table,
    safe,
)
from unpack.i18n import t
from unpack.logging_config import get_logger

logger = get_logger(__name__)


def repair(
    dex: Annotated[Path, typer.Argument(help="DEX file or directory of DEX files")],
    in_place: Annotated[
        bool,
        typer.Option("--in-place", "-i", help="Overwrite original instead of creating *_repaired.dex"),
    ] = False,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save results as JSON (use - for stdout)"),
    ] = None,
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
    """Repair dumped DEX files.

    Fixes: header fields, Adler32 checksum, SHA-1 signature, map_list
    validation, CodeItem alignment. Detects NOP-only methods.
    """
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "markdown", "md", "html", "sarif"):
        common.fail_error(
            t("err.unsupported_format", eff, fmt=fmt),
            hint=t("err.valid_formats", eff, valid="table | json | markdown | html | sarif"),
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    report_fmt = fmt_l in ("markdown", "md", "html", "sarif")
    plain_stderr = report_fmt and (out is None or str(out) == "-")
    pipe_mode = json_stdout or plain_stderr

    if not dex.exists():
        common.fail_missing("Path", dex, json_stdout=json_stdout, plain_stderr=plain_stderr)

    paths = common.discover_dex_paths(dex)
    if not paths:
        common.fail_error(
            t("cli.no_dex_found", eff),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            error_code="NO_DEX_FOUND",
        )

    from unpack.repair.dex_repair import DexRepairPipeline

    pipeline = DexRepairPipeline()
    has_diff = hasattr(pipeline, "repair_with_diff")

    def _run_one(p: Path) -> dict[str, Any]:
        if has_diff:
            diff = pipeline.repair_with_diff(p, in_place=in_place)
            r = diff.repair
            return {
                "file": p.name,
                "success": r.success,
                "actions": r.actions,
                "nop_methods": r.nop_method_count,
                "output": str(r.output_path) if r.output_path else None,
                "health_delta": getattr(diff, "health_delta", None),
                "resolved_issues": getattr(diff, "resolved_issues", []),
            }
        r = pipeline.repair(p, in_place=in_place)
        return {
            "file": p.name,
            "success": r.success,
            "actions": r.actions,
            "nop_methods": r.nop_method_count,
            "output": str(r.output_path) if r.output_path else None,
        }

    try:
        if pipe_mode:
            repair_results = [_run_one(p) for p in paths]
            if report_fmt:
                from unpack.core.reporter import Reporter, ReportGenerator

                audit = Reporter().build_audit_report(dex, repair_results=repair_results, lang=eff)
                print(ReportGenerator.render(audit, fmt_l, lang=eff))
            else:
                print(json.dumps(repair_results, indent=2, ensure_ascii=False))
            return

        repair_results = []
        for p in paths:
            with common.spinner(t("cli.spinner.repair", eff, name=p.name), show_time=False):
                repair_results.append(_run_one(p))
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=dex,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    if report_fmt and out is not None:
        from unpack.core.reporter import Reporter, ReportGenerator

        audit = Reporter().build_audit_report(dex, repair_results=repair_results, lang=eff)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportGenerator.render(audit, fmt_l, lang=eff), encoding="utf-8")
        common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
    else:
        print_repair_summary(common.console, repair_results, lang=eff)
        ok = sum(1 for r in repair_results if r["success"])
        common.console.print(f"  [{C_OK}]{safe(t('cli.repair.count_summary', eff, ok=ok, total=len(paths)))}[/]")

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(repair_results, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
    elif fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(repair_results, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")

    if not common.is_quiet() and not report_fmt:
        lf = " --lang zh" if eff == "zh" else ""
        render_next_steps(
            common.console,
            [
                (f"unpack verify {dex}{lf}", t("cli.next.verify_repaired", eff)),
                (f"unpack report {dex} -F html -o audit.html{lf}", t("cli.next.commercial_report", eff)),
            ],
            lang=eff,
        )


def verify(
    path: Annotated[Path, typer.Argument(help="DEX file or directory of DEX files")],
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Exit with code 1 when any DEX fails verification"),
    ] = False,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save results as JSON (use - for stdout)"),
    ] = None,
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
    """Check DEX integrity and quality metrics.

    Validates magic, checksum, SHA-1, file size, section bounds.
    Reports NOP-only methods from function extraction packers.
    """
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "markdown", "md", "html", "sarif"):
        common.fail_error(
            t("err.unsupported_format", eff, fmt=fmt),
            hint=t("err.valid_formats", eff, valid="table | json | markdown | html | sarif"),
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    report_fmt = fmt_l in ("markdown", "md", "html", "sarif")
    plain_stderr = report_fmt and (out is None or str(out) == "-")
    pipe_mode = json_stdout or plain_stderr

    if not path.exists():
        common.fail_missing("Path", path, json_stdout=json_stdout, plain_stderr=plain_stderr)

    paths = common.discover_dex_paths(path)
    if not paths:
        common.fail_error(
            t("cli.no_dex_found", eff),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            error_code="NO_DEX_FOUND",
        )

    from unpack.repair.verifier import DexVerifier

    verifier = DexVerifier()

    def _as_dict(name: str, result: Any) -> dict[str, Any]:
        return {"file": name, "valid": result.valid, "issues": result.issues, "stats": result.stats}

    try:
        if pipe_mode:
            all_results = [_as_dict(p.name, verifier.verify(p)) for p in paths]
            if report_fmt:
                from unpack.core.reporter import Reporter, ReportGenerator

                audit = Reporter().build_audit_report(path, verify_results=all_results, lang=eff)
                print(ReportGenerator.render(audit, fmt_l, lang=eff))
            else:
                print(json.dumps(all_results, indent=2, ensure_ascii=False))
            if strict and any(not r["valid"] for r in all_results):
                raise typer.Exit(common.EXIT_ERROR)
            return

        all_results: list[dict[str, Any]] = []
        for p in paths:
            with common.spinner(t("cli.spinner.verify", eff, name=p.name), show_time=False):
                result = verifier.verify(p)
            all_results.append(_as_dict(p.name, result))
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=path,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    if report_fmt and out is not None:
        from unpack.core.reporter import Reporter, ReportGenerator

        audit = Reporter().build_audit_report(path, verify_results=all_results, lang=eff)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportGenerator.render(audit, fmt_l, lang=eff), encoding="utf-8")
        common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
    else:
        print_verify_summary(common.console, all_results, lang=eff)

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(all_results, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
    elif fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(all_results, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")

    failed = [r for r in all_results if not r["valid"]]
    if not common.is_quiet() and not report_fmt:
        lf = " --lang zh" if eff == "zh" else ""
        if failed:
            render_next_steps(
                common.console,
                [(f"unpack repair {path}{lf}", t("cli.next.repair_failing", eff, count=len(failed)))],
                lang=eff,
            )
        else:
            render_next_steps(
                common.console,
                [
                    (f"unpack vmp {path}{lf}", t("cli.next.verify_vmp", eff)),
                    (f"unpack ioc {path}{lf}", t("cli.next.inspect_ioc", eff)),
                    (f"unpack report {path} -F html -o audit.html{lf}", t("cli.next.commercial_report", eff)),
                ],
                lang=eff,
            )

    if strict and failed:
        raise typer.Exit(common.EXIT_ERROR)


def export(
    dex_dir: Annotated[Path, typer.Argument(help="DEX file or directory containing dumped DEX files")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Output directory")] = Path("./fart_export"),
    format: Annotated[str, typer.Option("--format", "-f", help="Export format: fart")] = "fart",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save export summary as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Export dumped DEX files in alternative formats (e.g., FART bin/txt)."""
    eff = common.apply_lang(lang)
    json_stdout = output_json is not None and str(output_json) == "-"

    if format != "fart":
        common.fail_error(
            t("err.unsupported_format", eff, fmt=format),
            json_stdout=json_stdout,
            hint=t("err.valid_formats", eff, valid="fart"),
            error_code="INVALID_FORMAT",
        )

    if not dex_dir.exists():
        common.fail_missing("Directory", dex_dir, json_stdout=json_stdout)

    dex_files = (
        sorted(dex_dir.glob("*.dex"), key=lambda p: common.dex_natural_sort_key(p.name))
        if dex_dir.is_dir()
        else [dex_dir]
    )
    if not dex_files:
        common.fail_error(
            t("cli.no_dex_in_dir", eff, path=dex_dir),
            json_stdout=json_stdout,
            error_code="NO_DEX_FOUND",
        )

    from unpack.export.fart import FartExporter

    exporter = FartExporter()
    total_methods = 0
    exported_files: list[dict[str, Any]] = []

    try:
        with common.spinner(
            t("cli.spinner.export", eff, count=len(dex_files), fmt=format.upper()),
            enabled=not json_stdout,
        ):
            for dex_path in dex_files:
                result = exporter.export(dex_path, output)
                total_methods += result.method_count
                exported_files.append(
                    {
                        "dex": dex_path.name,
                        "methods": result.method_count,
                        "bin": str(result.bin_path),
                    }
                )
    except Exception as exc:
        common.handle_cli_exception(exc, target=dex_dir, json_stdout=json_stdout)

    payload = {
        "format": format,
        "output_dir": str(output),
        "total_methods": total_methods,
        "files": exported_files,
    }
    if json_stdout:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    rows = [
        [safe(f["dex"]), f"{f['methods']:,}", f"[path]{safe(Path(f['bin']).name)}[/]"]
        for f in exported_files
    ]
    render_table(
        common.console,
        [
            (t("fmt.col.dex_file", eff), {}),
            (t("cli.export.col.methods", eff), {"justify": "right"}),
            (t("fmt.col.output", eff), {}),
        ],
        rows,
        title=t("cli.export.title", eff),
    )
    common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.export.done', eff, total=total_methods, output=output))}")

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


def repack(
    apk: Annotated[Path, typer.Argument(help="Original APK file")],
    dex_dir: Annotated[Path, typer.Argument(help="Directory with dumped/repaired DEX files")],
    output: Annotated[Path, typer.Option("--output", "-o", help="Output directory")] = Path("./repacked"),
    fmt: Annotated[str, typer.Option("--format", "-F", help="Output format: table | json")] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save result as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Repack dumped DEX into an analyzable APK."""
    eff = common.apply_lang(lang)
    pipe_mode = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")

    if not apk.exists():
        common.fail_missing("APK", apk, json_stdout=pipe_mode)
    if not dex_dir.exists():
        common.fail_missing("DEX directory", dex_dir, json_stdout=pipe_mode)
    if not zipfile.is_zipfile(apk):
        common.fail_error(
            t("err.corrupt_apk", eff, path=apk),
            json_stdout=pipe_mode,
            hint=t("err.corrupt_apk_hint", eff, path=apk),
            error_code="INVALID_APK",
        )

    from unpack.repack.repacker import Repacker

    try:
        repacker = Repacker()
        with common.spinner(t("cli.spinner.repack", eff, name=apk.name), enabled=not pipe_mode):
            result = repacker.repack(apk, dex_dir, output)
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=pipe_mode)

    if not result.success:
        if pipe_mode:
            print(
                json.dumps(
                    {"success": False, "error": result.error, "code": "REPACK_FAILED"},
                    indent=2,
                    ensure_ascii=False,
                )
            )
            raise typer.Exit(common.EXIT_ERROR)
        render_error(common.console, t("cli.repack.failed", eff), detail=result.error, lang=eff)
        raise typer.Exit(common.EXIT_ERROR)

    payload = {
        "success": result.success,
        "output": str(result.output_path),
        "dex_count": result.dex_count,
        "resources": result.resources_preserved,
    }

    if pipe_mode:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    render_kv_card(
        common.console,
        t("cli.repack.complete", eff),
        [
            (
                t("fmt.col.summary", eff),
                safe(t("cli.repack.summary", eff, dex_count=result.dex_count, resources=result.resources_preserved)),
            ),
            (t("fmt.col.output", eff), f"[path]{safe(result.output_path)}[/]"),
        ],
        border_style=C_OK,
        title_style=f"bold {C_OK}",
    )

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")

    if not common.is_quiet():
        render_next_steps(
            common.console,
            [(f"jadx-gui {result.output_path}", t("cli.next.open_jadx", eff))],
            lang=eff,
        )


def reassemble(
    apk: Annotated[Path, typer.Argument(help="Original APK file")],
    dex_dir: Annotated[Path, typer.Argument(help="Directory with dumped DEX files")],
    fmt: Annotated[str, typer.Option("--format", "-F", help="Output format: table | json")] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save class mapping summary as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Map dumped DEX classes back to original APK DEX numbering."""
    from unpack.repair.reassemble import ClassMapper, DexClassLister

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")

    if not apk.exists():
        common.fail_missing("APK", apk, json_stdout=json_stdout)
    if not dex_dir.exists():
        common.fail_missing("Path", dex_dir, json_stdout=json_stdout)
    if not zipfile.is_zipfile(apk):
        common.fail_error(
            t("err.corrupt_apk", eff, path=apk),
            json_stdout=json_stdout,
            hint=t("err.corrupt_apk_hint", eff, path=apk),
            error_code="INVALID_APK",
        )

    lister = DexClassLister()
    mapper = ClassMapper()

    try:
        with common.spinner(t("cli.spinner.inspect_apk", eff, name=apk.name), enabled=not json_stdout):
            original = lister.list_from_apk(apk)
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout)

    if not original:
        common.fail_error(
            t("cli.reassemble.no_apk_dex", eff),
            json_stdout=json_stdout,
            error_code="NO_DEX_FOUND",
        )

    dex_paths = common.discover_dex_paths(dex_dir)
    if not dex_paths:
        common.fail_error(
            t("cli.no_dex_in_dir", eff, path=dex_dir),
            json_stdout=json_stdout,
            error_code="NO_DEX_FOUND",
        )

    dumped: dict[str, list[str]] = {}
    with common.spinner(t("cli.spinner.reassemble", eff, count=len(dex_paths)), enabled=not json_stdout):
        for p in dex_paths:
            try:
                dumped[p.name] = lister.list_from_file(p)
            except Exception as exc:
                logger.debug("Failed to list classes from %s: %s", p, exc)
                dumped[p.name] = []

    mapping = mapper.map_classes(original, dumped)
    classes_mapped = sum(1 for v in mapping.values() if v is not None)
    classes_unmapped = len(mapping) - classes_mapped
    distribution = Counter(v for v in mapping.values() if v is not None)

    sorted_orig_keys = sorted(original.keys(), key=common.dex_natural_sort_key)
    payload = {
        "classes_mapped": classes_mapped,
        "classes_unmapped": classes_unmapped,
        "distribution": {k: distribution.get(k, 0) for k in sorted_orig_keys},
    }
    if json_stdout:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    rows = [[safe(dex_name), f"{distribution.get(dex_name, 0):,}"] for dex_name in sorted_orig_keys]
    unmapped_count = distribution.get("(unmapped)", 0)
    if unmapped_count:
        rows.append([f"[{C_WARN}](unmapped)[/]", f"[{C_WARN}]{unmapped_count:,}[/]"])
    render_table(
        common.console,
        [
            (t("cli.reassemble.col.orig", eff), {}),
            (t("cli.reassemble.col.mapped", eff), {"justify": "right"}),
        ],
        rows,
        title=t("cli.reassemble.title", eff),
    )
    common.console.print(
        f"  [{C_OK}]{safe(t('cli.reassemble.summary', eff, mapped=classes_mapped, unmapped=classes_unmapped))}[/]"
    )

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
