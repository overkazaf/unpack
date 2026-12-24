"""Recon & diagnostics commands: ``doctor``, ``inspect``, ``scan``, ``analyze``."""

from __future__ import annotations

import json
import sys
import zipfile
from collections import Counter
from pathlib import Path
from typing import Annotated, Any

import typer

from unpack.cli import common
from unpack.cli.format import (
    C_DIM,
    C_OK,
    g_check,
    print_batch_scan_summary,
    print_doctor_report,
    print_inspect_apk,
    print_inspect_dex,
    print_scan_result,
    print_verbose,
    render_next_steps,
    safe,
)
from unpack.core.errors import ApkValidationError
from unpack.i18n import t


def doctor(
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save diagnostics as JSON (use - for stdout)"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write diagnostics report to file"),
    ] = None,
    device: Annotated[
        str | None,
        typer.Option("--device", "-d", help="Check a specific ADB device serial"),
    ] = None,
    no_devices: Annotated[
        bool,
        typer.Option("--no-devices", help="Skip ADB device probing"),
    ] = False,
    strict: Annotated[
        bool,
        typer.Option("--strict", help="Exit with code 1 when any environment check fails"),
    ] = False,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Check Python dependencies, RE tools, connected devices, and engine readiness."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json"):
        common.fail_error(
            f"Unsupported format: {fmt}",
            hint="Use --format table | json",
            error_code="INVALID_FORMAT",
        )
    pipe_json = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )

    try:
        with common.spinner(t("cli.spinner.doctor", eff), enabled=not pipe_json):
            report = common.run_doctor_dict(check_devices=not no_devices, device_serial=device)
    except Exception as exc:
        common.handle_cli_exception(exc, json_stdout=pipe_json)

    payload = json.dumps(report, indent=2, ensure_ascii=False)
    checks = report.get("checks") or []
    has_failure = str(report.get("overall_status") or "").lower() == "fail" or any(
        str(c.get("status") or "").lower() == "fail" for c in checks
    )

    if pipe_json:
        print(payload)
        if strict and has_failure:
            raise typer.Exit(common.EXIT_ERROR)
        return

    if fmt_l == "json" and out is not None:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        if strict and has_failure:
            raise typer.Exit(common.EXIT_ERROR)
        return

    print_doctor_report(common.console, report, lang=eff)
    for dest in (output_json, out):
        if dest is not None and str(dest) != "-":
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(payload, encoding="utf-8")
            common.console.print(f"\n  [{C_DIM}]{safe(t('cli.saved_to', eff, path=dest))}[/]")

    if not common.is_quiet():
        lf = " --lang zh" if eff == "zh" else ""
        devices = report.get("devices") or []
        steps = [
            (f"unpack guide{lf}", t("cli.next.doctor_guide", eff)),
            (f"unpack scan <app.apk> -v{lf}", t("cli.next.doctor_scan", eff)),
        ]
        if devices:
            steps.append((f"unpack dump <app.apk> --explain{lf}", t("cli.next.explain_pipeline", eff)))
        render_next_steps(common.console, steps, lang=eff)

    if strict and has_failure:
        raise typer.Exit(common.EXIT_ERROR)


def inspect(
    target: Annotated[Path, typer.Argument(help="Path to APK or DEX file")],
    packages: Annotated[
        bool,
        typer.Option("--packages", "--tree", help="Show DEX package hierarchy tree"),
    ] = False,
    classes: Annotated[bool, typer.Option("--classes", help="List classes inside DEX")] = False,
    methods: Annotated[
        str | None,
        typer.Option("--methods", "-m", help="Inspect methods of a specific class (DEX)"),
    ] = None,
    disasm: Annotated[
        str | None,
        typer.Option(
            "--disasm",
            help="Disassemble method (ClassName::methodName or Lpkg/Cls;->method)",
        ),
    ] = None,
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter listed DEX classes by substring"),
    ] = None,
    package: Annotated[
        str | None,
        typer.Option("--package", "-p", help="Filter listed DEX classes by package prefix"),
    ] = None,
    health: Annotated[
        str | None,
        typer.Option("--health", help="Filter listed DEX classes by health: normal | nop | vmp_stub | empty"),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-n", help="Maximum DEX classes to return with --classes"),
    ] = 100,
    raw_hex: Annotated[
        bool,
        typer.Option("--raw-hex/--no-raw-hex", help="Show raw bytecode hex column in --disasm"),
    ] = False,
    permissions: Annotated[
        bool,
        typer.Option("--permissions", help="Display full APK permission table"),
    ] = False,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json | markdown | html | sarif"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save inspection output as JSON (use - for stdout)"),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write formatted report output to file"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display/report language: en | zh | auto"),
    ] = None,
) -> None:
    """Deep static inspection of an APK (manifest, signing, libs) or DEX (classes, methods, disasm)."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "markdown", "md", "html", "sarif"):
        common.fail_error(
            f"Unsupported format: {fmt}",
            hint="Use --format table | json | markdown | html | sarif",
            error_code="INVALID_FORMAT",
        )
    report_fmt = fmt_l in ("markdown", "md", "html", "sarif")
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    plain_stderr = report_fmt and (out is None or str(out) == "-")

    if not target.exists():
        common.fail_missing("Target", target, json_stdout=json_stdout, plain_stderr=plain_stderr)
    if target.is_dir():
        common.fail_error(
            t("err.expected_file", eff, path=target),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=t("err.expected_file_hint", eff, path=target),
            error_code="EXPECTED_FILE",
        )

    if disasm is not None and common.parse_method_spec(disasm) is None:
        common.fail_error(
            t("err.method_format", eff, spec=disasm),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=t("err.method_format_hint", eff),
            error_code="INVALID_METHOD_SPEC",
        )

    show_classes = classes or bool(search or package or health)
    is_dex = target.suffix.lower() in (".dex", ".cdex")
    if is_dex:
        try:
            with common.spinner(
                t("cli.spinner.inspect_dex", eff, name=target.name),
                enabled=not json_stdout and not plain_stderr and fmt_l == "table",
            ):
                data = common.inspect_dex_dict(
                    target,
                    show_packages=packages,
                    show_classes=show_classes,
                    class_filter=methods,
                    query=search or "",
                    package_filter=package or "",
                    health_filter=health or "",
                    limit=max(1, limit),
                    method_target=disasm,
                )
        except Exception as exc:
            common.handle_cli_exception(
                exc,
                target=target,
                json_stdout=json_stdout,
                plain_stderr=plain_stderr,
            )

        payload = json.dumps(data, indent=2, ensure_ascii=False)
        if json_stdout:
            print(payload)
            return
        if report_fmt:
            from unpack.core.reporter import Reporter, ReportGenerator

            audit = Reporter().build_audit_report(target, lang=eff)
            rendered = ReportGenerator.render(audit, fmt_l, lang=eff)
            if out and str(out) != "-":
                out.parent.mkdir(parents=True, exist_ok=True)
                out.write_text(rendered, encoding="utf-8")
                common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
            else:
                print(rendered)
            return
        if fmt_l == "json" and out:
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(payload, encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
            return

        print_inspect_dex(
            common.console,
            data.get("overview") or {},
            packages=data.get("packages"),
            classes=data.get("classes"),
            class_detail=data.get("class_detail"),
            disasm=data.get("disasm"),
            show_hex=raw_hex,
            lang=eff,
        )
        if output_json:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            output_json.write_text(payload, encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")

        if not common.is_quiet():
            lf = " --lang zh" if eff == "zh" else ""
            dex_steps: list[tuple[str, str]] = []
            if not show_classes:
                dex_steps.append((f"unpack inspect {target} --classes{lf}", t("cli.next.inspect_classes", eff)))
            dex_steps.append((f"unpack ioc {target}{lf}", t("cli.next.inspect_ioc", eff)))
            dex_steps.append((f"unpack vmp {target}{lf}", t("cli.next.verify_vmp", eff)))
            render_next_steps(common.console, dex_steps, lang=eff)
        return

    # APK inspection
    want_apk_dex_drill = packages or show_classes or bool(methods) or bool(disasm)
    embedded_dex_views: list[dict[str, Any]] = []
    try:
        with common.spinner(
            t("cli.spinner.inspect_apk", eff, name=target.name),
            enabled=not json_stdout and not plain_stderr and fmt_l == "table",
        ):
            data = common.inspect_apk_dict(target)
            if isinstance(data.get("dex_files"), list):
                data["dex_files"] = sorted(
                    data["dex_files"],
                    key=lambda entry: common.dex_natural_sort_key(str(entry.get("name") or "")),
                )
            if want_apk_dex_drill:
                from unpack.analysis.dex_inspector import DexInspector

                parsed_m = common.parse_method_spec(disasm)
                for dex_name, blob in common.iter_dex_blobs(
                    target,
                    json_stdout=json_stdout,
                    plain_stderr=plain_stderr,
                ):
                    try:
                        insp = DexInspector.from_bytes(blob, name=dex_name)
                    except Exception:
                        continue
                    view: dict[str, Any] = {"overview": insp.summary().to_dict()}
                    if packages:
                        view["packages"] = [p.to_dict() for p in insp.package_tree()]
                    if show_classes:
                        page = insp.list_classes(
                            query=search or "",
                            package=package or "",
                            health=health or "",
                            limit=max(1, limit),
                        )
                        view["classes"] = page.to_dict().get("items") or []
                    if methods and not show_classes:
                        cd = insp.inspect_class(methods)
                        if cd:
                            view["class_detail"] = cd.to_dict()
                    if parsed_m is not None:
                        md = insp.disassemble_method(parsed_m[0], parsed_m[1])
                        if md:
                            d_dict = md.to_dict()
                            d_dict["dex_file"] = dex_name
                            view["disasm"] = d_dict
                    if any(k in view for k in ("packages", "classes", "class_detail", "disasm")):
                        embedded_dex_views.append(view)
                if embedded_dex_views:
                    data["embedded_dex_inspect"] = embedded_dex_views
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=target,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    payload = json.dumps(data, indent=2, ensure_ascii=False)
    if json_stdout:
        print(payload)
        return

    if report_fmt:
        from unpack.core.reporter import Reporter, ReportGenerator

        audit = Reporter().build_audit_report(target, inspect=data, lang=eff)
        rendered = ReportGenerator.render(audit, fmt_l, lang=eff)
        if out and str(out) != "-":
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text(rendered, encoding="utf-8")
            common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
        else:
            print(rendered)
        return

    if fmt_l == "json" and out:
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(payload, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        return

    print_inspect_apk(common.console, data, show_permissions=permissions, lang=eff)
    for view in embedded_dex_views:
        print_inspect_dex(
            common.console,
            view.get("overview") or {},
            packages=view.get("packages"),
            classes=view.get("classes"),
            class_detail=view.get("class_detail"),
            disasm=view.get("disasm"),
            show_hex=raw_hex,
            lang=eff,
        )
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(payload, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")

    if not common.is_quiet():
        lf = " --lang zh" if eff == "zh" else ""
        render_next_steps(
            common.console,
            [
                (f"unpack scan {target} -v{lf}", t("cli.next.scan_evidence", eff)),
                (f"unpack ioc {target}{lf}", t("cli.next.inspect_ioc", eff)),
                (f"unpack inspect {target} -F html -o audit.html{lf}", t("cli.next.export_html", eff)),
            ],
            lang=eff,
        )


def _run_batch_scan(
    apk_dir: Path,
    *,
    recursive: bool,
    jsonl_mode: bool,
    json_stdout: bool,
    output_json: Path | None,
    out: Path | None,
    eff: str,
) -> None:
    """Scan a directory of APKs in streaming JSONL mode or structured TUI/JSON summary mode."""
    from unpack.core.scanner import PackerScanner

    scanner = PackerScanner()
    raw_iter = apk_dir.rglob("*") if recursive else apk_dir.iterdir()
    apk_files = sorted(
        p for p in raw_iter if p.is_file() and p.suffix.lower() in common.APK_ARCHIVE_EXTS
    )

    if jsonl_mode:
        lines: list[str] = []
        for apk_file in apk_files:
            rel_name = str(apk_file.relative_to(apk_dir)) if recursive else apk_file.name
            try:
                if not zipfile.is_zipfile(apk_file):
                    raise ApkValidationError(f"Invalid APK archive: {rel_name}")
                result = scanner.scan(apk_file, verbose=False)
                d = result.to_dict()
                d["file"] = rel_name
                line = json.dumps(d, ensure_ascii=False)
            except Exception as exc:
                common.logger.debug("Batch scan failed for %s: %s", apk_file, exc)
                line = json.dumps({"file": rel_name, "error": str(exc)}, ensure_ascii=False)
            if out is not None and str(out) != "-":
                lines.append(line)
            else:
                print(line, flush=True)
        if out is not None and str(out) != "-":
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        return

    results: list[dict[str, Any]] = []
    packer_counts: Counter[str] = Counter()
    packed_count = 0
    clean_count = 0
    error_count = 0

    with common.spinner(
        t("cli.spinner.batch", eff, count=len(apk_files), name=apk_dir.name or str(apk_dir)),
        enabled=not json_stdout,
    ):
        for apk_file in apk_files:
            rel_name = str(apk_file.relative_to(apk_dir)) if recursive else apk_file.name
            try:
                if not zipfile.is_zipfile(apk_file):
                    raise ApkValidationError("Corrupted or non-ZIP APK archive")
                result = scanner.scan(apk_file, verbose=False)
                d = result.to_dict()
                d["file"] = rel_name
                results.append(d)
                if result.packer_name:
                    packed_count += 1
                    packer_counts[result.packer_name] += 1
                else:
                    clean_count += 1
            except Exception as exc:
                error_count += 1
                results.append({"file": rel_name, "error": str(exc)})

    summary_payload: dict[str, Any] = {
        "directory": str(apk_dir),
        "total": len(apk_files),
        "packed_count": packed_count,
        "clean_count": clean_count,
        "error_count": error_count,
        "top_packers": dict(packer_counts.most_common(10)),
        "results": results,
    }
    serialized = json.dumps(summary_payload, indent=2, ensure_ascii=False)
    if json_stdout:
        print(serialized)
        return

    print_batch_scan_summary(common.console, summary_payload, lang=eff)
    for dest in (output_json, out):
        if dest is not None and str(dest) != "-":
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_text(serialized, encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=dest))}[/]")


def scan(
    apk: Annotated[Path, typer.Argument(help="Path to APK file or directory (with --batch)")],
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save result as JSON (use - for stdout)"),
    ] = None,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Detailed output with SO list, DEX info, analysis hints"),
    ] = False,
    report: Annotated[
        bool,
        typer.Option("--report", "-r", help="Output plain-text report (ideal for piping to claude -p)"),
    ] = False,
    batch: Annotated[
        bool,
        typer.Option("--batch", "-b", help="Scan all APKs in directory, output JSONL"),
    ] = False,
    summary: Annotated[
        bool,
        typer.Option("--summary", "-S", help="Render rich batch triage summary table instead of raw JSONL"),
    ] = False,
    recursive: Annotated[
        bool,
        typer.Option("--recursive", "-R", help="Recursively scan subdirectories for .apk files"),
    ] = False,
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
    """Identify packer type and protection level.

    Analyzes APK static features — SO files, manifest, assets, DEX structure —
    to detect packer vendor, version, and protection level.
    Covers 24+ vendors (360, Tencent, Bangbang, iJiami, NetEase, Ali, etc).
    No device required. Exit code 0 if packer found, 3 if not.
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

    if batch:
        if not apk.exists():
            common.fail_missing("Directory", apk, json_stdout=json_stdout)
        if not apk.is_dir():
            common.fail_error(
                t("err.batch_requires_dir", eff),
                json_stdout=json_stdout,
                hint=t("err.batch_requires_dir_hint", eff),
                error_code="EXPECTED_DIRECTORY",
            )
        jsonl_mode = not summary and fmt_l == "table" and output_json is None
        _run_batch_scan(
            apk,
            recursive=recursive,
            jsonl_mode=jsonl_mode,
            json_stdout=json_stdout,
            output_json=output_json,
            out=out,
            eff=eff,
        )
        return

    report_fmt = fmt_l in ("markdown", "md", "html", "sarif")
    plain_stderr = report or (report_fmt and (out is None or str(out) == "-"))
    pipe_mode = report or json_stdout or plain_stderr

    if not apk.exists():
        common.fail_missing(
            "APK",
            apk,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
        )

    if apk.is_dir():
        _run_batch_scan(
            apk,
            recursive=recursive,
            jsonl_mode=False,
            json_stdout=json_stdout,
            output_json=output_json,
            out=out,
            eff=eff,
        )
        return

    if not zipfile.is_zipfile(apk):
        common.fail_error(
            t("err.corrupt_apk", eff, path=apk),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=t("err.corrupt_apk_hint", eff, path=apk),
            error_code="INVALID_APK",
        )

    from unpack.core.scanner import PackerScanner
    from unpack.utils.apk import find_sibling_splits

    extra_apks = find_sibling_splits(apk)
    if extra_apks and not pipe_mode:
        common.console.print(
            f"  [{C_DIM}]{safe(t('cli.split_apks_found', eff, count=len(extra_apks)))}[/]"
        )
    scanner = PackerScanner()

    if pipe_mode:
        try:
            result = scanner.scan(apk, verbose=True, extra_apks=extra_apks or None)
        except Exception as exc:
            common.handle_cli_exception(
                exc,
                target=apk,
                json_stdout=json_stdout,
                plain_stderr=plain_stderr,
            )
        result_gated = common.gate_low_confidence(result, verbose)
        if report:
            print(result_gated.to_report())
        elif report_fmt:
            from unpack.core.reporter import Reporter, ReportGenerator

            audit = Reporter().build_audit_report(apk, scan=result_gated, lang=eff)
            print(ReportGenerator.render(audit, fmt_l, lang=eff))
        else:
            d = result_gated.to_verbose_dict() if verbose else result_gated.to_dict()
            print(json.dumps(d, indent=2, ensure_ascii=False))
        if not result_gated.packer_name:
            raise typer.Exit(common.EXIT_NO_PACKER)
        return

    try:
        with common.spinner(t("cli.spinner.scan", eff)):
            result = scanner.scan(apk, verbose=verbose or report_fmt, extra_apks=extra_apks or None)
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout)

    result_to_show = common.gate_low_confidence(result, verbose)

    if report_fmt and out is not None:
        from unpack.core.reporter import Reporter, ReportGenerator

        audit = Reporter().build_audit_report(apk, scan=result_to_show, lang=eff)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(ReportGenerator.render(audit, fmt_l, lang=eff), encoding="utf-8")
        common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
    else:
        print_scan_result(common.console, result_to_show, apk, lang=eff)
        if verbose:
            print_verbose(common.console, result, lang=eff)

    if output_json:
        d = result.to_verbose_dict() if verbose else result.to_dict()
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
    elif fmt_l == "json" and out is not None:
        d = result_to_show.to_verbose_dict() if verbose else result_to_show.to_dict()
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(d, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")

    if not common.is_quiet() and not report_fmt:
        render_next_steps(common.console, common.next_steps_for_scan(apk, result_to_show), lang=eff)

    if not result_to_show.packer_name:
        raise typer.Exit(common.EXIT_NO_PACKER)


def analyze(
    apk: Annotated[Path, typer.Argument(help="Path to APK file")],
    prompt: Annotated[
        str | None,
        typer.Option("--prompt", "-p", help="Custom analysis prompt for Claude"),
    ] = None,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output structured prompt bundle as JSON (use - for stdout)"),
    ] = None,
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write prompt report to file instead of stdout"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Prompt language: en | zh | auto"),
    ] = None,
) -> None:
    """Generate detailed scan report and pipe to Claude for AI analysis.

    Outputs a structured plain-text report to stdout, designed to be piped
    to `claude -p` for deep analysis of packer characteristics, bypass
    strategies, and similar samples.
    """
    eff = common.apply_lang(lang)
    json_stdout = output_json is not None and str(output_json) == "-"
    if not apk.exists():
        if json_stdout:
            common.fail_missing("APK", apk, json_stdout=True)
        print(f"APK not found: {apk}", file=sys.stderr)
        raise typer.Exit(common.EXIT_NOT_FOUND)
    if apk.is_dir() or not zipfile.is_zipfile(apk):
        common.fail_error(
            t("err.corrupt_apk", eff, path=apk),
            json_stdout=json_stdout,
            plain_stderr=not json_stdout,
            hint=t("err.corrupt_apk_hint", eff, path=apk),
            error_code="INVALID_APK",
        )

    from unpack.core.scanner import PackerScanner

    try:
        scanner = PackerScanner()
        result = scanner.scan(apk, verbose=True)
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout, plain_stderr=not json_stdout)

    report_text = result.to_report()

    if prompt:
        analysis_prompt = prompt
    elif eff == "zh":
        analysis_prompt = (
            "请基于上方加壳特征扫描报告，深入分析：\n"
            "1. 目标使用的具体壳厂商技术架构、保护级别与核心特征\n"
            "2. 针对该版本壳的已知脱壳路径与对抗绕过方案\n"
            "3. 预期存在的运行时保护机制（反调试、反 Frida、Seccomp、完整性校验）\n"
            "4. 推荐的脱壳与修复操作顺序（引擎选择、参数与后处理步骤）\n"
            "5. 同类加固样本的技术特征与公开逆向参考资料\n"
            "请给出具体、可执行的逆向分析建议。"
        )
    else:
        analysis_prompt = (
            "Based on the scan report above, analyze:\n"
            "1. The specific packer technology used and its technical characteristics\n"
            "2. Known bypass/unpacking techniques for this packer version\n"
            "3. What protection mechanisms to expect (anti-debug, anti-frida, integrity checks)\n"
            "4. Recommended unpacking strategy (tools, order of operations)\n"
            "5. Similar apps that use the same packer and any public writeups\n"
            "Be specific and actionable."
        )

    if json_stdout or output_json is not None:
        payload = {
            "file": apk.name,
            "scan": result.to_verbose_dict(),
            "report": report_text,
            "prompt": analysis_prompt,
        }
        serialized = json.dumps(payload, indent=2, ensure_ascii=False)
        if json_stdout:
            print(serialized)
            return
        assert output_json is not None
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(serialized, encoding="utf-8")

    combined = f"# UNPACK Analysis Report\n# Scanning {apk.name}...\n{report_text}\n---\n\n{analysis_prompt}\n"
    if out is not None and str(out) != "-":
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(combined, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=out))}[/]")
        return

    print(combined, end="", flush=True)
