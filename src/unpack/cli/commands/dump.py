"""Dynamic unpacking & incremental rescan commands: ``dump``, ``rescan``."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Annotated, Any

import typer

from unpack.cli import common
from unpack.cli.format import (
    C_DIM,
    C_FAIL,
    C_OK,
    C_WARN,
    g_check,
    print_repair_summary,
    print_report,
    print_scan_result,
    render_error,
    render_next_steps,
    render_pipeline_blueprint,
    render_pipeline_step,
    safe,
)
from unpack.core.pipeline import build_pipeline_plan
from unpack.i18n import t
from unpack.logging_config import get_logger

logger = get_logger(__name__)


def dump(
    apk: Annotated[Path, typer.Argument(help="Path to APK file")],
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Output directory for dumped DEX files"),
    ] = Path("./unpacked"),
    device: Annotated[
        str | None,
        typer.Option("--device", "-d", help="ADB device serial (default: first USB device)"),
    ] = None,
    engine: Annotated[
        str | None,
        typer.Option("--engine", "-e", help="Force engine: frida | ebpf | memory"),
    ] = None,
    timeout: Annotated[
        int,
        typer.Option("--timeout", "-t", help="Seconds to wait for packer to unpack (default: auto)"),
    ] = 0,
    deep: Annotated[
        bool,
        typer.Option("--deep", help="Active invocation: force-call all methods to defeat function extraction packers"),
    ] = False,
    skip_repair: Annotated[
        bool,
        typer.Option("--skip-repair", help="Skip automatic DEX repair after dump"),
    ] = False,
    no_anti_detect: Annotated[
        bool,
        typer.Option("--no-anti-detect", help="Disable Frida anti-detection bypasses"),
    ] = False,
    frida_mode: Annotated[
        str,
        typer.Option(
            "--frida-mode",
            help="Frida target acquisition mode: spawn | attach (attach auto-recovers via guarded spawn)",
        ),
    ] = "spawn",
    report_html: Annotated[
        Path | None,
        typer.Option("--report-html", help="Also write a standalone commercial HTML audit report"),
    ] = None,
    explain: Annotated[
        bool,
        typer.Option("--explain", "--dry-run", help="Render visual Pipeline Execution Blueprint & live preflight checks without running"),
    ] = False,
    no_devices: Annotated[
        bool,
        typer.Option("--no-devices", help="Skip live ADB device probing when using --explain"),
    ] = False,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save dump summary or --explain blueprint as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display/report language: en | zh | auto"),
    ] = None,
) -> None:
    """Full unpack flow: scan -> dump -> repair -> verify.

    Requires a connected Android device. Pass --explain / --dry-run to preview
    the full stage-by-stage execution blueprint, live preflight checks, and
    packer-aware flag recommendations without touching a device.
    """
    eff = common.apply_lang(lang)
    json_stdout = output_json is not None and str(output_json) == "-"
    if not apk.exists():
        common.fail_missing("APK", apk, json_stdout=json_stdout)
    if apk.is_dir():
        common.fail_error(
            t("err.expected_file", eff, path=apk),
            json_stdout=json_stdout,
            hint=t("err.expected_file_hint", eff, path=apk),
            error_code="EXPECTED_FILE",
        )
    if not zipfile.is_zipfile(apk):
        common.fail_error(
            t("err.corrupt_apk", eff, path=apk),
            json_stdout=json_stdout,
            hint=t("err.corrupt_apk_hint", eff, path=apk),
            error_code="INVALID_APK",
        )

    if explain:
        try:
            with common.spinner(t("cli.spinner.pipeline", eff), enabled=not json_stdout):
                plan = build_pipeline_plan(
                    apk,
                    output=output,
                    device=device,
                    engine=engine,
                    timeout=timeout,
                    deep=deep,
                    skip_repair=skip_repair,
                    no_anti_detect=no_anti_detect,
                    report_html=report_html,
                    mode="deep" if deep else "standard",
                    check_devices=not no_devices,
                    lang=eff,
                )
        except Exception as exc:
            common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout)
        if json_stdout:
            print(json.dumps(plan, indent=2, ensure_ascii=False))
            return
        render_pipeline_blueprint(common.console, plan, lang=eff)
        if output_json:
            output_json.parent.mkdir(parents=True, exist_ok=True)
            output_json.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
            common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
        return

    from unpack.core.dedup import dedup_dex_files
    from unpack.core.dispatcher import Dispatcher
    from unpack.core.reporter import Reporter, render_html
    from unpack.core.scanner import PackerScanner, ProtectionLevel
    from unpack.repair.dex_repair import DexRepairPipeline

    try:
        output.mkdir(parents=True, exist_ok=True)
        total_phases = 4 + (1 if deep else 0) - (1 if skip_repair else 0)
        step = 0

        step += 1
        if not json_stdout:
            render_pipeline_step(common.console, step, total_phases, t("cli.step.scan", eff), detail=apk.name, lang=eff)
        scanner = PackerScanner()
        with common.spinner(t("cli.spinner.analyze_apk", eff), enabled=not json_stdout):
            scan_result = scanner.scan(apk)
        if not json_stdout:
            print_scan_result(common.console, scan_result, apk, lang=eff)

        step += 1
        if not json_stdout:
            render_pipeline_step(common.console, step, total_phases, t("cli.step.dump", eff), lang=eff)
        dispatcher = Dispatcher()
        wait_label = (
            t("cli.spinner.dump_wait", eff, timeout=timeout)
            if timeout
            else t("cli.spinner.dump", eff)
        )
        with common.spinner(wait_label, enabled=not json_stdout):
            dump_result = dispatcher.dispatch(
                apk=apk,
                scan_result=scan_result,
                output_dir=output,
                device_serial=device,
                force_engine=engine,
                timeout=timeout if timeout > 0 else None,
                anti_detect=not no_anti_detect,
                frida_mode=frida_mode,
            )
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout)

    if not dump_result.dex_files:
        common.fail_error(
            t("cli.dump.no_dex", eff),
            json_stdout=json_stdout,
            detail=dump_result.error,
            hint=t("cli.dump.no_dex_hint", eff),
            code=common.EXIT_DUMP_FAILED,
            error_code="DUMP_FAILED",
        )

    if not json_stdout:
        common.console.print(
            f"  [{C_OK}]{g_check()}[/] {safe(t('cli.dump.dumped_count', eff, count=len(dump_result.dex_files)))} "
            f"[{C_DIM}]({dump_result.duration_ms}ms)[/]"
        )

    before_count = len(list(output.glob("*.dex")))
    with common.spinner(t("cli.spinner.dedup", eff), show_time=False, enabled=not json_stdout):
        unique = dedup_dex_files(output)
    removed_count = before_count - len(unique)
    if removed_count > 0 and not json_stdout:
        common.console.print(
            f"  [{C_DIM}]{safe(t('cli.dump.dedup_removed', eff, removed=removed_count, unique=len(unique)))}[/]"
        )

    # Always operate on the post-dedup unique DEX list so unlinked duplicates never cause FileNotFoundError.
    active_dex_files: list[Path] = list(unique)

    if deep:
        step += 1
        if not json_stdout:
            render_pipeline_step(common.console, step, total_phases, t("cli.step.deep", eff), lang=eff)

        if (
            scan_result.protection_level
            not in (
                ProtectionLevel.FUNCTION_EXTRACTION,
                ProtectionLevel.VMP,
                ProtectionLevel.DEX2C,
            )
            and not json_stdout
        ):
            common.console.print(f"  [{C_WARN}]{safe(t('cli.dump.deep_warn', eff))}[/]")

        invoke_result = None
        pkg_name: str | None = None
        try:
            from unpack.engines.active_invoke import ActiveInvoker
            from unpack.repair.codeitem_merger import CodeItemMerger

            try:
                from unpack.utils.apk import get_package_name

                pkg_name = get_package_name(apk)
            except Exception as exc:
                logger.debug("Could not extract package name from %s: %s", apk, exc)

            if pkg_name:
                invoker = ActiveInvoker(
                    wait_seconds=timeout if timeout > 0 else 15,
                    anti_detect=not no_anti_detect,
                    frida_mode="attach" if frida_mode.strip().lower() == "attach" else "spawn",
                )
                with common.spinner(t("cli.deep.invoking", eff, pkg=pkg_name), enabled=not json_stdout):
                    invoke_result = invoker.invoke(
                        package_name=pkg_name,
                        output_dir=output,
                        device_serial=device,
                    )

                if invoke_result.code_items:
                    if not json_stdout:
                        common.console.print(
                            f"  [{C_OK}]{g_check()}[/] {safe(t('cli.deep.captured', eff, count=len(invoke_result.code_items)))}"
                        )
                    merger = CodeItemMerger()
                    merged_count = 0
                    for dex_path in active_dex_files:
                        with common.spinner(
                            t("cli.deep.merging", eff, name=dex_path.name),
                            show_time=False,
                            enabled=not json_stdout,
                        ):
                            merge_result = merger.merge(dex_path, invoke_result.code_items)
                        if merge_result.methods_merged > 0:
                            merged_count += merge_result.methods_merged
                            if not json_stdout:
                                common.console.print(
                                    f"  [{C_OK}]{g_check()}[/] {safe(t('cli.deep.merged_file', eff, name=dex_path.name, merged=merge_result.methods_merged, nop=merge_result.methods_still_nop))}"
                                )
                    if not json_stdout:
                        if merged_count > 0:
                            common.console.print(f"  [{C_OK}]{safe(t('cli.deep.total_restored', eff, count=merged_count))}[/]")
                        else:
                            common.console.print(f"  [{C_DIM}]{safe(t('cli.deep.no_nop_to_merge', eff))}[/]")
                elif not json_stdout:
                    msg = invoke_result.error or t("cli.deep.no_codeitems", eff)
                    common.console.print(f"  [{C_WARN}]{safe(msg)}[/]")
            elif not json_stdout:
                common.console.print(f"  [{C_FAIL}]{safe(t('cli.deep.no_pkg', eff))}[/]")
        except ImportError:
            if not json_stdout:
                common.console.print(f"  [{C_FAIL}]{safe(t('cli.deep.no_frida', eff))}[/]")

        if (not invoke_result or not invoke_result.code_items) and pkg_name:
            try:
                from unpack.engines.active_invoke import MemoryActiveInvoker
                from unpack.utils.adb import get_device_serial

                _serial = device or get_device_serial()
                if _serial:
                    if not json_stdout:
                        common.console.print(f"  [{C_DIM}]{safe(t('cli.deep.exerciser_fallback', eff))}[/]")
                    mem_invoker = MemoryActiveInvoker()
                    mem_invoke_result = mem_invoker.invoke(
                        serial=_serial,
                        pid="",
                        package_name=pkg_name,
                        output_dir=output,
                    )
                    if mem_invoke_result.success and not json_stdout:
                        common.console.print(
                            f"  [{C_OK}]{g_check()}[/] {safe(t('cli.deep.exercised', eff, count=mem_invoke_result.classes_resolved))}"
                        )
            except Exception as exc:
                logger.debug("MemoryActiveInvoker fallback failed: %s", exc)

    repair_dicts: list[dict[str, Any]] = []
    if not skip_repair:
        step += 1
        if not json_stdout:
            render_pipeline_step(common.console, step, total_phases, t("cli.step.repair", eff), lang=eff)
        pipeline = DexRepairPipeline()
        for dex_path in active_dex_files:
            with common.spinner(t("cli.spinner.repair", eff, name=dex_path.name), show_time=False, enabled=not json_stdout):
                repair_result = pipeline.repair(dex_path)
            repair_dicts.append(
                {
                    "file": dex_path.name,
                    "success": repair_result.success,
                    "actions": repair_result.actions,
                    "nop_methods": repair_result.nop_method_count,
                    "output": str(repair_result.output_path) if repair_result.output_path else None,
                }
            )
        if not json_stdout:
            print_repair_summary(common.console, repair_dicts, lang=eff)

    step += 1
    if not json_stdout:
        render_pipeline_step(common.console, step, total_phases, t("cli.step.verify", eff), lang=eff)
    with common.spinner(t("cli.spinner.coverage", eff), enabled=not json_stdout):
        reporter = Reporter()
        quality_report = reporter.evaluate(output, scan_result)
    if not json_stdout:
        print_report(common.console, quality_report, lang=eff)

    quality_dict = quality_report.to_dict()
    report_path = output / "report.json"
    report_path.write_text(json.dumps(quality_dict, indent=2, ensure_ascii=False), encoding="utf-8")
    if not json_stdout:
        common.console.print(f"\n  [{C_DIM}]{safe(t('cli.dump.report_saved', eff, path=report_path))}[/]")

    if report_html:
        audit = reporter.build_audit_report(
            apk,
            scan=scan_result,
            quality=quality_report,
            repair_results=repair_dicts,
            lang=eff,
        )
        report_html.parent.mkdir(parents=True, exist_ok=True)
        report_html.write_text(render_html(audit, lang=eff), encoding="utf-8")
        if not json_stdout:
            common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.html_report_saved', eff, path=report_html))}")

    summary_payload = {
        "target": apk.name,
        "output_dir": str(output),
        "dumped_count": len(dump_result.dex_files),
        "unique_count": len(active_dex_files),
        "removed_duplicates": removed_count,
        "duration_ms": dump_result.duration_ms,
        "scan": scan_result.to_dict(),
        "repair_results": repair_dicts,
        "quality": quality_dict,
    }
    if json_stdout:
        print(json.dumps(summary_payload, indent=2, ensure_ascii=False))
        return
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")

    if not common.is_quiet():
        lf = " --lang zh" if eff == "zh" else ""
        steps = [
            (f"unpack repack {apk} {output}", t("cli.next.repack_jadx", eff)),
            (f"unpack report {output} --apk {apk} -F html -o audit.html{lf}", t("cli.next.commercial_report", eff)),
        ]
        if quality_report.nop_methods > 0:
            steps.insert(0, (f"unpack rescan {apk} {output} -r 5", t("cli.next.rescan_nop", eff)))
        render_next_steps(common.console, steps, lang=eff)


def rescan(
    apk: Annotated[Path, typer.Argument(help="Original APK file")],
    dex_dir: Annotated[
        Path,
        typer.Argument(help="Directory with dumped DEX files (must have report.json)"),
    ],
    device: Annotated[str | None, typer.Option("--device", "-d", help="ADB device serial")] = None,
    rounds: Annotated[int, typer.Option("--rounds", "-r", help="Number of trigger rounds")] = 3,
    fmt: Annotated[str, typer.Option("--format", "-F", help="Output format: table | json")] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save rescan result as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Incremental re-scan: trigger app components to decrypt more methods."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    json_stdout = fmt_l == "json" or (output_json is not None and str(output_json) == "-")

    if not apk.exists():
        common.fail_missing("APK", apk, json_stdout=json_stdout)
    if not dex_dir.exists():
        common.fail_missing("Directory", dex_dir, json_stdout=json_stdout)
    if not dex_dir.is_dir():
        common.fail_error(
            t("err.expected_dir", eff, path=dex_dir),
            json_stdout=json_stdout,
            hint=t("err.expected_dir_hint", eff),
            error_code="EXPECTED_DIRECTORY",
        )

    report_path = dex_dir / "report.json"
    if not report_path.exists():
        common.fail_error(
            t("cli.rescan.no_report", eff, path=dex_dir),
            json_stdout=json_stdout,
            hint=t("cli.rescan.no_report_hint", eff, apk=apk, path=dex_dir),
            error_code="REPORT_NOT_FOUND",
        )

    from unpack.engines.rescan import ComponentExtractor, IncrementalRescanner, RescanPlanner
    from unpack.utils.adb import get_device_serial
    from unpack.utils.apk import get_package_name

    try:
        planner = RescanPlanner()
        plan = planner.plan(report_path)
    except Exception as exc:
        common.handle_cli_exception(exc, target=report_path, json_stdout=json_stdout)

    if plan.nop_count == 0:
        if json_stdout:
            print(json.dumps({"success": True, "nop_count": 0, "methods_recovered": 0}))
        else:
            common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.rescan.no_nop', eff))}")
        return

    if not json_stdout:
        common.console.print(
            f"  [{C_WARN}]{safe(t('cli.rescan.plan_summary', eff, nop=plan.nop_count, dex=len(plan.dex_targets)))}[/]"
        )

    pkg_name = get_package_name(apk)
    if not pkg_name:
        common.fail_error(
            t("cli.rescan.no_pkg", eff),
            json_stdout=json_stdout,
            error_code="INVALID_APK",
        )

    extractor = ComponentExtractor()
    manifest_strings = extractor.extract_manifest_strings(apk)
    plan.components = extractor.classify_components(manifest_strings)
    if not json_stdout:
        common.console.print(f"  [{C_DIM}]{safe(t('cli.rescan.components', eff, count=len(plan.components)))}[/]")

    serial = device or get_device_serial()
    if not serial:
        common.fail_error(
            t("cli.rescan.no_device", eff),
            json_stdout=json_stdout,
            hint=t("cli.rescan.no_device_hint", eff),
            code=common.EXIT_NO_DEVICE,
            error_code="DEVICE_NOT_CONNECTED",
        )

    try:
        rescanner = IncrementalRescanner(rounds=rounds)
        with common.spinner(t("cli.spinner.rescan", eff, rounds=rounds), enabled=not json_stdout):
            result = rescanner.rescan(serial, pkg_name, plan, dex_dir)
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout)

    payload = {
        "success": result.success,
        "rounds": result.rounds,
        "methods_recovered": result.methods_recovered,
        "methods_still_nop": result.methods_still_nop,
        "new_dex_files": [str(p) for p in (result.new_dex_files or [])],
        "error": result.error,
    }
    if json_stdout:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    if result.new_dex_files:
        common.console.print(f"  [{C_DIM}]{safe(t('cli.rescan.redumped', eff, count=len(result.new_dex_files)))}[/]")
        for new_path in result.new_dex_files:
            common.console.print(f"    [{C_OK}]+[/] {safe(Path(new_path).name)}")

    if result.success:
        common.console.print(
            f"  [{C_OK}]{g_check()}[/] {safe(t('cli.rescan.recovered', eff, recovered=result.methods_recovered, rounds=result.rounds))}"
        )
    elif result.error:
        render_error(common.console, t("cli.rescan.failed", eff), detail=result.error, lang=eff)
    if result.methods_still_nop:
        common.console.print(f"  [{C_WARN}]{safe(t('cli.rescan.still_nop', eff, count=result.methods_still_nop))}[/]")

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
