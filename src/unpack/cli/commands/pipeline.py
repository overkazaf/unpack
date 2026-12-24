"""Guided pipeline planner & runner command: ``pipeline``."""

from __future__ import annotations

import json
import zipfile
from pathlib import Path
from typing import Annotated, Any

import typer

from unpack.cli import common
from unpack.cli.commands.dump import dump
from unpack.cli.format import (
    C_DIM,
    C_OK,
    C_WARN,
    g_check,
    print_inspect_apk,
    print_repair_summary,
    print_scan_result,
    print_verify_summary,
    print_vmp_summary,
    render_kv_card,
    render_pipeline_blueprint,
    render_pipeline_step,
    safe,
)
from unpack.core.pipeline import build_pipeline_plan, run_offline_pipeline
from unpack.i18n import t


def _render_offline_pipeline(
    apk: Path,
    *,
    output: Path,
    skip_repair: bool = False,
    repack: bool = False,
    report_html: Path | None = None,
    lang: str = "en",
    planned_active_steps: int | None = None,
) -> dict[str, Any]:
    """Execute ``unpack.core.pipeline.run_offline_pipeline`` with Rich CLI rendering."""
    emitted_step = 0
    # Offline execution runs 6 stage_start events (+1 if repack, +1 separate verify header if blueprint had 7/8 stages)
    emit_separate_verify = bool(
        planned_active_steps is not None and planned_active_steps >= (8 if repack else 7) and not skip_repair
    )
    eff_total = planned_active_steps or (7 if repack else 6)

    def _on_event(event: str, payload: dict[str, Any]) -> None:
        nonlocal emitted_step
        con = common.console
        if event == "stage_start":
            emitted_step += 1
            total_to_show = eff_total if emit_separate_verify else int(payload["total_steps"])
            step_to_show = emitted_step if emit_separate_verify else int(payload["step"])
            render_pipeline_step(
                con,
                step_to_show,
                total_to_show,
                str(payload["title"]),
                detail=payload.get("detail"),
                lang=lang,
            )
        elif event == "scan_done":
            print_scan_result(con, payload["scan"], payload["apk"], lang=lang)
        elif event == "inspect_done":
            print_inspect_apk(con, payload["inspect"], lang=lang)
        elif event == "extract_done":
            extracted = payload.get("extracted") or []
            if extracted:
                con.print(f"  [{C_OK}]{g_check()}[/] {safe(t('pipe.offline_exec.extracted', lang, count=len(extracted)))}")
            else:
                con.print(f"  [{C_WARN}]![/] {safe(t('pipe.offline_exec.no_dex', lang))}")
        elif event == "repair_done":
            print_repair_summary(con, payload["repair_results"], lang=lang)
        elif event == "verify_done":
            if emit_separate_verify:
                emitted_step += 1
                render_pipeline_step(
                    con,
                    emitted_step,
                    eff_total,
                    t("pipe.stage.verify.title", lang),
                    detail=None,
                    lang=lang,
                )
            print_verify_summary(con, payload["verify_results"], lang=lang)
        elif event == "vmp_done":
            print_vmp_summary(
                con,
                payload["per_dex"],
                payload["vmp"],
                vmp_methods=payload.get("vmp_methods"),
                lang=lang,
            )
        elif event == "repack_done":
            rep_path = payload.get("repacked_path")
            if rep_path:
                con.print(f"  [{C_OK}]{g_check()}[/] {safe(rep_path)}")
        elif event == "report_done":
            audit = payload["audit"]
            html_dest = payload["report_html"]
            target_apk = payload["apk"]
            render_kv_card(
                con,
                t("pipe.offline_exec.title", lang),
                [
                    (t("fmt.target", lang), f"[path]{safe(target_apk.name)}[/]"),
                    (
                        t("fmt.col.grade", lang),
                        f"[{C_OK if audit.grade in ('A', 'B') else C_WARN}]{audit.grade}[/] ({audit.risk_score}/100)",
                    ),
                    (t("fmt.col.findings", lang), f"{len(audit.findings)}"),
                    (t("fmt.col.output", lang), f"[path]{safe(html_dest)}[/]"),
                ],
                border_style=C_OK,
                title_style=f"bold {C_OK}",
            )

    return run_offline_pipeline(
        apk,
        output=output,
        skip_repair=skip_repair,
        repack=repack,
        report_html=report_html,
        lang=lang,
        on_event=_on_event,
    )


def pipeline(
    apk: Annotated[Path, typer.Argument(help="Path to APK file")],
    mode: Annotated[
        str,
        typer.Option("--mode", "-m", help="Pipeline mode: auto | offline | standard | deep"),
    ] = "auto",
    output: Annotated[
        Path,
        typer.Option("--output", "-o", help="Output directory for pipeline artifacts"),
    ] = Path("./unpacked"),
    device: Annotated[
        str | None,
        typer.Option("--device", "-d", help="ADB device serial (device modes)"),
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
        typer.Option("--deep", help="Enable active invocation in device mode"),
    ] = False,
    skip_repair: Annotated[
        bool,
        typer.Option("--skip-repair", help="Skip DEX repair stage"),
    ] = False,
    repack: Annotated[
        bool,
        typer.Option("--repack", help="Repack analyzable APK at the end (offline mode)"),
    ] = False,
    report_html: Annotated[
        Path | None,
        typer.Option("--report-html", help="Path to write HTML audit report"),
    ] = None,
    explain: Annotated[
        bool,
        typer.Option("--explain", "--dry-run", help="Render execution blueprint only (default unless --execute is passed)"),
    ] = False,
    execute: Annotated[
        bool,
        typer.Option("--execute", "-x", help="Execute the planned pipeline immediately"),
    ] = False,
    no_devices: Annotated[
        bool,
        typer.Option("--no-devices", help="Skip live ADB device probing during preflight"),
    ] = False,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Save blueprint as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display/report language: en | zh | auto"),
    ] = None,
) -> None:
    """Guided Pipeline Planner & Runner: live preflight blueprint + zero-device offline or device execution."""
    eff = common.apply_lang(lang)
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json"):
        common.fail_error(
            f"Unsupported format: {fmt}",
            hint="Use --format table | json",
            error_code="INVALID_FORMAT",
        )
    json_stdout = fmt_l == "json" or (output_json is not None and str(output_json) == "-")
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
                repack=repack,
                report_html=report_html,
                mode=mode,
                check_devices=not no_devices,
                lang=eff,
            )
    except Exception as exc:
        common.handle_cli_exception(exc, target=apk, json_stdout=json_stdout)

    if json_stdout:
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return

    will_exec_now = bool(execute and not explain)
    render_pipeline_blueprint(common.console, plan, lang=eff, show_next_steps=not will_exec_now)

    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(plan, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")

    if will_exec_now:
        try:
            if plan["mode"] == "offline":
                active_stages = sum(1 for s in (plan.get("stages") or []) if s.get("will_run"))
                _render_offline_pipeline(
                    apk,
                    output=output,
                    skip_repair=skip_repair,
                    repack=repack,
                    report_html=report_html,
                    lang=eff,
                    planned_active_steps=active_stages or None,
                )
            else:
                dump(
                    apk=apk,
                    output=output,
                    device=device,
                    engine=engine,
                    timeout=timeout,
                    deep=deep or plan["mode"] == "deep",
                    skip_repair=skip_repair,
                    no_anti_detect=False,
                    report_html=report_html,
                    explain=False,
                    no_devices=no_devices,
                    lang=eff,
                )
        except Exception as exc:
            common.handle_cli_exception(exc, target=apk, json_stdout=False)
