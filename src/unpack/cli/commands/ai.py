"""AI provider configuration & reverse-engineering analysis command group: ``unpack ai``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer

from unpack.cli import common
from unpack.cli.format import (
    C_DIM,
    C_INFO,
    C_LABEL,
    C_OK,
    C_WARN,
    g_active,
    g_check,
    g_dash,
    print_ai_analysis,
    print_ai_config,
    print_ai_test_result,
    render_table,
    safe,
)
from unpack.core.errors import ErrorCode, UnpackError
from unpack.i18n import t
from unpack.utils.fs import file_sha256

_PROVIDER_CHOICES_HELP = (
    "Provider: openai | anthropic | gemini | deepseek | qwen | ollama | offline (built-in zero-key) | custom"
)

ai_app = typer.Typer(
    name="ai",
    help="Configure multi-provider AI models (including zero-key `--provider offline`), test connectivity & run AI reverse-engineering analysis",
    rich_markup_mode="rich",
    no_args_is_help=True,
)


def _build_ephemeral_ai_config(provider: str | None, model: str | None = None) -> Any:
    """Build an in-memory ``AIConfig`` override when ``--provider`` or ``--model`` is passed on the CLI."""
    if provider is None and model is None:
        return None
    from unpack.core.ai_engine import AIConfig, AIConfigStore

    stored = AIConfigStore().load().to_storage_dict()
    if provider is not None:
        norm_p = provider.strip().lower()
        stored["provider"] = norm_p
        stored["enabled"] = True
        # Reset base_url and model to preset defaults unless --model was explicitly supplied
        stored["base_url"] = None
        stored["model"] = model if model is not None else None
    elif model is not None:
        stored["model"] = model
    return AIConfig.from_dict(stored)


def _enrich_offline_hint(hint: str | None, *, lang: str) -> str:
    """Ensure missing-key / unconfigured AI hints always mention ``--provider offline``."""
    base = (hint or "").strip()
    if "--provider offline" in base:
        return base
    tip = t("ai.offline_try_hint", lang)
    return f"{base} {tip}".strip() if base else tip


@ai_app.command("show")
def ai_show(
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output public AI config & presets as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Display current AI provider configuration (API key masked) and supported presets."""
    from unpack.core.ai_engine import AIConfigStore, list_provider_presets

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    pub = AIConfigStore().load().to_public_dict()
    presets = list_provider_presets()
    payload = {"config": pub, "presets": presets}

    if json_stdout:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    print_ai_config(common.console, pub, presets=presets, lang=eff)
    if not pub.get("configured") and not common.is_quiet():
        common.console.print(f"\n  [{C_DIM}]{safe(t('ai.config_hint', eff))}[/]")
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


@ai_app.command("providers")
def ai_providers(
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output provider presets as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """List supported AI provider presets (including zero-API-key `offline` & `ollama`)."""
    from unpack.core.ai_engine import AIConfigStore, list_provider_presets

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    presets = list_provider_presets()
    if json_stdout:
        print(json.dumps(presets, indent=2, ensure_ascii=False))
        return

    pub = AIConfigStore().load().to_public_dict()
    active_id = str(pub.get("provider") or "").lower()
    dash = g_dash()
    act_mark = g_active()
    yes_s = t("fmt.yes", eff)
    no_s = t("fmt.no", eff)
    rows: list[list[str]] = []
    for p in presets:
        pid = str(p.get("id") or "")
        marker = f"[{C_OK}]{act_mark}[/] " if pid == active_id else "  "
        label = p.get("label_zh") if eff == "zh" and p.get("label_zh") else p.get("label", pid)
        req = f"[{C_WARN}]{safe(yes_s)}[/]" if p.get("requires_api_key") else f"[{C_OK}]{safe(no_s)}[/]"
        rows.append(
            [
                f"{marker}[{C_LABEL}]{safe(pid)}[/]",
                safe(label),
                f"[{C_INFO}]{safe(p.get('default_model') or dash)}[/]",
                req,
                f"[{C_DIM}]{safe(p.get('base_url') or dash)}[/]",
            ]
        )
    render_table(
        common.console,
        [
            (t("ai.col.id", eff), {}),
            (t("ai.col.name", eff), {}),
            (t("ai.col.default_model", eff), {}),
            (t("ai.col.key_req", eff), {"width": 10}),
            (t("ai.col.base_url", eff), {}),
        ],
        rows,
        title=t("ai.title.presets", eff),
    )
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(presets, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


@ai_app.command("config")
def ai_config(
    provider: Annotated[
        str | None,
        typer.Option("--provider", "-p", help=_PROVIDER_CHOICES_HELP),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", "-m", help="Model name (e.g. unpack-heuristic-v2, gpt-4o-mini, deepseek-chat)"),
    ] = None,
    base_url: Annotated[
        str | None,
        typer.Option("--base-url", help="Custom API base URL"),
    ] = None,
    api_key: Annotated[
        str | None,
        typer.Option("--api-key", "-k", help="API key (stored with 0600 permissions, never echoed raw)"),
    ] = None,
    enable: Annotated[
        bool | None,
        typer.Option("--enable/--disable", help="Enable or disable AI features"),
    ] = None,
    clear_key: Annotated[
        bool,
        typer.Option("--clear-key", help="Clear the stored API key"),
    ] = False,
    temperature: Annotated[
        float | None,
        typer.Option("--temperature", help="Sampling temperature (0.0 - 2.0)"),
    ] = None,
    timeout: Annotated[
        float | None,
        typer.Option("--timeout", help="HTTP timeout in seconds (3 - 300)"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output updated public config as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Save AI provider configuration securely (API key is masked in all output)."""
    from unpack.core.ai_engine import AIConfigStore

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    payload: dict[str, Any] = {}
    if provider is not None:
        payload["provider"] = provider
    if model is not None:
        payload["model"] = model
    if base_url is not None:
        payload["base_url"] = base_url
    if api_key is not None:
        payload["api_key"] = api_key
    if enable is not None:
        payload["enabled"] = enable
    if temperature is not None:
        payload["temperature"] = temperature
    if timeout is not None:
        payload["timeout_seconds"] = timeout

    try:
        updated = AIConfigStore().update(payload, clear_api_key=clear_key)
    except Exception as exc:
        common.handle_cli_exception(exc, json_stdout=json_stdout)
    pub = updated.to_public_dict()

    if json_stdout:
        print(json.dumps(pub, indent=2, ensure_ascii=False))
        return

    print_ai_config(common.console, pub, lang=eff)
    common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('ai.config_saved', eff))}")
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(pub, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


@ai_app.command("test")
def ai_test(
    provider: Annotated[
        str | None,
        typer.Option("--provider", "-p", help=_PROVIDER_CHOICES_HELP),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", "-m", help="Optional model override for connectivity test"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output connectivity test result as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Test connectivity to the configured (or `--provider` overridden) AI model provider."""
    from unpack.core.ai_engine import test_connection

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    cfg_override = _build_ephemeral_ai_config(provider, model)
    with common.spinner(t("ai.spinner.test", eff), enabled=not json_stdout):
        res = test_connection(config=cfg_override, lang=eff)

    if not res.get("ok"):
        res["hint"] = _enrich_offline_hint(res.get("hint"), lang=eff)

    if json_stdout:
        print(json.dumps(res, indent=2, ensure_ascii=False))
        if not res.get("ok"):
            raise typer.Exit(common.EXIT_ERROR)
        return

    print_ai_test_result(common.console, res, lang=eff)
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
    if not res.get("ok"):
        raise typer.Exit(common.EXIT_ERROR)


@ai_app.command("analyze")
def ai_analyze(
    target: Annotated[Path, typer.Argument(help="Path to APK file, DEX file, or DEX directory")],
    module: Annotated[
        str,
        typer.Option("--module", "-m", help="Analysis module: scan | security | vmp | method"),
    ] = "scan",
    provider: Annotated[
        str | None,
        typer.Option(
            "--provider",
            "-p",
            help="One-shot provider override (`offline` runs built-in zero-key copilot out-of-the-box)",
        ),
    ] = None,
    model: Annotated[
        str | None,
        typer.Option("--model", help="Optional one-shot model override"),
    ] = None,
    offline_fallback: Annotated[
        bool,
        typer.Option(
            "--offline-fallback",
            help="Automatically fall back to built-in offline copilot if cloud AI is unavailable",
        ),
    ] = False,
    method: Annotated[
        str | None,
        typer.Option("--method", help="Target method (ClassName::methodName or Lpkg/Cls;->method) for --module method"),
    ] = None,
    save_workspace: Annotated[
        str | None,
        typer.Option("--save-workspace", "-w", help="Workspace ID to archive sample & AI analysis"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json | markdown"),
    ] = "table",
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Write AI analysis report to file"),
    ] = None,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output AI analysis result as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Analysis & display language: en | zh | auto"),
    ] = None,
) -> None:
    """Run domain-expert AI reverse-engineering analysis on an APK or DEX target."""
    from unpack.core.ai_engine import AIAnalyzer

    eff = common.apply_lang(lang)
    mod_l = module.strip().lower()
    fmt_l = fmt.strip().lower()
    if fmt_l not in ("table", "json", "markdown", "md"):
        common.fail_error(
            t("err.unsupported_format", eff, fmt=fmt),
            hint=t("err.valid_formats", eff, valid="table | json | markdown"),
            error_code="INVALID_FORMAT",
        )
    json_stdout = (output_json is not None and str(output_json) == "-") or (
        fmt_l == "json" and (out is None or str(out) == "-")
    )
    md_stdout = fmt_l in ("markdown", "md") and (out is None or str(out) == "-")
    pipe_mode = json_stdout or md_stdout

    if mod_l not in ("scan", "security", "vmp", "method"):
        common.fail_error(
            t("err.unsupported_ai_module", eff, module=module),
            json_stdout=json_stdout,
            plain_stderr=md_stdout,
            hint=t("err.valid_ai_modules", eff, valid="scan | security | vmp | method"),
            error_code="INVALID_MODULE",
        )
    if not target.exists():
        common.fail_missing("Target", target, json_stdout=json_stdout, plain_stderr=md_stdout)

    parsed_method = common.parse_method_spec(method)
    if mod_l == "method" and parsed_method is None:
        common.fail_error(
            t("ai.method.required", eff),
            json_stdout=json_stdout,
            plain_stderr=md_stdout,
            error_code="INVALID_METHOD_SPEC",
        )

    cfg_override = _build_ephemeral_ai_config(provider, model)
    analyzer = AIAnalyzer(config=cfg_override, offline_fallback=offline_fallback)
    scan_d: dict[str, Any] | None = None
    inspect_d: dict[str, Any] | None = None
    vmp_d: dict[str, Any] | None = None
    xref_d: dict[str, Any] | None = None

    try:
        with common.spinner(
            t("ai.spinner.analyze", eff, module=mod_l, name=target.name),
            enabled=not pipe_mode,
        ):
            if mod_l == "scan":
                from unpack.core.scanner import PackerScanner

                scan_d = PackerScanner().scan(target, verbose=True).to_verbose_dict()
                if common.is_apk_archive_path(target):
                    inspect_d = common.inspect_apk_dict(target)
                result = analyzer.analyze_scan(scan_d, inspect=inspect_d, lang=eff)

            elif mod_l == "security":
                inspect_d = common.inspect_apk_dict(target)
                result = analyzer.analyze_security(
                    inspect_d,
                    findings=inspect_d.get("findings") or [],
                    lang=eff,
                )

            elif mod_l == "vmp":
                from unpack.analysis.vmp import VmpDetector

                native_libs: list[dict[str, Any]] | None = None
                dex_stream = common.iter_dex_blobs(
                    target,
                    json_stdout=json_stdout,
                    plain_stderr=md_stdout,
                )
                if common.is_apk_archive_path(target):
                    inspect_d = common.inspect_apk_dict(target)
                    native_libs = inspect_d.get("native_libs") or []

                det = VmpDetector()
                tot = norm = nops = vmps = 0
                v_methods: list[dict[str, Any]] = []
                c_graph: list[dict[str, Any]] = []
                for fname, blob in dex_stream:
                    vr = det.analyze_dex(blob)
                    tot += vr.total_methods
                    norm += vr.normal_count
                    nops += vr.nop_count
                    vmps += vr.vmp_count
                    v_methods.extend({**m, "dex_file": fname} for m in vr.vmp_methods)
                    c_graph.extend({**c, "dex_file": fname} for c in vr.call_graph)
                vmp_d = {
                    "dex": target.name,
                    "total_methods": tot,
                    "normal_count": norm,
                    "nop_count": nops,
                    "vmp_count": vmps,
                    "vmp_methods": v_methods,
                    "call_graph": c_graph,
                }
                result = analyzer.analyze_vmp_native(
                    vmp=vmp_d,
                    native_libs=native_libs,
                    xref=xref_d,
                    lang=eff,
                )

            else:  # method
                assert parsed_method is not None
                assert method is not None
                from unpack.analysis.dex_inspector import DexInspector

                cls_name, meth_name = parsed_method
                disasm_dict: dict[str, Any] | None = None
                dex_stream = common.iter_dex_blobs(
                    target,
                    json_stdout=json_stdout,
                    plain_stderr=md_stdout,
                )
                for dex_name, blob in dex_stream:
                    try:
                        md = DexInspector.from_bytes(blob, name=dex_name).disassemble_method(cls_name, meth_name)
                    except Exception:
                        continue
                    if md is not None:
                        disasm_dict = md.to_dict()
                        break
                if not disasm_dict:
                    common.fail_error(
                        t("ai.method.not_found", eff, method=method, target=target.name),
                        json_stdout=json_stdout,
                        plain_stderr=md_stdout,
                        code=common.EXIT_NOT_FOUND,
                        error_code="METHOD_NOT_FOUND",
                    )
                result = analyzer.analyze_method(disasm_dict, class_name=cls_name, lang=eff)
    except UnpackError as exc:
        if exc.code == ErrorCode.ENGINE_UNAVAILABLE:
            exc.hint = _enrich_offline_hint(exc.hint, lang=eff)
        common.handle_cli_exception(
            exc,
            target=target,
            json_stdout=json_stdout,
            plain_stderr=md_stdout,
        )
    except Exception as exc:
        common.handle_cli_exception(
            exc,
            target=target,
            json_stdout=json_stdout,
            plain_stderr=md_stdout,
        )

    res_dict = result.to_dict()

    saved_ws_label: str | None = None
    if save_workspace:
        from unpack.core.workspace_store import WorkspaceStore

        store = WorkspaceStore()
        try:
            sha = ""
            size_b = 0
            if target.is_file():
                sha = file_sha256(target)
                size_b = target.stat().st_size
            kind = "apk" if target.suffix.lower() in common.APK_ARCHIVE_EXTS else "dex"
            saved_sample = store.save_sample(
                save_workspace,
                {
                    "filename": target.name,
                    "sha256": sha,
                    "kind": kind,
                    "size_bytes": size_b,
                    "source_path": str(target.resolve()),
                    "scan_result": scan_d,
                    "inspect_result": inspect_d,
                    "vmp_result": vmp_d,
                    "xref_result": xref_d,
                },
            )
            store.save_ai_analysis(save_workspace, saved_sample["sample_id"], result.module, result)
            saved_ws_label = f"{save_workspace} ({saved_sample['sample_id']})"
            res_dict["saved_workspace"] = save_workspace
            res_dict["sample_id"] = saved_sample["sample_id"]
        finally:
            store.close()

    serialized = json.dumps(res_dict, indent=2, ensure_ascii=False)
    if json_stdout:
        print(serialized)
        return

    md_text = str(res_dict.get("markdown") or "").strip() + "\n"
    if md_stdout:
        print(md_text, end="")
        return

    if out is not None and str(out) != "-":
        out.parent.mkdir(parents=True, exist_ok=True)
        if fmt_l == "json":
            out.write_text(serialized, encoding="utf-8")
        else:
            out.write_text(md_text, encoding="utf-8")
        if fmt_l in ("json", "markdown", "md"):
            common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('cli.report_written', eff, path=out))}")
            return

    print_ai_analysis(common.console, res_dict, saved_workspace=saved_ws_label, lang=eff)
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(serialized, encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
