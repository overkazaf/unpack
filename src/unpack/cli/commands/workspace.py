"""Persistent workspace storage command group: ``unpack workspace``."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from unpack.cli import common
from unpack.cli.format import (
    C_DIM,
    C_INFO,
    C_LABEL,
    C_OK,
    g_check,
    g_dash,
    print_workspace_detail,
    print_workspace_list,
    render_kv_card,
    safe,
)
from unpack.i18n import t

workspace_app = typer.Typer(
    name="workspace",
    help="Manage persistent workspaces, saved samples, pipeline runs & AI analysis history",
    rich_markup_mode="rich",
    no_args_is_help=True,
)


@workspace_app.command("list")
def workspace_list(
    search: Annotated[
        str | None,
        typer.Option("--search", "-s", help="Filter workspaces by ID, name, or description"),
    ] = None,
    tag: Annotated[
        str | None,
        typer.Option("--tag", help="Filter workspaces containing a specific tag"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output workspace list as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """List saved workspaces with sample, pipeline run, and AI analysis counts."""
    from unpack.core.workspace_store import WorkspaceStore

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    store = WorkspaceStore()
    try:
        workspaces = store.list_workspaces()
    finally:
        store.close()

    if search:
        q = search.strip().lower()
        workspaces = [
            ws
            for ws in workspaces
            if q in str(ws.get("id") or "").lower()
            or q in str(ws.get("name") or "").lower()
            or q in str(ws.get("description") or "").lower()
        ]
    if tag:
        want_t = tag.strip().lower()
        workspaces = [
            ws
            for ws in workspaces
            if any(str(tg).strip().lower() == want_t for tg in (ws.get("tags") or []))
        ]

    if json_stdout:
        print(json.dumps(workspaces, indent=2, ensure_ascii=False))
        return

    print_workspace_list(common.console, workspaces, lang=eff)
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(workspaces, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


@workspace_app.command("show")
def workspace_show(
    ws_id: Annotated[str, typer.Argument(help="Workspace ID (e.g. default or ws_...)")],
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output full workspace snapshot as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Show saved samples, pipeline run history, and AI analyses inside a workspace."""
    from unpack.core.workspace_store import WorkspaceStore

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    store = WorkspaceStore()
    try:
        ws = store.get_workspace(ws_id)
        if ws is None:
            common.fail_error(
                t("ws.not_found", eff, ws_id=ws_id),
                json_stdout=json_stdout,
                hint=t("ws.not_found_hint", eff),
                code=common.EXIT_NOT_FOUND,
                error_code="WORKSPACE_NOT_FOUND",
            )
        samples = store.list_samples(workspace_id=ws_id)
        runs = store.list_pipeline_runs(workspace_id=ws_id, limit=50)
        analyses = store.list_ai_analyses(workspace_id=ws_id, limit=50)
    finally:
        store.close()

    payload = {
        "workspace": ws,
        "samples": samples,
        "pipeline_runs": runs,
        "ai_analyses": analyses,
    }
    if json_stdout:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    print_workspace_detail(common.console, ws, samples, runs, analyses, lang=eff)
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


@workspace_app.command("create")
def workspace_create(
    name: Annotated[str, typer.Argument(help="Workspace display name")],
    desc: Annotated[str, typer.Option("--desc", "-d", help="Optional description")] = "",
    tags: Annotated[str | None, typer.Option("--tags", "-t", help="Comma-separated tags")] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output created workspace as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Create a new persistent workspace."""
    from unpack.core.workspace_store import WorkspaceStore

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    store = WorkspaceStore()
    try:
        tag_list = [x.strip() for x in tags.split(",") if x.strip()] if tags else None
        ws = store.create_workspace(name, description=desc, tags=tag_list)
    except Exception as exc:
        common.handle_cli_exception(exc, json_stdout=json_stdout)
    finally:
        store.close()

    if json_stdout:
        print(json.dumps(ws, indent=2, ensure_ascii=False))
        return

    render_kv_card(
        common.console,
        t("ws.title.created", eff),
        [
            (t("ws.kv.id", eff), f"[{C_INFO}]{safe(ws['id'])}[/]"),
            (t("ws.kv.name", eff), f"[{C_LABEL}]{safe(ws['name'])}[/]"),
            (t("ws.kv.desc", eff), safe(ws.get("description") or g_dash())),
        ],
        border_style=C_OK,
        title_style=f"bold {C_OK}",
    )
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(ws, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")


@workspace_app.command("delete")
def workspace_delete(
    ws_id: Annotated[str, typer.Argument(help="Workspace ID to delete")],
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output deletion status as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Delete a saved workspace and its archived snapshots."""
    from unpack.core.workspace_store import WorkspaceStore

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    store = WorkspaceStore()
    try:
        deleted = store.delete_workspace(ws_id)
    except ValueError as exc:
        common.fail_error(str(exc), json_stdout=json_stdout, error_code="INVALID_WORKSPACE_OPERATION")
    finally:
        store.close()

    if not deleted:
        common.fail_error(
            t("ws.not_found", eff, ws_id=ws_id),
            json_stdout=json_stdout,
            code=common.EXIT_NOT_FOUND,
            error_code="WORKSPACE_NOT_FOUND",
        )

    payload = {"deleted": True, "id": ws_id}
    if json_stdout:
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return

    common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('ws.deleted', eff, ws_id=ws_id))}")


@workspace_app.command("export")
def workspace_export(
    ws_id: Annotated[str, typer.Argument(help="Workspace ID to export")],
    out: Annotated[
        Path | None,
        typer.Option("--out", "-o", help="Destination JSON file (omit or use - for stdout)"),
    ] = None,
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Alias for --out (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Export a workspace and all saved samples, runs, and AI analyses to a JSON bundle."""
    from unpack.core.workspace_store import WorkspaceStore

    eff = common.apply_lang(lang)
    dest = out if out is not None else output_json
    to_stdout = dest is None or str(dest) == "-"
    store = WorkspaceStore()
    try:
        try:
            bundle = store.export_workspace_json(ws_id)
        except KeyError:
            common.fail_error(
                t("ws.not_found", eff, ws_id=ws_id),
                json_stdout=to_stdout,
                code=common.EXIT_NOT_FOUND,
                error_code="WORKSPACE_NOT_FOUND",
            )
    finally:
        store.close()

    serialized = json.dumps(bundle, indent=2, ensure_ascii=False)
    if to_stdout:
        print(serialized)
        return

    assert dest is not None
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(serialized, encoding="utf-8")
    common.console.print(f"  [{C_OK}]{g_check()}[/] {safe(t('ws.exported', eff, ws_id=ws_id, path=dest))}")


@workspace_app.command("import")
def workspace_import(
    bundle_file: Annotated[Path, typer.Argument(help="Path to exported workspace JSON file")],
    name: Annotated[
        str | None,
        typer.Option("--name", "-n", help="Optional override name for the imported workspace"),
    ] = None,
    fmt: Annotated[
        str,
        typer.Option("--format", "-F", help="Output format: table | json"),
    ] = "table",
    output_json: Annotated[
        Path | None,
        typer.Option("--json", "-j", help="Output imported workspace metadata as JSON (use - for stdout)"),
    ] = None,
    lang: Annotated[
        str | None,
        typer.Option("--lang", "-L", help="Display language: en | zh | auto"),
    ] = None,
) -> None:
    """Import a workspace snapshot JSON file into a newly restored workspace."""
    from unpack.core.workspace_store import WorkspaceStore

    eff = common.apply_lang(lang)
    json_stdout = fmt.strip().lower() == "json" or (output_json is not None and str(output_json) == "-")
    if not bundle_file.exists():
        common.fail_missing("Bundle", bundle_file, json_stdout=json_stdout)

    try:
        bundle = json.loads(bundle_file.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        common.fail_error(
            t("ws.invalid_bundle", eff, err=str(exc)),
            json_stdout=json_stdout,
            error_code="INVALID_BUNDLE",
        )

    store = WorkspaceStore()
    try:
        try:
            restored = store.import_workspace_json(bundle, name_override=name)
        except ValueError as exc:
            common.fail_error(
                t("ws.invalid_bundle", eff, err=str(exc)),
                json_stdout=json_stdout,
                error_code="INVALID_BUNDLE",
            )
    finally:
        store.close()

    if json_stdout:
        print(json.dumps(restored, indent=2, ensure_ascii=False))
        return

    render_kv_card(
        common.console,
        t("ws.title.imported", eff),
        [
            (t("ws.kv.id", eff), f"[{C_INFO}]{safe(restored['id'])}[/]"),
            (t("ws.kv.name", eff), f"[{C_LABEL}]{safe(restored['name'])}[/]"),
            (
                t("ws.kv.counts", eff),
                t(
                    "ws.counts_val",
                    eff,
                    samples=restored.get("sample_count", 0),
                    runs=restored.get("pipeline_run_count", 0),
                    ai=restored.get("ai_analysis_count", 0),
                ),
            ),
        ],
        border_style=C_OK,
        title_style=f"bold {C_OK}",
    )
    if output_json:
        output_json.parent.mkdir(parents=True, exist_ok=True)
        output_json.write_text(json.dumps(restored, indent=2, ensure_ascii=False), encoding="utf-8")
        common.console.print(f"  [{C_DIM}]{safe(t('cli.saved_to', eff, path=output_json))}[/]")
