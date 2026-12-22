"""Shared CLI runtime state, exit codes, error boundaries, and helper utilities."""

from __future__ import annotations

import json
import re
import struct
import sys
import time as _time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any, NoReturn

import click
import typer
from rich.progress import Progress, SpinnerColumn, TextColumn

from unpack.cli.format import (
    C_DIM,
    C_INFO,
    create_console,
    render_error,
    safe,
)
from unpack.core.errors import ApkValidationError, UnpackError
from unpack.i18n import get_lang, set_lang, t
from unpack.logging_config import get_logger

logger = get_logger(__name__)

# ── Exit Codes (public contract — do not change) ─────────────────────────────
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_NO_DEVICE = 2
EXIT_NO_PACKER = 3
EXIT_DUMP_FAILED = 4
EXIT_NOT_FOUND = 5

CONFIDENCE_HIDE_THRESHOLD = 0.1
CONFIDENCE_POSSIBLE_THRESHOLD = 0.2

_APK_DEX_RE = re.compile(r"^classes\d*\.dex$")
_MAX_SINGLE_DEX_BYTES = 128 * 1024 * 1024
_MAX_TOTAL_DEX_BYTES = 512 * 1024 * 1024

# ── Runtime console state (re-initialized per invocation) ────────────────────
console = create_console(stderr=False)
err_console = create_console(stderr=True)
_QUIET = False


def configure_consoles(*, no_color: bool = False, quiet: bool = False) -> None:
    """Re-initialize stdout and stderr Rich consoles for the active CLI invocation."""
    global console, err_console, _QUIET
    _QUIET = quiet
    console = create_console(stderr=False, no_color=no_color, quiet=quiet)
    err_console = create_console(stderr=True, no_color=no_color, quiet=quiet)


def is_quiet() -> bool:
    """Return True when the current CLI invocation runs in ``--quiet`` mode."""
    return _QUIET


def apply_lang(lang: str | None) -> str:
    """Apply an explicit per-command language override if provided, returning active lang."""
    if lang is not None:
        return set_lang(lang)
    return get_lang()


def gate_low_confidence(result: Any, verbose: bool) -> Any:
    """Suppress sub-10% confidence detections unless ``--verbose``."""
    from unpack.core.scanner import ScanResult

    if result.packer_name and result.confidence < CONFIDENCE_HIDE_THRESHOLD and not verbose:
        obfs = list(getattr(result, "native_obfuscators", None) or [])
        return ScanResult(
            details="No high-confidence packer detected (use -v for low-confidence matches)",
            detected_frameworks=list(getattr(result, "detected_frameworks", None) or []),
            native_obfuscators=obfs,
            anti_frida_risk="medium" if obfs else "low",
        )
    return result


def discover_dex_paths(target: Path) -> list[Path]:
    """Return a single DEX path or sorted non-derived DEX files from a directory."""
    if target.is_dir():
        return [
            p
            for p in sorted(target.glob("*.dex"))
            if "_repaired" not in p.stem and "_merged" not in p.stem
        ]
    return [target]


def parse_method_spec(spec: str | None) -> tuple[str, str] | None:
    """Parse ``ClassName::methodName`` or smali ``Lcom/pkg/Cls;->method(...)V``."""
    if not spec:
        return None
    raw = spec.strip()
    sep: str | None = None
    for candidate in ("::", "->", "#"):
        if candidate in raw:
            sep = candidate
            break
    if sep is None:
        return None
    cls_part, meth_part = raw.split(sep, 1)
    cls_part = cls_part.strip()
    meth_part = meth_part.strip()
    if "(" in meth_part:
        meth_part = meth_part.split("(", 1)[0].strip()
    if not cls_part or not meth_part:
        return None
    return cls_part, meth_part


def load_dex_blobs(
    target: Path,
    *,
    json_stdout: bool = False,
    plain_stderr: bool = False,
) -> list[tuple[str, bytes]]:
    """Load ``(dex_name, raw_bytes)`` pairs from an APK archive, DEX file, or DEX directory."""
    eff = get_lang()
    if not target.exists():
        fail_missing("Path", target, json_stdout=json_stdout, plain_stderr=plain_stderr)

    if target.is_file() and target.suffix.lower() == ".apk":
        if not zipfile.is_zipfile(target):
            raise ApkValidationError(
                t("err.corrupt_apk", eff, path=target),
                hint=t("err.corrupt_apk_hint", eff, path=target),
            )
        blobs: list[tuple[str, bytes]] = []
        total_read = 0
        with zipfile.ZipFile(target, "r") as zf:
            names = sorted(n for n in zf.namelist() if _APK_DEX_RE.match(n))
            for name in names:
                with zf.open(name, "r") as fp:
                    chunk = fp.read(_MAX_SINGLE_DEX_BYTES + 1)
                if len(chunk) > _MAX_SINGLE_DEX_BYTES:
                    raise ApkValidationError(
                        f"DEX entry `{name}` exceeds safety limit ({_MAX_SINGLE_DEX_BYTES // (1024 * 1024)} MB).",
                        hint=t("err.corrupt_apk_hint", eff, path=target),
                    )
                total_read += len(chunk)
                if total_read > _MAX_TOTAL_DEX_BYTES:
                    raise ApkValidationError(
                        f"Total DEX payload exceeds safety limit ({_MAX_TOTAL_DEX_BYTES // (1024 * 1024)} MB).",
                        hint=t("err.corrupt_apk_hint", eff, path=target),
                    )
                blobs.append((name, chunk))
        if not blobs:
            fail_error(
                t("cli.no_dex_found", eff),
                json_stdout=json_stdout,
                plain_stderr=plain_stderr,
                error_code="NO_DEX_FOUND",
            )
        return blobs

    paths = discover_dex_paths(target)
    if not paths and target.is_dir():
        paths = sorted(target.glob("*.dex"))
    if not paths:
        fail_error(
            t("cli.no_dex_found", eff),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            error_code="NO_DEX_FOUND",
        )
    return [(p.name, p.read_bytes()) for p in paths]


def fail_missing(
    label: str,
    path: Path,
    *,
    json_stdout: bool = False,
    plain_stderr: bool = False,
    hint: str | None = None,
) -> NoReturn:
    """Render a missing-target error and exit with ``EXIT_NOT_FOUND``."""
    eff = get_lang()
    msg = t("cli.not_found", eff, label=label, path=path)
    resolved_hint = hint or t("cli.not_found_hint", eff)
    if json_stdout:
        payload: dict[str, Any] = {
            "error": f"{label} not found: {path}",
            "code": "FILE_NOT_FOUND",
            "exit_code": EXIT_NOT_FOUND,
            "hint": hint or t("cli.not_found_hint", "en"),
        }
        print(json.dumps(payload, ensure_ascii=False))
    elif plain_stderr:
        print(f"Error: {msg}\nHint: {resolved_hint}", file=sys.stderr)
    else:
        render_error(
            console,
            msg,
            hint=resolved_hint,
            code="FILE_NOT_FOUND",
            lang=eff,
        )
    raise typer.Exit(EXIT_NOT_FOUND)


def fail_error(
    msg: str,
    *,
    json_stdout: bool = False,
    plain_stderr: bool = False,
    detail: str | None = None,
    hint: str | None = None,
    code: int = EXIT_ERROR,
    error_code: str | None = None,
) -> NoReturn:
    """Render an actionable CLI error and exit with ``code``."""
    eff = get_lang()
    if json_stdout:
        payload: dict[str, Any] = {
            "error": msg,
            "code": error_code or "CLI_ERROR",
            "exit_code": code,
        }
        if detail:
            payload["detail"] = detail
        if hint:
            payload["hint"] = hint
        print(json.dumps(payload, ensure_ascii=False))
    elif plain_stderr:
        line = f"Error: {msg}"
        if detail:
            line += f" ({detail})"
        if hint:
            line += f"\nHint: {hint}"
        print(line, file=sys.stderr)
    else:
        render_error(
            console,
            msg,
            detail=detail,
            hint=hint,
            code=error_code,
            lang=eff,
        )
    raise typer.Exit(code)


def handle_cli_exception(
    exc: BaseException,
    *,
    target: Path | None = None,
    json_stdout: bool = False,
    plain_stderr: bool = False,
    default_hint: str | None = None,
) -> NoReturn:
    """Translate unexpected runtime/parsing exceptions into actionable diagnostics."""
    if isinstance(exc, (typer.Exit, click.exceptions.Exit, KeyboardInterrupt, SystemExit)):
        raise exc

    eff = get_lang()
    target_str = str(target) if target is not None else "<target>"

    if isinstance(exc, UnpackError):
        fail_error(
            exc.message,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=exc.hint or default_hint,
            code=exc.exit_code,
            error_code=exc.code.value,
        )

    if isinstance(exc, FileNotFoundError):
        missing_path = Path(exc.filename) if getattr(exc, "filename", None) else (target or Path(target_str))
        fail_missing(
            "File",
            missing_path,
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=default_hint,
        )

    if isinstance(exc, IsADirectoryError):
        fail_error(
            t("err.expected_file", eff, path=target_str),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=default_hint or t("err.expected_file_hint", eff, path=target_str),
            code=EXIT_ERROR,
            error_code="EXPECTED_FILE",
        )

    if isinstance(exc, NotADirectoryError):
        fail_error(
            t("err.expected_dir", eff, path=target_str),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=default_hint or t("err.expected_dir_hint", eff, path=target_str),
            code=EXIT_ERROR,
            error_code="EXPECTED_DIRECTORY",
        )

    if isinstance(exc, PermissionError):
        fail_error(
            t("err.permission", eff, path=target_str),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=default_hint or t("err.permission_hint", eff, path=target_str),
            code=EXIT_ERROR,
            error_code="PERMISSION_DENIED",
        )

    if isinstance(exc, zipfile.BadZipFile):
        fail_error(
            t("err.corrupt_apk", eff, path=target_str),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            detail=str(exc),
            hint=default_hint or t("err.corrupt_apk_hint", eff, path=target_str),
            code=EXIT_ERROR,
            error_code="INVALID_APK",
        )

    if isinstance(exc, (ValueError, struct.error, EOFError)):
        is_dex = target is not None and target.suffix.lower() in (".dex", ".cdex")
        if is_dex or "dex" in str(exc).lower():
            fail_error(
                t("err.corrupt_dex", eff, detail=str(exc)),
                json_stdout=json_stdout,
                plain_stderr=plain_stderr,
                hint=default_hint or t("err.corrupt_dex_hint", eff, path=target_str),
                code=EXIT_ERROR,
                error_code="INVALID_DEX",
            )
        fail_error(
            str(exc) or "Invalid input",
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            hint=default_hint,
            code=EXIT_ERROR,
            error_code="INVALID_INPUT",
        )

    logger.debug("Unhandled CLI exception on %s", target_str, exc_info=True)
    fail_error(
        str(exc) or exc.__class__.__name__,
        json_stdout=json_stdout,
        plain_stderr=plain_stderr,
        hint=default_hint,
        code=EXIT_ERROR,
        error_code="INTERNAL_ERROR",
    )


@contextmanager
def spinner(msg: str, show_time: bool = True, enabled: bool = True) -> Iterator[None]:
    """Display a transient stderr spinner when running interactively."""
    if not enabled or _QUIET or not err_console.is_terminal:
        yield
        return
    t0 = _time.monotonic()
    with Progress(
        SpinnerColumn("dots12"),
        TextColumn(f"[{C_INFO}]{{task.description}}[/]"),
        console=err_console,
        transient=True,
    ) as progress:
        progress.add_task(msg, total=None)
        yield
    if show_time:
        elapsed = _time.monotonic() - t0
        if elapsed > 0.5:
            err_console.print(f"  [{C_DIM}]{safe(t('cli.done_in', get_lang(), elapsed=elapsed))}[/]")


def next_steps_for_scan(apk: Path, result: Any) -> list[tuple[str, str]]:
    """Build context-aware runnable next-step CLI commands after ``unpack scan``."""
    eff = get_lang()
    lf = " --lang zh" if eff == "zh" else ""
    if not result.packer_name:
        return [
            (f"unpack inspect {apk}{lf}", t("cli.next.inspect_apk", eff)),
            (f"unpack ioc {apk}{lf}", t("cli.next.inspect_ioc", eff)),
            (f"unpack pipeline {apk} --mode offline --execute{lf}", t("pipe.cmd.offline_alt", eff)),
        ]
    level = getattr(result.protection_level, "value", str(result.protection_level))
    if level == "function_extraction":
        return [
            (f"unpack dump {apk} --deep --explain{lf}", t("cli.next.explain_pipeline", eff)),
            (f"unpack dump {apk} --deep{lf}", t("cli.next.dump_deep", eff)),
            (f"unpack inspect {apk}{lf}", t("cli.next.inspect_profile", eff)),
        ]
    if level in ("vmp", "dex2c"):
        return [
            (f"unpack inspect {apk}{lf}", t("cli.next.inspect_elf", eff)),
            (f"unpack vmp {apk}{lf}", t("cli.next.verify_vmp", eff)),
            (f"unpack dump {apk} --explain{lf}", t("cli.next.explain_pipeline", eff)),
        ]
    return [
        (f"unpack dump {apk} --explain{lf}", t("cli.next.explain_pipeline", eff)),
        (f"unpack dump {apk}{lf}", t("cli.next.dump_full", eff)),
        (f"unpack scan {apk} -F html -o scan.html{lf}", t("cli.next.export_html", eff)),
    ]


# ── Core Service Adapters ────────────────────────────────────────────────────


def run_doctor_dict(
    check_devices: bool = True,
    device_serial: str | None = None,
) -> dict[str, Any]:
    """Run environment diagnostics via ``unpack.core.doctor.run_doctor``."""
    from unpack.core.doctor import run_doctor

    res = run_doctor(check_devices=check_devices, device_serial=device_serial)
    return res.to_dict() if hasattr(res, "to_dict") else dict(res)


def inspect_apk_dict(apk: Path) -> dict[str, Any]:
    """Run static APK inspection via ``unpack.core.inspector.ApkInspector``."""
    from unpack.core.inspector import ApkInspector

    res = ApkInspector().inspect(apk)
    return res.to_dict() if hasattr(res, "to_dict") else dict(res)


def inspect_dex_dict(
    dex_path: Path,
    *,
    show_packages: bool = False,
    show_classes: bool = False,
    class_filter: str | None = None,
    query: str = "",
    package_filter: str = "",
    health_filter: str = "",
    limit: int = 100,
    method_target: str | None = None,
    max_insns: int = 500,
) -> dict[str, Any]:
    """Run static DEX inspection via ``unpack.analysis.dex_inspector.DexInspector``."""
    from unpack.analysis.dex_inspector import DexInspector

    insp = DexInspector.from_file(dex_path)
    overview = insp.summary().to_dict()
    out: dict[str, Any] = {"overview": overview}
    if show_packages:
        out["packages"] = [p.to_dict() for p in insp.package_tree()]
    if show_classes:
        eff_query = query or (class_filter or "")
        page = insp.list_classes(
            query=eff_query,
            package=package_filter,
            health=health_filter,
            limit=limit,
        )
        p_dict = page.to_dict()
        out["classes"] = p_dict.get("classes") or p_dict.get("items") or []
    if class_filter and not show_classes:
        detail = insp.inspect_class(class_filter)
        if detail:
            out["class_detail"] = detail.to_dict()
    parsed_method = parse_method_spec(method_target)
    if parsed_method is not None:
        cls_name, meth_name = parsed_method
        dis = insp.disassemble_method(cls_name, meth_name, max_insns=max_insns)
        if dis:
            out["disasm"] = dis.to_dict()
    return out
