"""Shared CLI runtime state, exit codes, error boundaries, and helper utilities."""

from __future__ import annotations

import io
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

APK_ARCHIVE_EXTS: frozenset[str] = frozenset({".apk", ".apks", ".xapk"})
_APK_DEX_RE = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)
_NATURAL_CHUNK_RE = re.compile(r"(\d+)")
_MAX_SINGLE_DEX_BYTES = 128 * 1024 * 1024
_MAX_SPLIT_APK_BYTES = 512 * 1024 * 1024
_MAX_TOTAL_DEX_BYTES = 2 * 1024 * 1024 * 1024

# ── Runtime console state (re-initialized per invocation) ────────────────────
console = create_console(stderr=False)
err_console = create_console(stderr=True)
_QUIET = False


def is_apk_archive_path(path: Path) -> bool:
    """Return True if ``path`` is an existing file with an APK or split-APK bundle suffix."""
    return path.is_file() and path.suffix.lower() in APK_ARCHIVE_EXTS


def dex_natural_sort_key(name: str) -> tuple[Any, ...]:
    """Natural sort key ordering ``classes.dex, classes2.dex, ..., classes10.dex`` numerically."""
    raw = str(name or "").strip()
    split_prefix = ""
    base = raw.rsplit("/", 1)[-1]
    if "__" in base:
        cand_prefix, cand_base = base.split("__", 1)
        if cand_base.lower().endswith(".dex"):
            split_prefix = cand_prefix.lower()
            base = cand_base

    tier_prefix = 0 if not split_prefix else 1
    m = _APK_DEX_RE.match(base)
    if m:
        idx = int(m.group(1)) if m.group(1) else 1
        return (tier_prefix, split_prefix, 0, idx, "")

    chunks: tuple[int | str, ...] = tuple(
        int(tok) if tok.isdigit() else tok.lower()
        for tok in _NATURAL_CHUNK_RE.split(base)
        if tok
    )
    return (tier_prefix, split_prefix, 1, 0, chunks)


def _split_apk_member_sort_key(member_name: str) -> tuple[int, str]:
    base = member_name.rsplit("/", 1)[-1].lower()
    if base in ("base.apk", "base-master.apk"):
        return (0, base)
    if base.startswith(("config.", "split_config.")):
        return (3, base)
    if base.startswith("split_"):
        return (2, base)
    return (1, base)


def _is_safe_archive_member(name: str) -> bool:
    if not name or "\x00" in name or name.endswith("/") or name.startswith(("/", "\\")):
        return False
    norm = name.replace("\\", "/")
    parts = norm.split("/")
    return ".." not in parts and "__MACOSX" not in parts


def _read_bounded_zip_stream(
    zf: zipfile.ZipFile,
    member: str,
    max_bytes: int,
    *,
    target: Path,
    eff: str,
    label: str = "DEX entry",
) -> bytes:
    """Stream a ZIP member in 64 KiB chunks to defeat spoofed-header deflate zip-bombs."""
    chunks: list[bytes] = []
    total = 0
    with zf.open(member, "r") as fp:
        while True:
            buf = fp.read(64 * 1024)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ApkValidationError(
                    f"{label} `{member}` exceeds safety limit ({max_bytes // (1024 * 1024)} MB).",
                    hint=t("err.corrupt_apk_hint", eff, path=target),
                )
            chunks.append(buf)
    return b"".join(chunks)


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
    """Return a single DEX path or naturally sorted non-derived DEX files from a directory."""
    if target.is_dir():
        candidates = [
            p
            for p in target.glob("*.dex")
            if "_repaired" not in p.stem and "_merged" not in p.stem
        ]
        return sorted(candidates, key=lambda p: dex_natural_sort_key(p.name))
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


def count_dex_blobs(target: Path) -> int:
    """Return the number of DEX entries in ``target`` without loading full DEX payloads into RAM."""
    if not target.exists():
        return 0
    if is_apk_archive_path(target):
        if not zipfile.is_zipfile(target):
            return 0
        try:
            with zipfile.ZipFile(target, "r") as zf:
                names = zf.namelist()
                top_dex = [n for n in names if _APK_DEX_RE.match(n)]
                if top_dex:
                    return len(top_dex)
                nested_apks = sorted(
                    (n for n in names if _is_safe_archive_member(n) and n.lower().endswith(".apk")),
                    key=_split_apk_member_sort_key,
                )
                count = 0
                for apk_member in nested_apks:
                    info = zf.getinfo(apk_member)
                    if info.file_size > _MAX_SPLIT_APK_BYTES:
                        continue
                    try:
                        raw_apk = _read_bounded_zip_stream(
                            zf, apk_member, _MAX_SPLIT_APK_BYTES, target=target, eff="en", label="Split APK"
                        )
                        with zipfile.ZipFile(io.BytesIO(raw_apk), "r") as inner_zf:
                            count += sum(1 for n in inner_zf.namelist() if _APK_DEX_RE.match(n))
                    except (zipfile.BadZipFile, ApkValidationError):
                        continue
                return count
        except (zipfile.BadZipFile, OSError):
            return 0
    paths = discover_dex_paths(target)
    if not paths and target.is_dir():
        paths = sorted(target.glob("*.dex"), key=lambda p: dex_natural_sort_key(p.name))
    return len(paths)


def iter_dex_blobs(
    target: Path,
    *,
    json_stdout: bool = False,
    plain_stderr: bool = False,
) -> Iterator[tuple[str, bytes]]:
    """Stream ``(dex_name, raw_bytes)`` one DEX at a time in natural order (``O(1-DEX)`` peak RAM).

    Supports standard ``.apk`` archives, ``.apks`` / ``.xapk`` split-APK bundles, single ``.dex``
    / ``.cdex`` binaries, and directories of DEX files with a 128 MiB per-entry streaming zip-bomb
    guard and a 2 GiB cumulative archive guard.
    """
    eff = get_lang()
    if not target.exists():
        fail_missing("Path", target, json_stdout=json_stdout, plain_stderr=plain_stderr)

    if is_apk_archive_path(target):
        if not zipfile.is_zipfile(target):
            raise ApkValidationError(
                t("err.corrupt_apk", eff, path=target),
                hint=t("err.corrupt_apk_hint", eff, path=target),
            )
        with zipfile.ZipFile(target, "r") as probe_zf:
            all_members = probe_zf.namelist()
            top_dex_names = sorted(
                (n for n in all_members if _APK_DEX_RE.match(n)),
                key=dex_natural_sort_key,
            )
            nested_apk_members = (
                []
                if top_dex_names
                else sorted(
                    (n for n in all_members if _is_safe_archive_member(n) and n.lower().endswith(".apk")),
                    key=_split_apk_member_sort_key,
                )
            )
            split_dex_plan: list[tuple[str, list[tuple[str, str]]]] = []
            if not top_dex_names and nested_apk_members:
                used_public_names: set[str] = set()
                for apk_member in nested_apk_members:
                    raw_split = _read_bounded_zip_stream(
                        probe_zf,
                        apk_member,
                        _MAX_SPLIT_APK_BYTES,
                        target=target,
                        eff=eff,
                        label="Split APK",
                    )
                    try:
                        with zipfile.ZipFile(io.BytesIO(raw_split), "r") as inner_zf:
                            inner_dex = sorted(
                                (n for n in inner_zf.namelist() if _APK_DEX_RE.match(n)),
                                key=dex_natural_sort_key,
                            )
                    except zipfile.BadZipFile:
                        continue
                    if not inner_dex:
                        continue
                    split_stem = re.sub(
                        r"[^A-Za-z0-9._-]+",
                        "_",
                        Path(apk_member.rsplit("/", 1)[-1]).stem,
                    ).strip("_") or "split"
                    mapped: list[tuple[str, str]] = []
                    for dname in inner_dex:
                        pub_name = dname if dname not in used_public_names else f"{split_stem}__{dname}"
                        used_public_names.add(pub_name)
                        mapped.append((dname, pub_name))
                    split_dex_plan.append((apk_member, mapped))

        if not top_dex_names and not split_dex_plan:
            fail_error(
                t("cli.no_dex_found", eff),
                json_stdout=json_stdout,
                plain_stderr=plain_stderr,
                error_code="NO_DEX_FOUND",
            )

        def _stream_archive() -> Iterator[tuple[str, bytes]]:
            total_read = 0
            with zipfile.ZipFile(target, "r") as zf:
                if top_dex_names:
                    for name in top_dex_names:
                        blob = _read_bounded_zip_stream(
                            zf,
                            name,
                            _MAX_SINGLE_DEX_BYTES,
                            target=target,
                            eff=eff,
                            label="DEX entry",
                        )
                        total_read += len(blob)
                        if total_read > _MAX_TOTAL_DEX_BYTES:
                            raise ApkValidationError(
                                f"Total DEX payload exceeds safety limit ({_MAX_TOTAL_DEX_BYTES // (1024 * 1024)} MB).",
                                hint=t("err.corrupt_apk_hint", eff, path=target),
                            )
                        yield name, blob
                else:
                    for apk_member, mapped_entries in split_dex_plan:
                        raw_split = _read_bounded_zip_stream(
                            zf,
                            apk_member,
                            _MAX_SPLIT_APK_BYTES,
                            target=target,
                            eff=eff,
                            label="Split APK",
                        )
                        with zipfile.ZipFile(io.BytesIO(raw_split), "r") as inner_zf:
                            for inner_name, pub_name in mapped_entries:
                                blob = _read_bounded_zip_stream(
                                    inner_zf,
                                    inner_name,
                                    _MAX_SINGLE_DEX_BYTES,
                                    target=target,
                                    eff=eff,
                                    label="DEX entry",
                                )
                                total_read += len(blob)
                                if total_read > _MAX_TOTAL_DEX_BYTES:
                                    raise ApkValidationError(
                                        f"Total DEX payload exceeds safety limit ({_MAX_TOTAL_DEX_BYTES // (1024 * 1024)} MB).",
                                        hint=t("err.corrupt_apk_hint", eff, path=target),
                                    )
                                yield pub_name, blob
                        del raw_split

        return _stream_archive()

    paths = discover_dex_paths(target)
    if not paths and target.is_dir():
        paths = sorted(target.glob("*.dex"), key=lambda p: dex_natural_sort_key(p.name))
    if not paths:
        fail_error(
            t("cli.no_dex_found", eff),
            json_stdout=json_stdout,
            plain_stderr=plain_stderr,
            error_code="NO_DEX_FOUND",
        )

    def _stream_files() -> Iterator[tuple[str, bytes]]:
        total_read = 0
        for p in paths:
            sz = p.stat().st_size
            if sz > _MAX_SINGLE_DEX_BYTES:
                raise ApkValidationError(
                    f"DEX file `{p.name}` exceeds safety limit ({_MAX_SINGLE_DEX_BYTES // (1024 * 1024)} MB).",
                    hint=t("err.corrupt_dex_hint", eff, path=p),
                )
            blob = p.read_bytes()
            total_read += len(blob)
            if total_read > _MAX_TOTAL_DEX_BYTES:
                raise ApkValidationError(
                    f"Total DEX payload exceeds safety limit ({_MAX_TOTAL_DEX_BYTES // (1024 * 1024)} MB).",
                    hint=t("err.corrupt_dex_hint", eff, path=target),
                )
            yield p.name, blob

    return _stream_files()


def load_dex_blobs(
    target: Path,
    *,
    json_stdout: bool = False,
    plain_stderr: bool = False,
) -> list[tuple[str, bytes]]:
    """Load ``(dex_name, raw_bytes)`` pairs from an APK/bundle archive, DEX file, or DEX directory."""
    return list(iter_dex_blobs(target, json_stdout=json_stdout, plain_stderr=plain_stderr))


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
