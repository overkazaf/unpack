"""Domain renderers for packer scan results and environment diagnostics."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from rich.console import Console

from unpack.cli.format.components import render_header, render_kv_card, render_table
from unpack.cli.format.theme import (
    C_ACCENT,
    C_DIM,
    C_FAIL,
    C_INFO,
    C_LABEL,
    C_OK,
    C_WARN,
    confidence_bar,
    eff_lang,
    g_bullet,
    g_dash,
    is_dumb_term,
    render_severity_badge,
    safe,
    spark_meter,
)
from unpack.i18n import t

_DEX_INDEX_RE = re.compile(r"^classes(\d*)\.dex$", re.IGNORECASE)
_NUM_SPLIT_RE = re.compile(r"(\d+)")


def _dex_natural_key(name: str) -> tuple[Any, ...]:
    base = str(name or "").strip().rsplit("/", 1)[-1]
    prefix = ""
    if "__" in base:
        p_cand, b_cand = base.split("__", 1)
        if b_cand.lower().endswith(".dex"):
            prefix, base = p_cand.lower(), b_cand
    tier = 0 if not prefix else 1
    m = _DEX_INDEX_RE.match(base)
    if m:
        return (tier, prefix, 0, int(m.group(1)) if m.group(1) else 1, "")
    chunks = tuple(int(tok) if tok.isdigit() else tok.lower() for tok in _NUM_SPLIT_RE.split(base) if tok)
    return (tier, prefix, 1, 0, chunks)


def _strip_engine_flag_tokens(flags: list[Any]) -> list[str]:
    out: list[str] = []
    tokens = [str(f).strip() for f in flags if str(f).strip()]
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in ("-e", "--engine"):
            i += 2 if (i + 1 < len(tokens) and not tokens[i + 1].startswith("-")) else 1
            continue
        if tok.startswith(("-e=", "--engine=")):
            i += 1
            continue
        out.append(tok)
        i += 1
    return out


def _format_anti_frida_risk(level: str) -> str:
    norm = (level or "").strip().lower()
    if norm == "extreme":
        return "[badge.critical] EXTREME [/]"
    if norm == "high":
        return "[badge.high]HIGH[/]"
    if norm == "medium":
        return "[badge.medium]MEDIUM[/]"
    return f"[{C_OK}]{safe(norm or 'low')}[/]"


def print_scan_result(
    console: Console,
    result: Any,
    apk_path: Path | None = None,
    *,
    lang: str | None = None,
) -> None:
    """Render primary packer detection summary card.

    Preserves status tokens ``DETECTED``, ``POSSIBLE``, and ``NO PACKER``
    in English mode for backward compatibility with scripts and tests.
    """
    eff = eff_lang(lang)
    sep = " - " if is_dumb_term() else " · "
    raw_fw = (
        getattr(result, "detected_frameworks", None)
        or getattr(result, "framework", None)
        or getattr(result, "detected_framework", None)
    )
    framework = ", ".join(str(x) for x in raw_fw) if isinstance(raw_fw, (list, tuple)) else raw_fw
    raw_obfs = getattr(result, "native_obfuscators", None) or []
    native_obf_str = (
        f"[{C_DIM}]{sep}[/]".join(f"[{C_WARN}]{safe(x)}[/]" for x in raw_obfs)
        if isinstance(raw_obfs, (list, tuple))
        else (f"[{C_WARN}]{safe(raw_obfs)}[/]" if raw_obfs else "")
    )
    anti_frida = str(getattr(result, "anti_frida_risk", None) or "").strip().lower()

    if result.packer_name:
        level_val = getattr(result.protection_level, "value", str(result.protection_level))
        level_color = {
            "none": C_OK,
            "dex_encryption": C_WARN,
            "function_extraction": C_WARN,
            "vmp": C_FAIL,
            "dex2c": C_FAIL,
            "unknown": C_DIM,
        }.get(level_val, C_DIM)

        rows: list[tuple[str, str]] = []
        if apk_path:
            rows.append((t("fmt.target", eff), f"[path]{safe(apk_path.name)}[/]"))
        packer_display = f"[{C_ACCENT} bold]{safe(result.packer_name)}[/]"
        if getattr(result, "packer_version", None):
            packer_display += f"  [{C_INFO}]{safe(result.packer_version)}[/]"
        rows.append((t("fmt.packer", eff), packer_display))
        rows.append((t("fmt.protection", eff), f"[{level_color} bold]{safe(level_val)}[/]"))
        rows.append((t("fmt.confidence", eff), f"{confidence_bar(result.confidence)}  {result.confidence:.0%}"))

        if getattr(result, "risk_score", None) is not None:
            r_score = int(result.risk_score)
            r_color = C_FAIL if r_score >= 60 else C_WARN if r_score >= 30 else C_OK
            meter = spark_meter(r_score / 100.0, width=10, invert=True)
            rows.append((t("fmt.risk_score", eff), f"{meter}  [{r_color}]{r_score}/100[/]"))

        if anti_frida:
            rows.append((t("fmt.anti_frida", eff), _format_anti_frida_risk(anti_frida)))

        if framework:
            rows.append((t("fmt.framework", eff), f"[{C_INFO}]{safe(framework)}[/]"))

        if native_obf_str:
            rows.append((t("fmt.native_obf", eff), native_obf_str))

        if result.matched_signatures:
            sigs = f"[{C_DIM}]{sep}[/]".join(
                f"[{C_INFO}]{safe(s)}[/]" for s in result.matched_signatures
            )
            rows.append((t("fmt.signatures", eff), sigs))

        rec_engine = getattr(result, "recommended_engine", None)
        rec_flags = getattr(result, "recommended_flags", None) or []
        if rec_engine:
            strat = f"[{C_OK}]{safe(rec_engine)}[/]"
            if rec_flags:
                strat += f" [{C_DIM}]({safe(' '.join(rec_flags))})[/]"
            rows.append((t("fmt.strategy", eff), strat))

        if result.confidence >= 0.2:
            title = t("fmt.detected", eff)
            border = C_OK
            title_style = f"bold {C_OK}"
        else:
            title = t("fmt.possible", eff)
            border = C_WARN
            title_style = f"bold {C_WARN}"

        render_kv_card(console, title, rows, border_style=border, title_style=title_style)
    else:
        rows = []
        if apk_path:
            rows.append((t("fmt.target", eff), f"[path]{safe(apk_path.name)}[/]"))
        if framework:
            rows.append((t("fmt.framework", eff), f"[{C_INFO}]{safe(framework)}[/]"))
        if native_obf_str:
            rows.append((t("fmt.native_obf", eff), native_obf_str))
        if anti_frida and anti_frida not in ("low", "none"):
            rows.append((t("fmt.anti_frida", eff), _format_anti_frida_risk(anti_frida)))
        status_txt = result.details or t("fmt.no_packer_default", eff)
        if eff == "zh" and status_txt in ("No known packer detected", "No known packer signatures found"):
            status_txt = t("fmt.no_packer_default", "zh")
        rows.append((t("fmt.status", eff), f"[{C_DIM}]{safe(status_txt)}[/]"))
        render_kv_card(console, t("fmt.no_packer", eff), rows, border_style=C_DIM, title_style=C_DIM)


def print_batch_scan_summary(
    console: Console,
    summary: dict[str, Any],
    *,
    lang: str | None = None,
) -> None:
    """Render high-density Batch APK Triage Summary card and verdict table."""
    eff = eff_lang(lang)
    total = int(summary.get("total") or 0)
    packed = int(summary.get("packed_count") or 0)
    clean = int(summary.get("clean_count") or 0)
    errors = int(summary.get("error_count") or 0)
    top_packers = summary.get("top_packers") or {}
    packed_ratio = (packed / total) if total else 0.0

    rows: list[tuple[str, str]] = [
        (t("fmt.batch.directory", eff), f"[path]{safe(summary.get('directory', ''))}[/]"),
        (t("fmt.batch.total", eff), f"[{C_INFO}]{total:,}[/]"),
        (
            t("fmt.batch.packed", eff),
            f"{spark_meter(packed_ratio, width=10, invert=True)}  [{C_WARN if packed else C_DIM}]{packed:,}[/] ({packed_ratio:.0%})",
        ),
        (t("fmt.batch.clean", eff), f"[{C_OK}]{clean:,}[/]"),
    ]
    if errors:
        rows.append((t("fmt.batch.errors", eff), f"[{C_FAIL}]{errors:,}[/]"))
    if top_packers:
        dist_str = ", ".join(f"{safe(k)} ({v})" for k, v in list(top_packers.items())[:5])
        rows.append((t("fmt.batch.top_packers", eff), f"[{C_ACCENT}]{dist_str}[/]"))

    render_kv_card(
        console,
        t("fmt.title.batch_card", eff),
        rows,
        border_style=C_INFO,
        title_style=f"bold {C_INFO}",
    )

    items = summary.get("results") or []
    dash = g_dash()
    if items:
        t_rows: list[list[str]] = []
        for item in items[:100]:
            if item.get("error"):
                t_rows.append(
                    [
                        f"[path]{safe(item.get('file', ''))}[/]",
                        render_severity_badge("fail"),
                        f"[{C_FAIL}]{safe(item['error'])[:60]}[/]",
                        dash,
                        dash,
                        dash,
                    ]
                )
                continue
            pname = item.get("packer_name")
            conf = float(item.get("confidence") or 0.0)
            prot = str(item.get("protection_level") or "none")
            rec_eng = str(item.get("recommended_engine") or "offline")
            rec_flags = " ".join(_strip_engine_flag_tokens(item.get("recommended_flags") or []))
            strat = f"{rec_eng} {rec_flags}".strip()
            if pname:
                verdict = f"[{C_WARN} bold]{safe(t('fmt.detected', eff))}[/]"
                p_cell = f"[{C_ACCENT}]{safe(pname)}[/]"
                conf_cell = f"{confidence_bar(conf, width=8)} {conf:.0%}"
            else:
                verdict = f"[{C_DIM}]{safe(t('fmt.no_packer', eff))}[/]"
                p_cell = f"[{C_DIM}]{dash}[/]"
                conf_cell = f"[{C_DIM}]{dash}[/]"
            t_rows.append(
                [
                    f"[path]{safe(item.get('file', ''))}[/]",
                    verdict,
                    p_cell,
                    safe(prot),
                    conf_cell,
                    f"[{C_INFO}]{safe(strat)}[/]",
                ]
            )
        caption = (
            t("fmt.showing_n_of", eff, shown=100, total=len(items))
            if len(items) > 100
            else None
        )
        render_table(
            console,
            [
                (t("fmt.file", eff), {"min_width": 18}),
                (t("fmt.col.verdict", eff), {"width": 11}),
                (t("fmt.col.packer", eff), {}),
                (t("fmt.col.protection", eff), {}),
                (t("fmt.col.confidence", eff), {"width": 14}),
                (t("fmt.col.strategy", eff), {}),
            ],
            t_rows,
            title=t("fmt.title.batch_table", eff, count=len(items)),
            caption=caption,
        )


def print_verbose(console: Console, result: Any, *, lang: str | None = None) -> None:
    """Render detailed scan breakdown: confidence weights, evidence, SOs, DEXs, candidates."""
    eff = eff_lang(lang)
    dash = g_dash()
    bullet = g_bullet()
    if result.score_breakdown:
        rows: list[list[str]] = []
        for b in result.score_breakdown:
            mx = float(b.get("max") or 0.0)
            sc = float(b.get("score") or 0.0)
            ratio = (sc / mx) if mx > 0 else 0.0
            hit = f"[{C_OK}]HIT[/]" if b.get("matched") else f"[{C_DIM}]{dash}[/]"
            rows.append(
                [
                    hit,
                    safe(b.get("dimension", "")),
                    confidence_bar(ratio, width=10),
                    f"[{C_INFO}]{sc:.1f}[/][{C_DIM}]/{mx:.1f}[/]",
                ]
            )
        total = sum(float(b.get("score") or 0.0) for b in result.score_breakdown)
        total_max = sum(float(b.get("max") or 0.0) for b in result.score_breakdown)
        rows.append(
            [
                "",
                f"[{C_LABEL}]{safe(t('fmt.total', eff))}[/]",
                confidence_bar(total / total_max if total_max else 0.0, width=10),
                f"[{C_LABEL}]{total:.1f}[/][{C_DIM}]/{total_max:.1f}[/]",
            ]
        )
        render_table(
            console,
            [
                (t("fmt.col.hit", eff), {"width": 4}),
                (t("fmt.col.dimension", eff), {}),
                (t("fmt.col.weight", eff), {"width": 12}),
                (t("fmt.col.score", eff), {"justify": "right"}),
            ],
            rows,
            title=t("fmt.title.confidence", eff),
        )

    evidence = getattr(result, "evidence", None) or []
    if evidence:
        ev_rows: list[list[str]] = []
        for item in evidence[:20]:
            d = item.to_dict() if hasattr(item, "to_dict") else (item if isinstance(item, dict) else {})
            ev_rows.append(
                [
                    safe(d.get("dimension", "")),
                    f"[{C_INFO}]{safe(d.get('indicator') or d.get('matched_value') or '')}[/]",
                    f"{float(d.get('weight', 0)):.1f}",
                    safe(d.get("reason") or d.get("detail") or ""),
                ]
            )
        render_table(
            console,
            [
                (t("fmt.col.dimension", eff), {}),
                (t("fmt.col.indicator", eff), {}),
                (t("fmt.col.weight", eff), {"justify": "right"}),
                (t("fmt.col.detail", eff), {}),
            ],
            ev_rows,
            title=t("fmt.title.evidence", eff, count=len(evidence)),
        )

    if result.all_so_files:
        so_rows: list[list[str]] = []
        suspicious_kw = (
            "secure", "protect", "shield", "safe", "guard", "crypt",
            "hook", "jiagu", "shell", "sec", "vmp", "dex",
        )
        for so in result.all_so_files[:30]:
            name = so.rsplit("/", 1)[-1]
            is_susp = any(k in name.lower() for k in suspicious_kw)
            badge = f"[{C_WARN}]SUSPECT[/]" if is_susp else f"[{C_DIM}]lib[/]"
            style = C_WARN if is_susp else C_DIM
            so_rows.append([badge, f"[{style}]{safe(so)}[/]"])
        caption = (
            t("fmt.showing_n_of", eff, shown=30, total=len(result.all_so_files))
            if len(result.all_so_files) > 30
            else None
        )
        render_table(
            console,
            [(t("fmt.col.flag", eff), {"width": 9}), (t("fmt.col.library_path", eff), {})],
            so_rows,
            title=t("fmt.title.native_libs", eff, count=len(result.all_so_files)),
            caption=caption,
        )

    if result.all_dex_info:
        sorted_dex_info = sorted(
            result.all_dex_info,
            key=lambda entry: _dex_natural_key(str(entry.get("name") or "")),
        )
        dex_rows: list[list[str]] = []
        for d in sorted_dex_info:
            size_kb = float(d.get("size_kb") or 0.0)
            classes = int(d.get("classes") or 0)
            tiny = size_kb < 50 and classes < 10
            flag = f"[{C_WARN}]STUB?[/]" if tiny else f"[{C_DIM}]ok[/]"
            dex_rows.append(
                [
                    safe(d.get("name", "")),
                    f"{size_kb:.0f} KB",
                    f"{classes:,}",
                    flag,
                ]
            )
        render_table(
            console,
            [
                (t("fmt.col.dex", eff), {}),
                (t("fmt.col.size", eff), {"justify": "right"}),
                (t("fmt.col.classes", eff), {"justify": "right"}),
                (t("fmt.col.note", eff), {"width": 8}),
            ],
            dex_rows,
            title=t("fmt.title.dex_files", eff, count=len(sorted_dex_info)),
        )

    native_obfs = getattr(result, "native_obfuscators", None) or []
    if native_obfs:
        obf_rows = [[f"[{C_WARN}]{bullet}[/]", f"[{C_WARN}]{safe(item)}[/]"] for item in native_obfs[:20]]
        render_table(
            console,
            [("", {"width": 2}), (t("fmt.col.obfuscator", eff), {})],
            obf_rows,
            title=t("fmt.title.native_obf_verbose", eff, count=len(native_obfs)),
        )

    if result.suspicious_assets:
        asset_rows = [[f"[{C_WARN}]{bullet}[/]", f"[{C_WARN}]{safe(a)}[/]"] for a in result.suspicious_assets[:20]]
        render_table(
            console,
            [("", {"width": 2}), (t("fmt.col.asset_path", eff), {})],
            asset_rows,
            title=t("fmt.title.suspicious_assets", eff, count=len(result.suspicious_assets)),
        )

    if result.app_class:
        console.print(f"  [{C_LABEL}]{safe(t('fmt.app_class', eff))}[/] [{C_INFO}]{safe(result.app_class)}[/]")

    anomalies = getattr(result, "heuristic_anomalies", None) or []
    if anomalies:
        for a in anomalies:
            console.print(f"  [{C_WARN}]![/] {safe(a)}")

    if result.all_candidates and len(result.all_candidates) > 1:
        cand_rows = [
            [
                safe(c.get("name", "")),
                f"{float(c.get('score', 0)):.1f}",
                safe(", ".join(c.get("signatures") or [])),
            ]
            for c in result.all_candidates
        ]
        render_table(
            console,
            [
                (t("fmt.col.candidate", eff), {}),
                (t("fmt.col.score", eff), {"justify": "right"}),
                (t("fmt.col.signatures", eff), {}),
            ],
            cand_rows,
            title=t("fmt.title.all_candidates", eff),
        )


def print_doctor_report(
    console: Console,
    report: dict[str, Any],
    *,
    lang: str | None = None,
) -> None:
    """Render environment & device diagnostics."""
    eff = eff_lang(lang)
    dumb = is_dumb_term()
    dash = "-" if dumb else "—"
    sep = "-" if dumb else "·"
    bullet = ">" if dumb else "▸"
    overall = str(report.get("overall_status") or "ok")
    render_header(
        console,
        t("fmt.title.doctor", eff),
        subtitle=f"v{report.get('unpack_version', '?')} {sep} Python {report.get('python_version', '?')}",
        meta=t("fmt.doctor.status_meta", eff, status=overall.upper()),
    )

    checks = report.get("checks") or []
    if checks:
        rows: list[list[str]] = []
        hints: list[str] = []
        for chk in checks:
            st = str(chk.get("status") or "info").lower()
            rows.append(
                [
                    render_severity_badge(st),
                    safe(chk.get("category", "")),
                    safe(chk.get("name", "")),
                    safe(chk.get("version") or dash),
                    safe(chk.get("summary") or chk.get("message") or ""),
                ]
            )
            rem = chk.get("remediation") or chk.get("hint")
            if rem and st in ("warn", "fail") and rem not in hints:
                hints.append(str(rem))
        render_table(
            console,
            [
                (t("fmt.col.status", eff), {"width": 6}),
                (t("fmt.col.category", eff), {}),
                (t("fmt.col.check", eff), {}),
                (t("fmt.col.version", eff), {}),
                (t("fmt.col.details", eff), {}),
            ],
            rows,
            title=t("fmt.title.env_checks", eff),
        )
        if hints:
            console.print(f"\n[{C_LABEL}]{safe(t('fmt.title.remediation', eff))}[/]")
            for h in hints:
                console.print(f"  [{C_INFO}]{bullet}[/] {safe(h)}")

    devices = report.get("devices") or []
    if devices:
        yes_str = t("fmt.yes", eff)
        no_str = t("fmt.no", eff)
        ready_str = t("fmt.ready", eff)
        dev_rows = [
            [
                safe(d.get("serial", "")),
                safe(d.get("model") or dash),
                safe(d.get("android_version") or d.get("api_level") or dash),
                f"[{C_OK}]{safe(yes_str)}[/]" if d.get("rooted") or d.get("root") else f"[{C_DIM}]{safe(no_str)}[/]",
                f"[{C_OK}]{safe(ready_str)}[/]" if (d.get("frida_server_running") or d.get("frida_server")) else f"[{C_DIM}]{dash}[/]",
            ]
            for d in devices
        ]
        render_table(
            console,
            [
                (t("fmt.col.serial", eff), {}),
                (t("fmt.col.model", eff), {}),
                (t("fmt.col.android", eff), {}),
                (t("fmt.col.root", eff), {"width": 6}),
                (t("fmt.col.frida", eff), {"width": 7}),
            ],
            dev_rows,
            title=t("fmt.title.adb_devices", eff, count=len(devices)),
        )
    else:
        console.print(f"\n  [{C_DIM}]{safe(t('fmt.doctor.no_devices', eff))}[/]")

    engines = report.get("engines") or []
    if engines:
        eng_ready = t("fmt.engine_ready", eff)
        eng_unavail = t("fmt.engine_unavail", eff)
        eng_rows = [
            [
                f"[{C_LABEL}]{safe(e.get('name', ''))}[/]",
                f"[{C_OK}]{safe(eng_ready)}[/]" if e.get("available") else f"[{C_WARN}]{safe(eng_unavail)}[/]",
                safe(e.get("reason") or t("fmt.ready", eff)),
            ]
            for e in engines
        ]
        render_table(
            console,
            [
                (t("fmt.col.engine", eff), {"width": 10}),
                (t("fmt.col.state", eff), {"width": 13}),
                (t("fmt.col.notes", eff), {}),
            ],
            eng_rows,
            title=t("fmt.title.engines", eff),
        )
