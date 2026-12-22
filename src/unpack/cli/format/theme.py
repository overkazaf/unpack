"""Semantic Rich theme, console factory, and formatting primitives for UNPACK CLI."""

from __future__ import annotations

import os
from typing import Any

from rich.console import Console
from rich.markup import escape
from rich.theme import Theme

from unpack.i18n import get_lang, resolve_lang

# ── Semantic Color Tokens (safe on both dark & light terminals) ──────────────
C_OK = "green"
C_FAIL = "red"
C_WARN = "yellow"
C_INFO = "cyan"
C_DIM = "dim"
C_ACCENT = "magenta"
C_HEADER = "bold cyan"
C_LABEL = "bold"

UNPACK_THEME = Theme(
    {
        "ok": C_OK,
        "fail": C_FAIL,
        "warn": C_WARN,
        "info": C_INFO,
        "accent": C_ACCENT,
        "muted": C_DIM,
        "label": C_LABEL,
        "header": C_HEADER,
        "cmd": "bold cyan",
        "path": "cyan",
        "border": "dim",
        "addr": "dim cyan",
        "mnemonic": "bold cyan",
        "badge.critical": "bold white on red",
        "badge.high": "bold red",
        "badge.medium": "bold yellow",
        "badge.low": "cyan",
        "badge.info": "dim",
        "badge.pass": "bold green",
        "badge.fail": "bold red",
    }
)


def is_dumb_term() -> bool:
    """Return True when ``TERM=dumb`` requires pure ASCII degradation."""
    return os.environ.get("TERM", "").strip().lower() == "dumb"


def g_dash() -> str:
    return "-" if is_dumb_term() else "—"


def g_dot() -> str:
    return "-" if is_dumb_term() else "·"


def g_ellipsis() -> str:
    return "..." if is_dumb_term() else "…"


def g_bullet() -> str:
    return ">" if is_dumb_term() else "▸"


def g_check() -> str:
    return "[OK]" if is_dumb_term() else "✓"


def g_cross() -> str:
    return "[X]" if is_dumb_term() else "✗"


def g_info() -> str:
    return "[i]" if is_dumb_term() else "ℹ"


def g_warn() -> str:
    return "[!]" if is_dumb_term() else "⚠"


def g_arrow() -> str:
    return "->" if is_dumb_term() else "→"


def g_star() -> str:
    return "*" if is_dumb_term() else "★"


def g_active() -> str:
    return "*" if is_dumb_term() else "●"


def create_console(
    *,
    stderr: bool = False,
    no_color: bool = False,
    quiet: bool = False,
    width: int | None = None,
) -> Console:
    """Create a themed Console respecting NO_COLOR, TERM=dumb, and --no-color."""
    dumb = is_dumb_term()
    env_no_color = bool(os.environ.get("NO_COLOR"))
    disable_color = no_color or env_no_color or dumb
    return Console(
        stderr=stderr,
        theme=UNPACK_THEME,
        no_color=disable_color,
        color_system=None if disable_color else "auto",
        safe_box=dumb,
        highlight=False,
        quiet=quiet,
        width=width,
    )


_DUMB_ASCII_TRANSLATION = str.maketrans(
    {
        "—": "-",
        "–": "-",
        "·": "-",
        "…": "...",
        "▸": ">",
        "→": "->",
        "✓": "[OK]",
        "✗": "[X]",
        "ℹ": "[i]",
        "⚠": "[!]",
        "★": "*",
        "●": "*",
    }
)


def safe(value: Any) -> str:
    """Escape Rich markup characters in untrusted strings (and degrade decorative glyphs on TERM=dumb)."""
    if value is None:
        return ""
    text = str(value)
    if is_dumb_term():
        text = text.translate(_DUMB_ASCII_TRANSLATION)
    return escape(text)


def format_bytes(size: int | float | None) -> str:
    """Format byte counts into concise human-readable units."""
    if size is None:
        return "-" if is_dumb_term() else "—"
    n = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(n) < 1024.0 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024.0
    return f"{size} B"


def confidence_bar(
    value: float,
    width: int = 20,
    *,
    ascii_only: bool | None = None,
) -> str:
    """Render a clamped proportional bar with semantic threshold coloring."""
    clamped = max(0.0, min(1.0, float(value)))
    filled = int(round(clamped * width))
    if clamped >= 0.6:
        color = C_OK
    elif clamped >= 0.3:
        color = C_WARN
    else:
        color = C_FAIL
    use_ascii = is_dumb_term() if ascii_only is None else ascii_only
    on_ch, off_ch = ("#", "-") if use_ascii else ("█", "░")
    return f"[{color}]{on_ch * filled}[/][{C_DIM}]{off_ch * (width - filled)}[/]"


def spark_meter(
    value: float,
    width: int = 10,
    *,
    invert: bool = False,
    ascii_only: bool | None = None,
) -> str:
    """Render a compact proportional meter; ``invert=True`` colors high ratios as high-risk."""
    clamped = max(0.0, min(1.0, float(value)))
    filled = int(round(clamped * width))
    if invert:
        color = C_FAIL if clamped >= 0.6 else C_WARN if clamped >= 0.3 else C_OK
    else:
        color = C_OK if clamped >= 0.6 else C_WARN if clamped >= 0.3 else C_FAIL
    use_ascii = is_dumb_term() if ascii_only is None else ascii_only
    on_ch, off_ch = ("#", "-") if use_ascii else ("█", "░")
    return f"[{color}]{on_ch * filled}[/][{C_DIM}]{off_ch * (width - filled)}[/]"


def render_severity_badge(level: str) -> str:
    """Render a compact severity or status badge."""
    norm = (level or "info").strip().lower()
    mapping = {
        "critical": "[badge.critical] CRIT [/]",
        "high": "[badge.high]HIGH[/]",
        "medium": "[badge.medium]MED[/]",
        "low": "[badge.low]LOW[/]",
        "info": "[badge.info]INFO[/]",
        "pass": "[badge.pass]PASS[/]",
        "ok": "[badge.pass]OK[/]",
        "warn": "[badge.medium]WARN[/]",
        "fail": "[badge.fail]FAIL[/]",
    }
    return mapping.get(norm, f"[{C_DIM}]{safe(norm.upper())}[/]")


def render_health_badge(health: str) -> str:
    """Render a semantic DEX class/method health indicator preserving exact label text."""
    raw = (health or "normal").strip()
    norm = raw.lower()
    if norm in ("normal", "ok"):
        return f"[{C_OK}]{safe(raw)}[/]"
    if norm == "nop":
        return f"[{C_WARN}]{safe(raw)}[/]"
    if norm in ("vmp_stub", "vmp"):
        return f"[badge.fail]{safe(raw)}[/]"
    if norm == "native":
        return f"[{C_ACCENT}]{safe(raw)}[/]"
    return f"[{C_DIM}]{safe(raw)}[/]"


def eff_lang(lang: str | None) -> str:
    """Resolve effective locale for rendering helpers."""
    return resolve_lang(lang) if lang is not None else get_lang()

