from __future__ import annotations

import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

from unpack.core.scanner import ProtectionLevel, ScanResult
from unpack.engines.base import BaseEngine, DumpOptions, DumpResult, EngineType
from unpack.engines.ebpf_engine import EbpfEngine
from unpack.engines.frida_engine import FridaEngine
from unpack.engines.memory_engine import MemoryEngine
from unpack.logging_config import get_logger
from unpack.utils.apk import get_package_name, validate_package_name

log = get_logger(__name__)

_ENGINE_PRIORITY: dict[ProtectionLevel, list[EngineType]] = {
    ProtectionLevel.NONE: [EngineType.FRIDA, EngineType.EBPF, EngineType.MEMORY],
    ProtectionLevel.DEX_ENCRYPTION: [EngineType.EBPF, EngineType.FRIDA, EngineType.MEMORY],
    ProtectionLevel.FUNCTION_EXTRACTION: [EngineType.EBPF, EngineType.FRIDA, EngineType.MEMORY],
    ProtectionLevel.VMP: [EngineType.EBPF, EngineType.FRIDA],
    ProtectionLevel.DEX2C: [EngineType.EBPF, EngineType.FRIDA],
    ProtectionLevel.UNKNOWN: [EngineType.EBPF, EngineType.FRIDA, EngineType.MEMORY],
}


class Dispatcher:
    def __init__(
        self,
        quiet: bool = False,
        on_event: Callable[[str, str], None] | None = None,
    ):
        self._quiet = quiet
        self._on_event = on_event
        self._engines: dict[EngineType, BaseEngine] = {
            EngineType.EBPF: EbpfEngine(),
            EngineType.FRIDA: FridaEngine(),
            EngineType.MEMORY: MemoryEngine(),
        }

    @staticmethod
    def recommend_plan(scan_result: ScanResult) -> dict[str, Any]:
        """Compute a packer- and anti-Frida-aware dynamic unpacking strategy plan."""
        level = scan_result.protection_level
        anti_frida = getattr(scan_result, "anti_frida_risk", "low") or "low"
        base_priority = list(_ENGINE_PRIORITY.get(level, [EngineType.EBPF, EngineType.FRIDA, EngineType.MEMORY]))

        # When extreme RASP/anti-Frida self-protection is present (e.g., Promon SHIELD,
        # DexProtector, LIAPP, AppSealing), out-of-process eBPF and /proc/<pid>/mem
        # outrank in-process Frida DBI to prevent early process self-termination.
        if anti_frida == "extreme" and EngineType.FRIDA in base_priority:
            non_frida = [e for e in base_priority if e != EngineType.FRIDA]
            if EngineType.MEMORY not in non_frida and level not in (ProtectionLevel.VMP, ProtectionLevel.DEX2C):
                non_frida.append(EngineType.MEMORY)
            effective_order = [*non_frida, EngineType.FRIDA]
        else:
            effective_order = base_priority

        requires_deep = level == ProtectionLevel.FUNCTION_EXTRACTION
        requires_native_re = level in (ProtectionLevel.VMP, ProtectionLevel.DEX2C) or bool(
            getattr(scan_result, "native_obfuscators", None)
        )
        return {
            "packer_name": scan_result.packer_name,
            "protection_level": level.value,
            "anti_frida_risk": anti_frida,
            "engine_order": [e.value for e in effective_order],
            "recommended_engine": getattr(scan_result, "recommended_engine", effective_order[0].value),
            "recommended_flags": list(getattr(scan_result, "recommended_flags", [])),
            "requires_deep_invoke": requires_deep,
            "requires_native_re": requires_native_re,
            "rationale": getattr(scan_result, "strategy_reason", ""),
        }

    def _emit(self, level: str, plain: str, rich_msg: str | None = None) -> None:
        del rich_msg
        if level == "warn":
            log.warning("%s", plain)
        else:
            log.info("%s", plain)
        if self._on_event is not None:
            self._on_event(level, plain)
        elif not self._quiet:
            sys.stdout.write(f"  {plain}\n")
            sys.stdout.flush()

    def dispatch(
        self,
        apk: Path,
        scan_result: ScanResult,
        output_dir: Path,
        device_serial: str | None = None,
        force_engine: str | None = None,
        timeout: int | None = None,
        anti_detect: bool = True,
        frida_mode: str = "spawn",
    ) -> DumpResult:
        norm_frida_mode = (frida_mode or "spawn").strip().lower()
        if norm_frida_mode not in ("spawn", "attach"):
            return DumpResult(
                engine=EngineType.FRIDA,
                error=f"Unsupported Frida mode: {frida_mode!r} (expected 'spawn' or 'attach')",
            )

        package_name = get_package_name(apk)
        if not package_name:
            return DumpResult(
                engine=EngineType.FRIDA,
                error="Could not extract package name from APK",
            )

        # package_name comes straight from an untrusted APK's manifest. This
        # is the single chokepoint every engine.dump() call flows through, so
        # validating here protects all engines even if a malicious APK's
        # package name contains shell metacharacters (e.g. "com.evil;reboot").
        try:
            validate_package_name(package_name)
        except ValueError as exc:
            return DumpResult(
                engine=EngineType.FRIDA,
                error=f"Refusing to dispatch: {exc}",
            )

        self._emit("info", f"Package: {package_name}", f"  Package: [cyan]{package_name}[/]")

        anti_frida_risk = getattr(scan_result, "anti_frida_risk", "low") or "low"
        if scan_result.protection_level in (ProtectionLevel.VMP, ProtectionLevel.DEX2C):
            warn_plain = (
                f"{scan_result.protection_level.value} protection detected — "
                "full automatic unpack is unlikely. Attempting partial dump."
            )
            self._emit(
                "warn",
                warn_plain,
                f"  [yellow]Warning:[/] {warn_plain}",
            )
        if anti_frida_risk in ("high", "extreme") and not anti_detect:
            self._emit(
                "warn",
                (
                    f"Protector {scan_result.packer_name or 'target'} exhibits {anti_frida_risk} "
                    "anti-Frida/seccomp risk while anti_detect=False; prefer eBPF/memory or enable anti_detect."
                ),
            )

        options = DumpOptions(
            timeout=timeout,
            anti_detect=anti_detect,
            frida_mode=norm_frida_mode,
        )
        for eng in self._engines.values():
            if hasattr(eng, "configure"):
                eng.configure(options)

        if force_engine:
            try:
                engine_type = EngineType(force_engine.lower())
            except ValueError:
                return DumpResult(
                    engine=EngineType.FRIDA,
                    error=f"Unknown engine: {force_engine}",
                )
            return self._run_engine(engine_type, package_name, output_dir, device_serial)

        plan = self.recommend_plan(scan_result)
        priority = [EngineType(v) for v in plan["engine_order"]]

        last_failure: DumpResult | None = None
        tried: set[EngineType] = set()
        skipped_reasons: list[str] = []

        # Try engines in priority order; if all fail/unavailable, allow Memory as last-resort partial fallback
        candidate_order = list(priority)
        if EngineType.MEMORY not in candidate_order:
            candidate_order.append(EngineType.MEMORY)

        for idx, engine_type in enumerate(candidate_order):
            is_last_resort = idx >= len(priority)
            engine = self._engines.get(engine_type)
            if not engine:
                continue
            if not engine.is_available():
                reason = getattr(engine, "unavailable_reason", None) or "unavailable"
                skipped_reasons.append(f"{engine_type.value}: {reason}")
                self._emit(
                    "warn",
                    f"Engine {engine_type.value} skipped ({reason})",
                    f"  [dim]Skip {engine_type.value}: {reason}[/]",
                )
                continue

            tried.add(engine_type)
            if is_last_resort:
                self._emit(
                    "warn",
                    f"All primary engines failed/unavailable; falling back to {engine_type.value} (root /proc/pid/mem scan)...",
                    f"  [yellow]Fallback:[/] using [green]{engine_type.value}[/] for partial memory dump",
                )
            else:
                self._emit("info", f"Engine: {engine_type.value}", f"  Engine: [green]{engine_type.value}[/]")

            res = engine.dump(package_name, output_dir, device_serial)
            if res.success or res.dex_files:
                return res
            last_failure = res
            self._emit(
                "warn",
                f"Engine {engine_type.value} failed ({res.error or 'no DEX captured'}); trying next available engine...",
                f"  [yellow]Fallback:[/] {engine_type.value} failed, trying next engine...",
            )

        if last_failure is not None:
            return last_failure

        detail = "; ".join(skipped_reasons) if skipped_reasons else "install frida and connect a rooted device"
        return DumpResult(
            engine=EngineType.FRIDA,
            error=f"No available engine — {detail}",
        )

    def _run_engine(
        self,
        engine_type: EngineType,
        package_name: str,
        output_dir: Path,
        device_serial: str | None,
    ) -> DumpResult:
        engine = self._engines.get(engine_type)
        if not engine:
            return DumpResult(
                engine=engine_type,
                error=f"Engine {engine_type.value} is not registered",
            )
        if not engine.is_available():
            reason = getattr(engine, "unavailable_reason", None)
            msg = f"Engine {engine_type.value} is not available"
            if reason:
                msg = f"{msg}: {reason}"
            return DumpResult(
                engine=engine_type,
                error=msg,
            )
        self._emit(
            "info",
            f"Engine: {engine_type.value} (forced)",
            f"  Engine: [green]{engine_type.value}[/] (forced)",
        )
        return engine.dump(package_name, output_dir, device_serial)
