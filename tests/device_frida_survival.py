"""Live Android device smoke verification for guarded Frida spawn, attach, and fallback.

Usage (when a rooted Android device running ``frida-server`` is connected):
    python3 tests/device_frida_survival.py --package com.swhysc.scyd
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

from unpack.engines.frida_engine import FridaEngine
from unpack.engines.frida_guard import AdbProcessController
from unpack.engines.frida_scripts import check_frida_usb_available
from unpack.utils.adb import adb_shell, get_device_serial


@dataclass
class SmokePreflight:
    ready: bool
    serial: str | None = None
    package: str | None = None
    reason: str | None = None


@dataclass
class ModeSmokeResult:
    scenario: str
    passed: bool
    frida_mode_used: str | None = None
    dex_count: int = 0
    diagnostics_count: int = 0
    error: str | None = None


@dataclass
class DeviceSmokeReport:
    preflight: SmokePreflight
    results: list[ModeSmokeResult] = field(default_factory=list)

    @property
    def passed(self) -> bool:
        return self.preflight.ready and bool(self.results) and all(r.passed for r in self.results)

    def to_dict(self) -> dict:
        return {
            "passed": self.passed,
            "preflight": asdict(self.preflight),
            "results": [asdict(r) for r in self.results],
        }


def check_device_smoke_preflight(
    serial: str | None = None,
    package: str | None = None,
) -> SmokePreflight:
    resolved_serial = serial or get_device_serial()
    if not resolved_serial:
        return SmokePreflight(ready=False, reason="no online ADB device connected")

    # Verify Android ActivityManager is responsive (catches wedged system_server)
    try:
        svc_out = adb_shell(resolved_serial, "service check activity", root=False, timeout=5)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        return SmokePreflight(
            ready=False,
            serial=resolved_serial,
            reason=f"failed to query Android ActivityManager ({exc})",
        )
    if "not found" in svc_out.lower() or "found" not in svc_out.lower():
        return SmokePreflight(
            ready=False,
            serial=resolved_serial,
            reason=f"Android ActivityManager unavailable: {svc_out.strip()}",
        )

    frida_ok, _mod, frida_reason = check_frida_usb_available(timeout=3.0)
    if not frida_ok:
        return SmokePreflight(
            ready=False,
            serial=resolved_serial,
            reason=frida_reason or "frida-server unavailable",
        )

    target_pkg = package or os.environ.get("UNPACK_SMOKE_PACKAGE") or "com.swhysc.scyd"
    try:
        pm_out = adb_shell(resolved_serial, f"pm path {target_pkg}", root=False, timeout=8)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        pm_out = ""
    if "package:" not in pm_out:
        return SmokePreflight(
            ready=False,
            serial=resolved_serial,
            package=target_pkg,
            reason=f"target package {target_pkg!r} is not installed on {resolved_serial}",
        )

    return SmokePreflight(ready=True, serial=resolved_serial, package=target_pkg)


def run_device_survival_smoke(
    *,
    serial: str | None = None,
    package: str | None = None,
    wait_seconds: int = 8,
    output_root: Path | None = None,
) -> DeviceSmokeReport:
    preflight = check_device_smoke_preflight(serial=serial, package=package)
    report = DeviceSmokeReport(preflight=preflight)
    if not preflight.ready or not preflight.serial or not preflight.package:
        return report

    dev_serial = preflight.serial
    pkg = preflight.package
    adb_ctrl = AdbProcessController(dev_serial)

    managed_tmp = tempfile.TemporaryDirectory(prefix="unpack_frida_smoke_") if output_root is None else None
    base_dir = output_root or Path(managed_tmp.name)  # type: ignore[union-attr]

    try:
        # Scenario 1: Guarded spawn
        spawn_engine = FridaEngine(
            anti_detect=True,
            wait_seconds=wait_seconds,
            frida_mode="spawn",
        )
        spawn_res = spawn_engine.dump(pkg, base_dir / "spawn", device_serial=dev_serial)
        report.results.append(
            ModeSmokeResult(
                scenario="spawn",
                passed=(spawn_res.frida_mode_used == "spawn" and spawn_res.error is None) or spawn_res.success,
                frida_mode_used=spawn_res.frida_mode_used,
                dex_count=len(spawn_res.dex_files),
                diagnostics_count=len(spawn_res.diagnostics),
                error=spawn_res.error,
            )
        )

        # Scenario 2: Guarded attach on an already-running package group
        adb_ctrl.force_stop(pkg)
        adb_ctrl.launch_package(pkg)
        time.sleep(2.0)
        attach_engine = FridaEngine(
            anti_detect=True,
            wait_seconds=wait_seconds,
            frida_mode="attach",
            allow_spawn_fallback=False,
        )
        attach_res = attach_engine.dump(pkg, base_dir / "attach", device_serial=dev_serial)
        report.results.append(
            ModeSmokeResult(
                scenario="attach",
                passed=(attach_res.frida_mode_used == "attach" and attach_res.error is None) or attach_res.success,
                frida_mode_used=attach_res.frida_mode_used,
                dex_count=len(attach_res.dex_files),
                diagnostics_count=len(attach_res.diagnostics),
                error=attach_res.error,
            )
        )

        # Scenario 3: Attach fallback -> guarded spawn when no live process group exists
        adb_ctrl.force_stop(pkg)
        time.sleep(0.5)
        fallback_engine = FridaEngine(
            anti_detect=True,
            wait_seconds=wait_seconds,
            frida_mode="attach",
            allow_spawn_fallback=True,
        )
        fb_res = fallback_engine.dump(pkg, base_dir / "attach_fallback", device_serial=dev_serial)
        report.results.append(
            ModeSmokeResult(
                scenario="attach_fallback",
                passed=fb_res.frida_mode_used == "attach_fallback_spawn"
                and (fb_res.success or fb_res.error is None),
                frida_mode_used=fb_res.frida_mode_used,
                dex_count=len(fb_res.dex_files),
                diagnostics_count=len(fb_res.diagnostics),
                error=fb_res.error,
            )
        )
    finally:
        adb_ctrl.force_stop(pkg)
        if managed_tmp is not None:
            managed_tmp.cleanup()

    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--serial", "-d", default=None, help="ADB device serial")
    parser.add_argument("--package", "-p", default=None, help="Target package name (default: com.swhysc.scyd)")
    parser.add_argument("--wait", "-t", type=int, default=8, help="Unpack observation seconds per scenario")
    args = parser.parse_args(argv)

    rep = run_device_survival_smoke(serial=args.serial, package=args.package, wait_seconds=args.wait)
    print(json.dumps(rep.to_dict(), indent=2, ensure_ascii=False))
    return 0 if rep.passed else 1


if __name__ == "__main__":
    sys.exit(main())
