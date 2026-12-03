"""Host & live-device tests for the Frida spawn/attach/fallback smoke harness."""

from __future__ import annotations

import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from device_frida_survival import (
    SmokePreflight,
    check_device_smoke_preflight,
    run_device_survival_smoke,
)

from unpack.engines.base import DumpResult, EngineType


class TestSmokePreflightAndOrchestration:
    def test_preflight_detects_missing_activity_service(self):
        with patch("device_frida_survival.get_device_serial", return_value="SER-1"), \
             patch("device_frida_survival.adb_shell", return_value="Service activity: not found"):
            pf = check_device_smoke_preflight()
        assert pf.ready is False
        assert pf.reason and "ActivityManager unavailable" in pf.reason

    def test_smoke_orchestrates_spawn_attach_and_attach_fallback(self, tmp_path: Path):
        fake_dex = tmp_path / "classes.dex"
        fake_dex.write_bytes(b"dex\n035\x00" + b"\x00" * 120)

        outcomes = [
            DumpResult(
                engine=EngineType.FRIDA,
                dex_files=[fake_dex],
                success=True,
                frida_mode_used="spawn",
                diagnostics=[{"category": "guard"}],
            ),
            DumpResult(
                engine=EngineType.FRIDA,
                dex_files=[fake_dex],
                success=True,
                frida_mode_used="attach",
                diagnostics=[{"category": "guard"}],
            ),
            DumpResult(
                engine=EngineType.FRIDA,
                dex_files=[fake_dex],
                success=True,
                frida_mode_used="attach_fallback_spawn",
                diagnostics=[{"category": "guard"}],
            ),
        ]

        fake_ctrl = MagicMock()
        with patch(
            "device_frida_survival.check_device_smoke_preflight",
            return_value=SmokePreflight(ready=True, serial="SER-1", package="com.swhysc.scyd"),
        ), patch(
            "device_frida_survival.AdbProcessController",
            return_value=fake_ctrl,
        ), patch(
            "device_frida_survival.FridaEngine.dump",
            side_effect=outcomes,
        ), patch("device_frida_survival.time.sleep"):
            report = run_device_survival_smoke(output_root=tmp_path / "smoke_out")

        assert report.passed is True
        assert [r.scenario for r in report.results] == ["spawn", "attach", "attach_fallback"]
        assert [r.frida_mode_used for r in report.results] == [
            "spawn",
            "attach",
            "attach_fallback_spawn",
        ]


@pytest.mark.skipif(
    os.environ.get("UNPACK_DEVICE_SMOKE") != "1",
    reason="Set UNPACK_DEVICE_SMOKE=1 with a rooted Android device + frida-server to run live smoke",
)
def test_live_device_frida_survival_smoke():
    pf = check_device_smoke_preflight()
    if not pf.ready:
        pytest.skip(f"Device smoke preflight not ready: {pf.reason}")
    report = run_device_survival_smoke(serial=pf.serial, package=pf.package)
    assert report.passed, f"Live device smoke failed: {report.to_dict()}"
