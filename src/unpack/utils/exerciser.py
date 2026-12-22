from __future__ import annotations

import re
import shlex
import subprocess
import time
from dataclasses import dataclass

from unpack.logging_config import get_logger
from unpack.utils.adb import adb_run, adb_shell
from unpack.utils.apk import (
    validate_component_name,
    validate_intent_action,
    validate_package_name,
)

log = get_logger(__name__)

_WM_SIZE_RE = re.compile(r"(\d{3,5})x(\d{3,5})")


@dataclass
class ExerciseResult:
    actions_performed: int = 0
    duration_seconds: float = 0.0
    components_triggered: int = 0
    broadcasts_sent: int = 0
    foreground_recoveries: int = 0


_INTERACTION_SEQUENCE = [
    "input swipe 500 1500 500 500 300",
    "input swipe 500 500 500 1500 300",
    "input tap 540 960",
    "input keyevent KEYCODE_BACK",
    "input keyevent KEYCODE_MENU",
    "input tap 540 400",
    "input swipe 200 960 800 960 200",
]


def scale_interactions_for_screen(width: int, height: int) -> list[str]:
    """Scale the baseline 1080x1920 touch gesture coordinates to ``width`` x ``height``."""
    w = max(240, int(width))
    h = max(320, int(height))

    def sx(x: int) -> int:
        return max(1, min(w - 1, round(x * w / 1080)))

    def sy(y: int) -> int:
        return max(1, min(h - 1, round(y * h / 1920)))

    return [
        f"input swipe {sx(500)} {sy(1500)} {sx(500)} {sy(500)} 300",
        f"input swipe {sx(500)} {sy(500)} {sx(500)} {sy(1500)} 300",
        f"input tap {sx(540)} {sy(960)}",
        "input keyevent KEYCODE_BACK",
        "input keyevent KEYCODE_MENU",
        f"input tap {sx(540)} {sy(400)}",
        f"input swipe {sx(200)} {sy(960)} {sx(800)} {sy(960)} 200",
    ]


class AppExerciser:
    def __init__(
        self,
        rounds: int = 3,
        delay: float = 2.0,
        *,
        components: list[dict] | None = None,
        broadcast_actions: list[str] | None = None,
        ensure_foreground: bool = False,
        screen_size: tuple[int, int] | None = None,
    ):
        self._rounds = rounds
        self._delay = delay
        self._components = list(components) if components else []
        self._broadcast_actions = list(broadcast_actions) if broadcast_actions else []
        self._ensure_foreground = ensure_foreground
        self._screen_size = screen_size

    def exercise(self, serial: str, package_name: str) -> ExerciseResult:
        # package_name originates from untrusted APK metadata and is part of
        # this engine's public contract -- validate up front before any ADB
        # activity/broadcast/foreground commands are assembled.
        validate_package_name(package_name)

        t0 = time.monotonic()
        actions = 0
        components_triggered = 0
        broadcasts_sent = 0
        foreground_recoveries = 0

        sequence = (
            scale_interactions_for_screen(*self._screen_size)
            if self._screen_size is not None
            else _INTERACTION_SEQUENCE
        )

        for _round_idx in range(self._rounds):
            if self._ensure_foreground and self._recover_foreground_if_needed(serial, package_name):
                foreground_recoveries += 1

            for comp in self._components:
                if self.trigger_component(serial, package_name, comp):
                    components_triggered += 1
                    actions += 1
                    if self._delay > 0:
                        time.sleep(self._delay)

            for bcast_action in self._broadcast_actions:
                if self.send_broadcast(serial, package_name, bcast_action):
                    broadcasts_sent += 1
                    actions += 1
                    if self._delay > 0:
                        time.sleep(self._delay)

            for action in sequence:
                self._run_action(serial, package_name, action)
                actions += 1
                time.sleep(self._delay)

        return ExerciseResult(
            actions_performed=actions,
            duration_seconds=time.monotonic() - t0,
            components_triggered=components_triggered,
            broadcasts_sent=broadcasts_sent,
            foreground_recoveries=foreground_recoveries,
        )

    def detect_screen_size(self, serial: str) -> tuple[int, int] | None:
        """Query ``wm size`` on ``serial`` and return ``(width, height)`` if available."""
        try:
            out = adb_shell(serial, "wm size 2>/dev/null", timeout=5, root=False)
        except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError):
            return None
        matches = _WM_SIZE_RE.findall(out)
        if not matches:
            return None
        # Prefer Override size (last match) over Physical size
        w_raw, h_raw = matches[-1]
        return int(w_raw), int(h_raw)

    def trigger_component(self, serial: str, package_name: str, component: dict) -> bool:
        """Safely start/trigger an Android Activity, Service, Receiver, or Provider."""
        validate_package_name(package_name)
        comp_type = str(component.get("type") or "").strip().lower()
        raw_name = str(component.get("name") or "").strip()
        if not raw_name or comp_type not in ("activity", "service", "receiver", "provider"):
            return False
        try:
            safe_comp = validate_component_name(raw_name, allow_relative=True)
        except ValueError as exc:
            log.debug("AppExerciser skipped invalid component %r: %s", raw_name, exc)
            return False

        target = safe_comp if "/" in safe_comp else f"{package_name}/{safe_comp}"
        safe_target = shlex.quote(target)
        authority = safe_comp.split("/", 1)[-1].lstrip(".")
        safe_uri = shlex.quote(f"content://{authority}")

        try:
            if comp_type == "activity":
                adb_run(serial, "shell", "am", "start", "-W", "-n", safe_target, timeout=10)
            elif comp_type == "service":
                adb_run(serial, "shell", "am", "startservice", "-n", safe_target, timeout=10)
            elif comp_type == "receiver":
                adb_run(serial, "shell", "am", "broadcast", "-n", safe_target, timeout=10)
            elif comp_type == "provider":
                adb_run(serial, "shell", "content", "query", "--uri", safe_uri, timeout=10)
            return True
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError, ValueError) as exc:
            log.debug("AppExerciser component trigger failed (%s %s): %s", comp_type, target, exc)
            return False

    def send_broadcast(self, serial: str, package_name: str, action: str) -> bool:
        """Send an explicit package-scoped broadcast action safely."""
        validate_package_name(package_name)
        try:
            safe_action = validate_intent_action(action)
        except ValueError as exc:
            log.debug("AppExerciser skipped invalid broadcast action %r: %s", action, exc)
            return False
        try:
            adb_run(
                serial,
                "shell",
                "am",
                "broadcast",
                "-a",
                shlex.quote(safe_action),
                "-p",
                shlex.quote(package_name),
                timeout=10,
            )
            return True
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError, ValueError) as exc:
            log.debug("AppExerciser broadcast failed (%s): %s", safe_action, exc)
            return False

    def _recover_foreground_if_needed(self, serial: str, package_name: str) -> bool:
        safe_pkg = shlex.quote(package_name)
        try:
            top_out = adb_shell(
                serial,
                "dumpsys activity activities 2>/dev/null | grep -E 'mResumedActivity|topResumedActivity' || true",
                timeout=5,
                root=False,
            )
            if f"{package_name}/" in top_out:
                return False
            adb_run(
                serial,
                "shell",
                f"monkey -p {safe_pkg} -c android.intent.category.LAUNCHER 1",
                timeout=10,
            )
            return True
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError, ValueError) as exc:
            log.debug("AppExerciser foreground check/recovery failed for %s: %s", package_name, exc)
            return False

    def _run_action(self, serial: str, package_name: str, action: str):
        try:
            adb_run(serial, "shell", action, timeout=10)
        except (subprocess.TimeoutExpired, subprocess.CalledProcessError, OSError, ValueError) as exc:
            log.debug("AppExerciser action failed (%s): %s", action, exc)

