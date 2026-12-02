from __future__ import annotations

import subprocess
import unittest
from unittest.mock import patch

from frida_guard import (
    extraction_hook_report_ready,
    is_package_process,
    process_identity,
    seccomp_report_ready,
    suspend_process,
)


class ProcessIdentityTests(unittest.TestCase):
    def test_process_identity_reads_cmdline_and_start_time(self) -> None:
        stat_tail = ["S", *(["0"] * 18), "98765"]
        stdout = (
            "com.swhysc.scyd:push\0--service\0\n"
            "123 (com.swhysc.scyd:push) "
            + " ".join(stat_tail)
            + "\n"
        )
        completed = subprocess.CompletedProcess([], 0, stdout=stdout, stderr="")

        with patch("frida_guard.subprocess.run", return_value=completed):
            self.assertEqual(
                process_identity("adb", "device", 123),
                ("com.swhysc.scyd:push", "98765"),
            )

    def test_package_match_accepts_main_and_named_processes(self) -> None:
        self.assertTrue(is_package_process("com.swhysc.scyd", "com.swhysc.scyd"))
        self.assertTrue(is_package_process("com.swhysc.scyd:tools", "com.swhysc.scyd"))
        self.assertFalse(is_package_process("com.swhysc.scyd.other", "com.swhysc.scyd"))

    def test_suspend_refuses_pid_that_does_not_match_package(self) -> None:
        with (
            patch("frida_guard.process_identity", return_value=("com.other.app", "1")),
            patch("frida_guard.adb_signal") as signal,
        ):
            with self.assertRaisesRegex(RuntimeError, "not a verifiable process"):
                suspend_process("adb", "device", 123, "com.swhysc.scyd")
        signal.assert_not_called()

    def test_suspend_stops_only_the_same_verified_process(self) -> None:
        identity = ("com.swhysc.scyd", "98765")
        with (
            patch("frida_guard.process_identity", side_effect=[identity] * 4),
            patch("frida_guard.process_state", side_effect=["R", "T"]),
            patch("frida_guard.adb_signal") as signal,
        ):
            self.assertTrue(
                suspend_process("adb", "device", 123, "com.swhysc.scyd")
            )
        signal.assert_called_once_with("adb", "device", 123, "STOP")

    def test_suspend_rejects_pid_reuse_while_waiting_for_group_stop(self) -> None:
        identity = ("com.swhysc.scyd", "98765")
        reused_identity = ("com.other.app", "12345")
        with (
            patch(
                "frida_guard.process_identity",
                side_effect=[identity, identity, identity, reused_identity],
            ),
            patch("frida_guard.process_state", side_effect=["R", "T"]),
            patch("frida_guard.adb_signal") as signal,
        ):
            with self.assertRaisesRegex(RuntimeError, "changed identity while entering"):
                suspend_process("adb", "device", 123, "com.swhysc.scyd")
        signal.assert_called_once_with("adb", "device", 123, "STOP")

    def test_suspend_rechecks_identity_for_pre_stopped_process(self) -> None:
        identity = ("com.swhysc.scyd", "98765")
        with (
            patch("frida_guard.process_identity", side_effect=[identity, identity]),
            patch("frida_guard.process_state", return_value="T"),
            patch("frida_guard.adb_signal") as signal,
        ):
            self.assertFalse(
                suspend_process("adb", "device", 123, "com.swhysc.scyd")
            )
        signal.assert_not_called()

    def test_suspend_rejects_reused_pid_for_pre_stopped_process(self) -> None:
        identity = ("com.swhysc.scyd", "98765")
        reused_identity = ("com.other.app", "12345")
        with (
            patch(
                "frida_guard.process_identity",
                side_effect=[identity, reused_identity],
            ),
            patch("frida_guard.process_state", return_value="T"),
            patch("frida_guard.adb_signal") as signal,
        ):
            with self.assertRaisesRegex(RuntimeError, "changed identity"):
                suspend_process("adb", "device", 123, "com.swhysc.scyd")
        signal.assert_not_called()


class SeccompReportTests(unittest.TestCase):
    def test_ready_requires_successful_complete_thread_coverage(self) -> None:
        report = {
            "filter_result": 0,
            "total_threads": 8,
            "protected_threads": 8,
            "failed_threads": 0,
        }
        self.assertTrue(seccomp_report_ready(report))

    def test_failed_filter_with_unavailable_thread_count_is_not_ready(self) -> None:
        report = {
            "filter_result": -1,
            "total_threads": 0,
            "protected_threads": 0,
            "failed_threads": 0,
        }
        self.assertFalse(seccomp_report_ready(report))

    def test_incomplete_or_inconsistent_thread_report_is_not_ready(self) -> None:
        self.assertFalse(seccomp_report_ready({"filter_result": 0, "failed_threads": 0}))
        self.assertFalse(
            seccomp_report_ready(
                {
                    "filter_result": 0,
                    "total_threads": 8,
                    "protected_threads": 7,
                    "failed_threads": 0,
                }
            )
        )


class ExtractionHookReportTests(unittest.TestCase):
    def test_arm64_requires_exception_callback(self) -> None:
        self.assertTrue(
            extraction_hook_report_ready(
                {
                    "arch": "arm64",
                    "exception_handler_required": True,
                    "exception_handler_ready": True,
                }
            )
        )
        self.assertFalse(
            extraction_hook_report_ready(
                {
                    "arch": "arm64",
                    "exception_handler_required": True,
                    "exception_handler_ready": False,
                }
            )
        )

    def test_other_supported_architectures_do_not_claim_arm64_callback(self) -> None:
        for arch in ("arm", "x64"):
            with self.subTest(arch=arch):
                self.assertTrue(
                    extraction_hook_report_ready(
                        {
                            "arch": arch,
                            "exception_handler_required": False,
                            "exception_handler_ready": False,
                        }
                    )
                )

    def test_malformed_or_unknown_architecture_report_is_not_ready(self) -> None:
        self.assertFalse(extraction_hook_report_ready({}))
        self.assertFalse(
            extraction_hook_report_ready(
                {
                    "arch": "arm64",
                    "exception_handler_required": 1,
                    "exception_handler_ready": True,
                }
            )
        )
        self.assertFalse(
            extraction_hook_report_ready(
                {
                    "arch": "unknown",
                    "exception_handler_required": False,
                    "exception_handler_ready": False,
                }
            )
        )


if __name__ == "__main__":
    unittest.main()
