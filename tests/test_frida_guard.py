from __future__ import annotations

import subprocess
import unittest
from unittest.mock import patch

from frida_guard import is_package_process, process_identity, suspend_process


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
            patch("frida_guard.process_identity", side_effect=[identity] * 3),
            patch("frida_guard.process_state", side_effect=["R", "T"]),
            patch("frida_guard.adb_signal") as signal,
        ):
            self.assertTrue(
                suspend_process("adb", "device", 123, "com.swhysc.scyd")
            )
        signal.assert_called_once_with("adb", "device", 123, "STOP")


if __name__ == "__main__":
    unittest.main()
