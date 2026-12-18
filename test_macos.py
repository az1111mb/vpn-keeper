"""Offline checks for the macOS adapter. No tunnel is created."""

import base64
import contextlib
import io
import os
import signal
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import build_macos
import macos


class MacTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.pid = self.root / "openconnect.pid"
        for obj, name, value in [
            (macos, "PID", self.pid),
            (macos.core, "CONFIG_UID", os.getuid()),
        ]:
            change = patch.object(obj, name, value)
            change.start()
            self.addCleanup(change.stop)

    def test_auth_channels_and_process_confirmation(self):
        cfg = (
            "test.invalid",
            "sample-user",
            "dummy-pass",
            base64.b32encode(b"1234567890" * 2).decode(),
        )

        def simulate(cmd, **kw):
            self.assertNotIn(cfg[0], repr(cmd))
            self.assertNotIn(cfg[1], repr(cmd))
            self.assertNotIn(cfg[2], repr(cmd))
            self.assertNotIn(cfg[3], repr(kw))
            self.assertEqual(
                os.read(kw["pass_fds"][0], 4096),
                b"server=test.invalid\nuser=sample-user\n",
            )
            self.assertEqual(kw["input"], b"dummy-pass\n287082\n")
            self.assertIn("--non-inter", cmd)
            self.assertIn("--background", cmd)
            self.assertIn("--passwd-on-stdin", cmd)
            self.pid.write_text("42\n")
            return subprocess.CompletedProcess(cmd, 0)

        with (
            patch.object(macos.core, "_config", return_value=cfg),
            patch.object(macos, "client", return_value=macos.CLIENTS[0]),
            patch.object(macos, "managed_pid", side_effect=[None, 42]),
            patch.object(macos.time, "time", return_value=59),
            patch.object(macos.time, "sleep") as sleep,
            patch.object(macos.subprocess, "run", side_effect=simulate),
            contextlib.redirect_stdout(io.StringIO()) as log,
        ):
            self.assertEqual(macos.start(), 0)
        sleep.assert_called_once_with(2)
        for value in (*cfg, "287082"):
            self.assertNotIn(value, log.getvalue())

    def test_no_second_start(self):
        with (
            patch.object(macos, "managed_pid", return_value=42),
            patch.object(macos.core, "_config") as read,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(macos.start(), 0)
            read.assert_not_called()

    def test_never_signal_unrelated_process(self):
        self.pid.write_text("42\n")
        self.pid.chmod(0o600)
        for cmd in (
            "0 S /bin/other",
            f"0 S {macos.CLIENTS[0]} --background",
            f"501 S {macos.CLIENTS[0]} --background --pid-file={self.pid}",
        ):
            with (
                patch.object(
                    macos.subprocess,
                    "run",
                    return_value=subprocess.CompletedProcess([], 0, cmd, ""),
                ),
                patch.object(os, "kill") as kill,
                self.assertRaises(RuntimeError),
            ):
                macos.stop()
            kill.assert_not_called()

    def test_refuse_dangerous_pid(self):
        for value in ("0", "1", "-1", "bad", "2" * 20):
            self.pid.write_text(value)
            self.pid.chmod(0o600)
            with self.assertRaises(ValueError):
                macos.managed_pid()

    def test_down_uses_graceful_signal(self):
        self.pid.write_text("42\n")
        self.pid.chmod(0o600)
        owned = subprocess.CompletedProcess(
            [], 0, f"0 S {macos.CLIENTS[0]} --background --pid-file={self.pid}", ""
        )
        gone = subprocess.CompletedProcess([], 1, "", "")
        with (
            patch.object(macos.subprocess, "run", side_effect=[owned, gone]),
            patch.object(os, "kill") as kill,
            contextlib.redirect_stdout(io.StringIO()),
        ):
            self.assertEqual(macos.stop(), 0)
        kill.assert_called_once_with(42, signal.SIGINT)

    def test_release_allowlist(self):
        archive = self.root / "vpn-keeper"
        build_macos.build(archive)
        with zipfile.ZipFile(archive) as z:
            self.assertEqual(set(z.namelist()), {"__main__.py", "vpn_keeper.py"})
            self.assertIsNone(z.testzip())
        self.assertTrue(os.access(archive, os.X_OK))


if __name__ == "__main__":
    unittest.main()
