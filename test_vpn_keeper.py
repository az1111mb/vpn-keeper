"""Offline regression tests. No Cisco process, real configuration or network."""

import base64
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import vpn_keeper as keeper


class KeeperTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        cfg = base / "config"
        cfg.mkdir(mode=0o700)
        state = base / "state"
        values = {
            "host": "test.invalid",
            "username": "sample",
            "password": "a b ",
            "totp_secret": base64.b32encode(b"1234567890" * 2).decode(),
        }
        paths = {name: cfg / name for name in values}
        for name, value in values.items():
            path = paths[name]
            path.write_text(value + "\n")
            path.chmod(0o600)
        config = patch.multiple(
            keeper,
            CONFIG_DIR=cfg,
            CONFIG_UID=os.getuid(),
            STATE_DIR=state,
            HOLD_FILE=state / "hold",
            LOCK_PATH=base / "lock",
            HOST_FILE=paths["host"],
            USER_FILE=paths["username"],
            PASS_FILE=paths["password"],
            SECRET_FILE=paths["totp_secret"],
        )
        config.start()
        self.addCleanup(config.stop)
        process = patch.object(keeper.subprocess, "run")
        self.run_cli = process.start()
        self.addCleanup(process.stop)

    def test_public_totp_vectors(self):
        key = keeper._config()[-1]
        for when, code in [
            (59, "287082"),
            (1111111109, "081804"),
            (2000000000, "279037"),
        ]:
            self.assertEqual(keeper._totp(key, when), code)

    def test_auth_only_via_stdin_and_no_echo(self):
        def fake(cmd, **kwargs):
            if cmd[-1] == "state":
                return subprocess.CompletedProcess(cmd, 0, "state: Disconnected", "")
            self.assertEqual(cmd, [str(keeper.VPN_BIN), "-s"])
            self.assertEqual(
                kwargs["input"], "connect test.invalid\nsample\na b \n287082\ny\n"
            )
            return subprocess.CompletedProcess(
                cmd, 1, "notice: sample 287082", "error: test.invalid a b "
            )

        self.run_cli.side_effect = fake
        with (
            patch.object(keeper.time, "time", return_value=59),
            patch.object(keeper.time, "sleep") as sleep,
        ):
            ok, msg = keeper.connect()
        sleep.assert_called_once_with(2)
        self.assertFalse(ok)
        for value in ("sample", "287082", "test.invalid", "a b "):
            self.assertNotIn(value, msg)

    def test_pause_survives_and_resume_serializes(self):
        with patch.object(keeper, "vpn_state", return_value="disconnected"):
            self.assertTrue(keeper.disconnect(pause=True)[0])
            self.assertFalse(keeper.connect()[0])
            self.run_cli.assert_not_called()
        with patch.object(keeper, "vpn_state", return_value="connected"):
            self.assertTrue(keeper.connect(resume=True)[0])
            self.assertFalse(keeper.is_held())
            self.assertTrue(keeper.disconnect()[0])
            self.run_cli.assert_not_called()

    def test_state_errors_do_not_start_auth(self):
        for result in (
            subprocess.CompletedProcess([], 1, "state: Disconnected", ""),
            subprocess.CompletedProcess([], 0, "state: Connecting", ""),
            subprocess.CompletedProcess([], 0, "", ""),
        ):
            self.run_cli.reset_mock()
            self.run_cli.return_value = result
            self.assertFalse(keeper.connect()[0])
            self.assertEqual(self.run_cli.call_count, 1)

    def test_unknown_is_not_disconnected(self):
        self.run_cli.side_effect = subprocess.TimeoutExpired("vpn", 20)
        self.assertFalse(keeper.disconnect(pause=True)[0])
        self.assertTrue(keeper.is_held())

    def test_status_omits_network_details(self):
        self.run_cli.return_value = subprocess.CompletedProcess(
            [], 0, "state: Connected\nServer Address: test.invalid", ""
        )
        self.assertEqual(keeper.status_text(), "state=подключён\nmode=авто")

    def test_reject_permission_and_symlink(self):
        keeper.PASS_FILE.chmod(0o640)
        with self.assertRaises(ValueError):
            keeper._config()
        keeper.PASS_FILE.unlink()
        keeper.PASS_FILE.symlink_to(keeper.USER_FILE)
        with self.assertRaises(OSError):
            keeper._config()

    def test_reject_extra_input_and_empty_files(self):
        for value in ("test\nextra", "test\rnext", "test\x00", "", "a" * 4097):
            keeper.USER_FILE.write_text(value)
            with self.assertRaises(ValueError):
                keeper._config()
        self.run_cli.assert_not_called()

    def test_reject_shared_directory(self):
        keeper.CONFIG_DIR.chmod(0o750)
        with self.assertRaises(ValueError):
            keeper._config()


if __name__ == "__main__":
    unittest.main()
