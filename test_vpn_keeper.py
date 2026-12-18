"""Offline regression tests. No Cisco process, real configuration or network."""

import base64
import io
import json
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
        )
        config.start()
        self.addCleanup(config.stop)
        self.data = values
        self.path = cfg / "config.json"
        process = patch.object(keeper.subprocess, "run")
        self.run_cli = process.start()
        self.addCleanup(process.stop)

    def test_setup_one_file_and_no_secret_echo(self):
        for file in keeper.CONFIG_DIR.iterdir():
            file.unlink()
        keeper.CONFIG_DIR.rmdir()
        password = '  тест $%="\\! '
        secret = self.data["totp_secret"]
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["test.invalid", "sample"]),
            patch("getpass.getpass", side_effect=[password, secret]),
            patch("sys.stdout", new_callable=io.StringIO) as out,
        ):
            self.assertEqual(keeper.setup(), 0)
        self.assertEqual(list(keeper.CONFIG_DIR.iterdir()), [self.path])
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(keeper.CONFIG_DIR.stat().st_mode & 0o777, 0o700)
        self.assertEqual(keeper._config(), ("test.invalid", "sample", password, secret))
        for value in (password, secret):
            self.assertNotIn(value, out.getvalue())
        self.run_cli.assert_not_called()

    def test_migration_preserves_original_and_does_not_replace(self):
        initial = keeper._config()
        with (
            patch("sys.stdout", new_callable=io.StringIO),
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            self.assertEqual(keeper.setup(migrate=True), 0)
            self.assertEqual(keeper._legacy_data(), self.data)
            (keeper.CONFIG_DIR / "password").write_text("different")
            self.assertEqual(keeper.setup(migrate=True), 1)
        self.assertEqual(keeper._config(), initial)

    def test_invalid_or_duplicate_json_never_falls_back(self):
        keeper._save(self.data)
        valid = self.path.read_text()
        for bad in [
            "{",
            "[]",
            "{}",
            valid.replace("{", '{"host":"test.invalid",', 1),
            json.dumps({**self.data, "username": "a\nb"}),
            json.dumps({**self.data, "password": None}),
            json.dumps({**self.data, "totp_secret": "?"}),
            json.dumps({**self.data, "extra": "x"}),
        ]:
            self.path.write_text(bad)
            with self.assertRaises(ValueError):
                keeper._config()
        self.run_cli.assert_not_called()

    def test_invalid_update_and_write_failure_leave_config_intact(self):
        keeper._save(self.data)
        original = self.path.read_bytes()
        with self.assertRaises(ValueError):
            keeper._save({**self.data, "totp_secret": "!"}, replace=True)
        with patch("os.replace", side_effect=OSError), self.assertRaises(OSError):
            keeper._save({**self.data, "username": "updated"}, replace=True)
        self.assertEqual(self.path.read_bytes(), original)
        self.assertFalse(list(keeper.CONFIG_DIR.glob(".config-*")))
        with self.assertRaises(FileExistsError):
            keeper._save(self.data)
        keeper._save({**self.data, "username": "updated"}, replace=True)
        self.assertEqual(keeper._config()[1], "updated")

    def test_json_permissions_and_symlinks(self):
        keeper._save(self.data)
        self.path.chmod(0o644)
        with self.assertRaises(ValueError):
            keeper._config()
        self.path.unlink()
        self.path.symlink_to(keeper.CONFIG_DIR / "missing")
        with self.assertRaises(OSError):
            keeper._config()

    def test_refuse_noninteractive_setup_and_echo_fallback(self):
        with (
            patch("sys.stdin.isatty", return_value=False),
            patch("sys.stderr", new_callable=io.StringIO),
        ):
            self.assertEqual(keeper.setup(), 1)
        with (
            patch("sys.stdin.isatty", return_value=True),
            patch("builtins.input", side_effect=["test.invalid", "sample"]),
            patch("getpass.getpass", side_effect=keeper.getpass.GetPassWarning),
            self.assertRaises(keeper.getpass.GetPassWarning),
        ):
            keeper.setup()
        self.assertFalse(self.path.exists())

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
        (keeper.CONFIG_DIR / "password").chmod(0o640)
        with self.assertRaises(ValueError):
            keeper._config()
        (keeper.CONFIG_DIR / "password").unlink()
        (keeper.CONFIG_DIR / "password").symlink_to((keeper.CONFIG_DIR / "username"))
        with self.assertRaises(OSError):
            keeper._config()

    def test_reject_extra_input_and_empty_files(self):
        for value in ("test\nextra", "test\rnext", "test\x00", "", "a" * 4097):
            (keeper.CONFIG_DIR / "username").write_text(value)
            with self.assertRaises(ValueError):
                keeper._config()
        self.run_cli.assert_not_called()

    def test_reject_shared_directory(self):
        keeper.CONFIG_DIR.chmod(0o750)
        with self.assertRaises(ValueError):
            keeper._config()


if __name__ == "__main__":
    unittest.main()
