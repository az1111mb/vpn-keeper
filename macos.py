"""macOS CLI. Build the self-contained executable with build_macos.py."""

from __future__ import annotations

import fcntl
import getpass
import os
import resource
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import vpn_keeper as core

CLIENTS = (Path("/opt/homebrew/bin/openconnect"), Path("/usr/local/bin/openconnect"))
RUN = Path("/var/run/vpn-keeper")
PID = RUN / "openconnect.pid"
ENV = {"PATH": "/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL": "C"}


def client() -> Path:
    for binary in CLIENTS:
        if binary.is_file() and os.access(binary, os.X_OK):
            return binary
    raise FileNotFoundError("OpenConnect")


def managed_pid() -> int | None:
    try:
        raw = core._read(PID, 32).strip()
    except FileNotFoundError:
        return None
    if not raw.isascii() or not raw.isdecimal() or not 1 < int(raw) <= 2147483647:
        raise ValueError("invalid PID")
    pid = int(raw)
    result = subprocess.run(
        ["/bin/ps", "-ww", "-p", str(pid), "-o", "uid=,stat=,command="],
        capture_output=True,
        text=True,
        timeout=5,
        env=ENV,
        check=False,
    )
    if result.returncode == 1 and not result.stdout.strip():
        return None
    result.check_returncode()
    fields = result.stdout.split()
    if len(fields) < 3:
        raise RuntimeError("unrecognized process")
    if fields[1].startswith("Z"):
        return None
    binaries = {str(p) for p in CLIENTS} | {str(p.resolve()) for p in CLIENTS}
    if (
        fields[0] != "0"
        or fields[2] not in binaries
        or f"--pid-file={PID}" not in fields[3:]
        or "--background" not in fields[3:]
    ):
        raise RuntimeError("unverified process")
    return pid


def start() -> int:
    if managed_pid():
        print("OpenConnect уже запущен.")
        return 0
    binary = client()
    host, username, password, secret = core._config()
    settings = f"server={host}\nuser={username}\n".encode()
    if len(settings) > 2048 or any(ord(c) < 32 for c in host + username):
        raise ValueError("invalid options")
    left = 30 - int(time.time()) % 30
    if left < 8:
        time.sleep(left + 1)
    PID.unlink(missing_ok=True)
    # Pass server and username through an inherited pipe. Only the two
    # challenge answers go to stdin. No generated OpenConnect config on disk.
    read_fd, write_fd = os.pipe()
    with os.fdopen(read_fd, "rb") as reader:
        with os.fdopen(write_fd, "wb") as writer:
            writer.write(settings)
        result = subprocess.run(
            [
                str(binary),
                "--protocol=anyconnect",
                f"--config=/dev/fd/{reader.fileno()}",
                "--background",
                f"--pid-file={PID}",
                "--reconnect-timeout=300",
                "--non-inter",
                "--passwd-on-stdin",
                "--quiet",
            ],
            input=f"{password}\n{core._totp(secret)}\n".encode(),
            pass_fds=(reader.fileno(),),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            env=ENV,
            timeout=100,
            check=False,
        )
    if result.returncode == 0:
        for _ in range(20):
            if PID.exists() and PID.stat().st_size and managed_pid():
                print(
                    "OpenConnect запущен. Для проверки доступа откройте нужный ресурс."
                )
                return 0
            time.sleep(0.1)
    print(
        "Запуск не подтверждён. Проверьте status, сеть, сертификат и параметры входа.",
        file=sys.stderr,
    )
    return 1


def stop() -> int:
    pid = managed_pid()
    if pid is not None:
        os.kill(pid, signal.SIGINT)
        for _ in range(100):
            if managed_pid() != pid:
                break
            time.sleep(0.2)
        else:
            print("Завершение пока не подтверждено.", file=sys.stderr)
            return 1
    print("Управляемый клиент остановлен.")
    return 0


def main(args: list[str]) -> int:
    os.umask(0o077)
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    action = args[0] if args else "status"
    if len(args) > 1 or action not in {
        "setup",
        "up",
        "down",
        "status",
        "self-test",
        "doctor",
    }:
        print("vpn-keeper [setup|up|down|status|doctor|self-test]", file=sys.stderr)
        return 2
    if action == "self-test":
        return core.main(["vpn-keeper", action])
    if sys.platform != "darwin":
        print("Эта сборка предназначена для macOS.", file=sys.stderr)
        return 1
    if action == "doctor":
        probe = subprocess.run(
            [str(client()), "--help"],
            capture_output=True,
            env=ENV,
            timeout=8,
            check=False,  # OpenConnect 9.21 exits 1 after printing --help.
        )
        if probe.returncode not in (0, 1):
            probe.check_returncode()
        help_text = probe.stdout + probe.stderr
        for flag in (
            b"--config",
            b"--server=",
            b"--user=",
            b"--background",
            b"--pid-file",
            b"--non-inter",
            b"--passwd-on-stdin",
            b"--reconnect-timeout",
            b"anyconnect",
        ):
            if flag not in help_text:
                raise RuntimeError("unsupported OpenConnect")
        print("OpenConnect найден, параметры AnyConnect поддерживаются.")
        return core.main(["vpn-keeper", "self-test"])
    if os.geteuid() != 0:
        print("Запустите эту команду через sudo.", file=sys.stderr)
        return 1
    if action == "setup":
        return core.setup()
    RUN.mkdir(mode=0o700, exist_ok=True)
    info = RUN.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
        raise ValueError("unsafe runtime directory")
    with (RUN / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        if action == "up":
            return start()
        if action == "down":
            return stop()
        print("OpenConnect запущен" if managed_pid() else "OpenConnect остановлен")
        return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (EOFError, KeyboardInterrupt, getpass.GetPassWarning):
        print("Ввод прерван или скрытый ввод недоступен.", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        print(
            f"VPN Keeper ({type(exc).__name__}). Проверьте doctor, права и config.json.",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
