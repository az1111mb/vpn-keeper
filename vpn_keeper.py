#!/usr/bin/python3 -I
"""Headless Cisco AnyConnect keeper. Credentials are sent only over stdin."""

from __future__ import annotations

import base64
import fcntl
import getpass
import hashlib
import hmac
import json
import os
import re
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import warnings
from pathlib import Path

VPN_BIN = Path("/opt/cisco/anyconnect/bin/vpn")
CONFIG_DIR = Path("/etc/vpn-keeper")
STATE_DIR = Path("/var/lib/vpn-keeper")
LOCK_PATH = Path("/run/vpn-keeper.lock")
FIELDS = ("host", "username", "password", "totp_secret")
HOLD_FILE = STATE_DIR / "hold"
CHECK_INTERVAL = 20
CONFIG_UID = 0

_STOP = False


def log(message: str) -> None:
    print(time.strftime("[vpn-keeper %F %T] ") + message, flush=True)


def _read(path: Path, limit: int = 4096) -> str:
    # Open once and validate that same descriptor before reading.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != CONFIG_UID
            or info.st_mode & 0o077
        ):
            raise ValueError(f"unsafe config permissions: {path.name}")
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("configuration too large")
    return raw.decode("utf-8")


def _check_directory() -> None:
    info = CONFIG_DIR.lstat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != CONFIG_UID
        or info.st_mode & 0o077
    ):
        raise ValueError("unsafe config directory")


def _validate(data: dict) -> tuple[str, str, str, str]:
    if not isinstance(data, dict) or set(data) != set(FIELDS):
        raise ValueError("invalid configuration fields")
    for value in data.values():
        if (
            not isinstance(value, str)
            or not value.strip()
            or len(value.encode("utf-8")) > 4096
            or any(c in value for c in "\r\n\0")
        ):
            raise ValueError("invalid configuration value")
    host = data["host"]
    if any(c.isspace() for c in host) or host.startswith("-"):
        raise ValueError("invalid host")
    _totp(data["totp_secret"], at=0)
    return host, data["username"], data["password"], data["totp_secret"]


def _legacy_data() -> dict[str, str]:
    return {
        name: _read(CONFIG_DIR / name).removesuffix("\n").removesuffix("\r")
        for name in FIELDS
    }


def _unique(pairs):
    data = dict(pairs)
    if len(data) != len(pairs):
        raise ValueError("duplicate configuration field")
    return data


def _config() -> tuple[str, str, str, str]:
    _check_directory()
    try:
        text = _read(CONFIG_DIR / "config.json", 131072)
    except FileNotFoundError:
        return _validate(_legacy_data())
    return _validate(json.loads(text, object_pairs_hook=_unique))


def _save(data: dict, *, replace: bool = False) -> None:
    _check_directory()
    _validate(data)
    path = CONFIG_DIR / "config.json"
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=CONFIG_DIR, prefix=".config-", delete=False
    ) as stream:
        tmp = Path(stream.name)
        try:
            os.fchmod(stream.fileno(), 0o600)
            json.dump(data, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
            if replace:
                os.replace(tmp, path)
            else:
                os.link(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def setup(*, migrate: bool = False) -> int:
    if os.geteuid() != CONFIG_UID:
        print("Запустите через sudo.", file=sys.stderr)
        return 1
    CONFIG_DIR.mkdir(mode=0o700, exist_ok=True)
    _check_directory()
    path = CONFIG_DIR / "config.json"
    exists = os.path.lexists(path)
    if migrate:
        if exists:
            print("config.json уже существует. Перенос отменён.", file=sys.stderr)
            return 1
        data = _legacy_data()
    else:
        if not sys.stdin.isatty():
            print("Для настройки нужен интерактивный терминал.", file=sys.stderr)
            return 1
        if (
            exists
            and input("Заменить config.json? Введите да для замены: ").strip().lower()
            != "да"
        ):
            print("Настройки сохранены без изменений.")
            return 1
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            data = {
                "host": input("Шлюз VPN: ").strip(),
                "username": input("Логин: ").strip(),
                "password": getpass.getpass("Пароль VPN: "),
                "totp_secret": getpass.getpass("Ключ TOTP (Base32): ").strip(),
            }
    _save(data, replace=exists)
    print("Готово. Настройки записаны в /etc/vpn-keeper/config.json (0600).")
    return 0


def _lock():
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    handle = LOCK_PATH.open("a+")
    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    return handle


def _run_vpn(args: list[str], input_text: str | None = None, timeout: int = 90):
    return subprocess.run(
        [str(VPN_BIN), *args],
        input=input_text,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
        errors="replace",
        env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C.UTF-8"},
    )


def vpn_state() -> str:
    try:
        result = _run_vpn(["state"], timeout=20)
        if result.returncode != 0:
            return "unknown"
        states = re.findall(
            r"state:\s*([A-Za-z]+)", result.stdout + result.stderr, re.IGNORECASE
        )
        state = states[-1].lower() if states else "unknown"
        return (
            state
            if state
            in {
                "connected",
                "disconnected",
                "connecting",
                "reconnecting",
                "disconnecting",
            }
            else "unknown"
        )
    except (OSError, subprocess.TimeoutExpired):
        return "unknown"


def connected() -> bool:
    return vpn_state() == "connected"


def _totp(secret: str, at: int | None = None) -> str:
    clean = "".join(secret.split()).upper()
    clean += "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean, casefold=True)
    if not key:
        raise ValueError("empty TOTP key")
    counter = int(time.time() if at is None else at) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def is_held() -> bool:
    return HOLD_FILE.exists()


def set_hold(enabled: bool) -> None:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    if enabled:
        HOLD_FILE.write_text(time.strftime("%F %T%z\n"), encoding="ascii")
        os.chmod(HOLD_FILE, 0o600)
    else:
        try:
            HOLD_FILE.unlink()
        except FileNotFoundError:
            pass


def connect(*, resume: bool = False) -> tuple[bool, str]:
    with _lock():
        if resume:
            set_hold(False)
        if is_held():
            return False, "автоподключение на паузе"
        state = vpn_state()
        if state == "connected":
            return True, "VPN уже подключён"
        if state != "disconnected":
            return False, "нет подтверждения отключения Cisco, повторный вход отменён"

        host, username, password, secret = _config()
        # Avoid generating a code at the very end of its 30-second window.
        seconds_left = 30 - int(time.time()) % 30
        if seconds_left < 8:
            time.sleep(seconds_left + 1)
        code = _totp(secret)
        response = f"connect {host}\n{username}\n{password}\n{code}\ny\n"
        try:
            _run_vpn(["-s"], input_text=response, timeout=90)
        except subprocess.TimeoutExpired:
            return False, "таймаут подключения Cisco AnyConnect"

        if connected():
            return True, "VPN подключён"
        return False, "VPN не подключён, проверьте агент и параметры входа"


def disconnect(*, pause: bool = False) -> tuple[bool, str]:
    with _lock():
        if pause:
            set_hold(True)
        elif not is_held():
            return True, "пауза уже снята"
        if vpn_state() == "disconnected":
            return True, "VPN уже отключён"
        try:
            _run_vpn(["disconnect"], timeout=45)
        except subprocess.TimeoutExpired:
            return False, "таймаут отключения Cisco AnyConnect"
        if vpn_state() == "disconnected":
            return True, "VPN отключён"
        return False, "отключение VPN не подтверждено"


def status_text() -> str:
    state = vpn_state()
    state_ru = {
        "connected": "подключён",
        "disconnected": "отключён",
        "connecting": "подключается",
        "reconnecting": "переподключается",
        "disconnecting": "отключается",
        "unknown": "неизвестно",
    }[state]
    mode = "пауза" if is_held() else "авто"
    return f"state={state_ru}\nmode={mode}"


def daemon() -> int:
    def stop_handler(_signum, _frame):
        global _STOP
        _STOP = True

    signal.signal(signal.SIGTERM, stop_handler)
    signal.signal(signal.SIGINT, stop_handler)
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    delay = 5
    last_state = None
    log("started")
    while not _STOP:
        state = vpn_state()
        if state != last_state:
            log(f"state={state}, mode={'hold' if is_held() else 'auto'}")
            last_state = state

        if is_held():
            if state == "connected":
                ok, message = disconnect()
                log(message)
            delay = 5
        elif state == "disconnected":
            ok, message = connect()
            log(message)
            delay = 5 if ok else min(max(delay * 2, 15), 300)
        else:
            delay = 5

        sleep_for = CHECK_INTERVAL if delay <= 5 else delay
        end = time.monotonic() + sleep_for
        while not _STOP and (left := end - time.monotonic()) > 0:
            time.sleep(min(1, left))
    log("stopped")
    return 0


def main(argv: list[str]) -> int:
    os.umask(0o077)
    command = argv[1].lower() if len(argv) > 1 else "status"
    if command in ("setup", "migrate"):
        return setup(migrate=command == "migrate")
    if command == "status":
        print(status_text())
        return 0
    if command == "up":
        ok, message = connect(resume=True)
        print(message)
        print(status_text())
        return 0 if ok else 1
    if command == "down":
        ok, message = disconnect(pause=True)
        print(message)
        print(status_text())
        return 0 if ok else 1
    if command == "daemon":
        return daemon()
    if command == "self-test":
        # RFC 6238 SHA1 vector: public test vector, t=59 -> 287082 (6 digits).
        expected = "287082"
        test_key = base64.b32encode(b"1234567890" * 2).decode("ascii")
        got = _totp(test_key, at=59)
        if got != expected:
            print(f"TOTP self-test failed: {got} != {expected}", file=sys.stderr)
            return 1
        print("TOTP self-test OK")
        return 0
    print(
        "usage: vpn-keeper [setup|migrate|status|up|down|daemon|self-test]",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except (KeyboardInterrupt, EOFError, getpass.GetPassWarning):
        print("Ввод прерван или скрытый ввод недоступен.", file=sys.stderr)
        raise SystemExit(1) from None
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError) as exc:
        # Never include the rejected config value, Cisco output or auth dialogue.
        print(
            f"vpn-keeper: {type(exc).__name__}, проверьте конфигурацию, права и Cisco CLI",
            file=sys.stderr,
        )
        raise SystemExit(1) from None
