#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Headless Cisco AnyConnect keeper for Linux.

Uses the official Cisco CLI because this gateway's aggregate-auth form is not
compatible with OpenConnect. Credentials live in root-only files under
/etc/vpn-keeper and are passed to ``vpn -s`` only through stdin.
"""
from __future__ import annotations

import base64
import fcntl
import hashlib
import hmac
import os
import re
import signal
import struct
import subprocess
import sys
import time
from pathlib import Path

VPN_BIN = Path(os.environ.get("VPN_BIN", "/opt/cisco/anyconnect/bin/vpn"))
CONFIG_DIR = Path(os.environ.get("VPN_KEEPER_CONFIG", "/etc/vpn-keeper"))
STATE_DIR = Path(os.environ.get("VPN_KEEPER_STATE", "/var/lib/vpn-keeper"))
LOCK_PATH = Path(os.environ.get("VPN_KEEPER_LOCK", "/run/vpn-keeper.lock"))
HOST_FILE = CONFIG_DIR / "host"
USER_FILE = CONFIG_DIR / "username"
PASS_FILE = CONFIG_DIR / "password"
SECRET_FILE = CONFIG_DIR / "totp_secret"
HOLD_FILE = STATE_DIR / "hold"
CHECK_INTERVAL = int(os.environ.get("VPN_KEEPER_INTERVAL", "20"))

_STOP = False


def log(message: str) -> None:
    print(time.strftime("[vpn-keeper %F %T] ") + message, flush=True)


def _read(path: Path) -> str:
    value = path.read_text(encoding="utf-8").strip()
    if not value:
        raise RuntimeError(f"empty config file: {path}")
    return value


def _config() -> tuple[str, str, str, str]:
    return _read(HOST_FILE), _read(USER_FILE), _read(PASS_FILE), _read(SECRET_FILE)


def _lock():
    LOCK_PATH.parent.mkdir(parents=True, exist_ok=True)
    handle = LOCK_PATH.open("a+")
    fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
    return handle


def _run_vpn(args: list[str], input_text: str | None = None, timeout: int = 90):
    return subprocess.run(
        [str(VPN_BIN), *args], input=input_text, capture_output=True,
        text=True, timeout=timeout, env={**os.environ, "LANG": "C.UTF-8"},
    )


def vpn_state() -> str:
    try:
        result = _run_vpn(["state"], timeout=20)
        states = re.findall(r"state:\s*([A-Za-z]+)", result.stdout + result.stderr, re.I)
        return states[-1].lower() if states else "unknown"
    except Exception:
        return "unknown"


def connected() -> bool:
    return vpn_state() == "connected"


def _totp(secret: str, at: int | None = None) -> str:
    clean = "".join(secret.split()).upper()
    clean += "=" * ((8 - len(clean) % 8) % 8)
    key = base64.b32decode(clean, casefold=True)
    counter = int(time.time() if at is None else at) // 30
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    number = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return f"{number % 1_000_000:06d}"


def _safe_excerpt(output: str, secrets: tuple[str, ...]) -> str:
    text = output.replace("\r", "")
    for value in secrets:
        if value:
            text = text.replace(value, "[REDACTED]")
    useful = []
    for line in text.splitlines():
        low = line.lower()
        if any(token in low for token in ("state:", "notice:", "error:", "terminated")):
            useful.append(line.strip())
    return " | ".join(useful[-8:])[:1000]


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


def connect(force: bool = False) -> tuple[bool, str]:
    with _lock():
        if is_held() and not force:
            return False, "автоподключение на паузе"
        if connected():
            return True, "VPN уже подключён"

        host, username, password, secret = _config()
        # vpnui monopolizes the local VPN subsystem and blocks `vpn -s`.
        subprocess.run(["pkill", "-x", "vpnui"], capture_output=True)
        subprocess.run(["systemctl", "start", "vpnagentd.service"], capture_output=True)

        # Avoid generating a code at the very end of its 30-second window.
        seconds_left = 30 - int(time.time()) % 30
        if seconds_left < 8:
            time.sleep(seconds_left + 1)
        code = _totp(secret)
        response = f"connect {host}\n{username}\n{password}\n{code}\ny\n"
        try:
            result = _run_vpn(["-s"], input_text=response, timeout=90)
            output = result.stdout + "\n" + result.stderr
        except subprocess.TimeoutExpired:
            return False, "таймаут подключения Cisco AnyConnect"
        finally:
            # Drop references as early as practical; values were never argv/env/files.
            response = code = ""

        if connected():
            return True, "VPN подключён"
        detail = _safe_excerpt(output, (username, password, secret))
        return False, "VPN не подключён" + ((": " + detail) if detail else "")


def disconnect() -> tuple[bool, str]:
    with _lock():
        if not connected():
            return True, "VPN уже отключён"
        try:
            result = _run_vpn(["disconnect"], timeout=45)
            output = result.stdout + "\n" + result.stderr
        except subprocess.TimeoutExpired:
            return False, "таймаут отключения Cisco AnyConnect"
        if not connected():
            return True, "VPN отключён"
        return False, "не удалось отключить VPN: " + _safe_excerpt(output, ())


def stats() -> dict[str, str]:
    data = {"state": vpn_state(), "mode": "пауза" if is_held() else "авто"}
    if data["state"] != "connected":
        return data
    try:
        result = _run_vpn(["stats"], timeout=20)
        text = result.stdout + result.stderr
        fields = {
            "duration": r"Duration:\s*([^\r\n]+)",
            "address": r"Client Address \(IPv4\):\s*([^\r\n]+)",
            "server": r"Server Address:\s*([^\r\n]+)",
        }
        for key, pattern in fields.items():
            match = re.search(pattern, text, re.I)
            if match:
                data[key] = match.group(1).strip()
    except Exception:
        pass
    return data


def status_text() -> str:
    data = stats()
    state_ru = {
        "connected": "подключён",
        "disconnected": "отключён",
        "connecting": "подключается",
        "unknown": "неизвестно",
    }.get(data["state"], data["state"])
    lines = [f"state={state_ru}", f"mode={data['mode']}"]
    for key in ("address", "duration", "server"):
        if key in data:
            lines.append(f"{key}={data[key]}")
    return "\n".join(lines)


def daemon() -> int:
    global _STOP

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
        elif state != "connected":
            ok, message = connect()
            log(message)
            delay = 5 if ok else min(max(delay * 2, 15), 300)
        else:
            delay = 5

        sleep_for = CHECK_INTERVAL if delay <= 5 else delay
        end = time.time() + sleep_for
        while not _STOP and time.time() < end:
            time.sleep(min(1, end - time.time()))
    log("stopped")
    return 0


def main(argv: list[str]) -> int:
    os.umask(0o077)
    command = argv[1].lower() if len(argv) > 1 else "status"
    if command == "status":
        print(status_text())
        return 0
    if command == "up":
        set_hold(False)
        ok, message = connect()
        print(message)
        print(status_text())
        return 0 if ok else 1
    if command == "down":
        set_hold(True)
        ok, message = disconnect()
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
    print("usage: vpn-keeper [status|up|down|daemon|self-test]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
