"""Country-filtered exit selection using Tor's authenticated loopback control protocol."""

import base64
import binascii
import hashlib
import hmac
import ipaddress
import math
import re
import secrets
import socket
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from io import BufferedIOBase
from pathlib import Path
from queue import Empty, SimpleQueue

from route_manager.diagnostics import DEFAULT_VIDEO, http_sample
from route_manager.exits import ExitIP, country, eligible, probe


def control_args(folder: Path) -> list[str]:
    """Use private discovery files and a dynamically assigned local test port."""
    return [
        "--SocksPort",
        "auto",
        "--ControlPort",
        "auto",
        "--ControlPortWriteToFile",
        str(folder / "control.addr"),
        "--CookieAuthentication",
        "1",
        "--CookieAuthFile",
        str(folder / "control.cookie"),
    ]


class Control:
    """Issue bounded synchronous requests to the Tor process owned by this session."""

    def __init__(self, stream: BufferedIOBase) -> None:
        self.stream = stream

    def command(self, command: str, *, event: Callable[[str], None] | None = None) -> list[str]:
        """Read single-line, continued and dot-escaped Tor replies."""
        self.stream.write(command.encode("ascii") + b"\r\n")
        self.stream.flush()
        result = []
        size = 0
        data = False
        while size < 16 * 1024 * 1024:
            raw = self.stream.readline(16385)
            if not raw.endswith(b"\n") or len(raw) > 16384:
                raise OSError("Помощник Tor вернул неполный ответ.")
            size += len(raw)
            line = raw.rstrip(b"\r\n").decode("ascii", errors="replace")
            if data:
                if line == ".":
                    data = False
                else:
                    result.append(line[1:] if line.startswith("..") else line)
                continue
            if event and line.startswith("650 "):
                event(line)
                continue
            if line[:3] != "250" or line[3:4] not in ("+", "-", " "):
                raise OSError("Tor отклонил команду выбора выхода.")
            if line[4:] != "OK":
                result.append(line[4:])
            if line[3] == " ":
                return result
            data = line[3] == "+"
        raise OSError("Ответ локального контроллера Tor слишком велик.")

    def authenticate(self, cookie: bytes) -> None:
        """Verify the server before sending the SAFECOOKIE client proof."""
        if len(cookie) != 32:
            raise ValueError("Неверный ключ сеанса Tor.")
        nonce = secrets.token_bytes(32)
        response = self.command("AUTHCHALLENGE SAFECOOKIE " + nonce.hex())
        match = re.fullmatch(
            r"AUTHCHALLENGE SERVERHASH=([A-Fa-f0-9]{64}) SERVERNONCE=([A-Fa-f0-9]{64})",
            response[0] if len(response) == 1 else "",
        )
        if match is None:
            raise OSError("Не удалось подтвердить контроллер Tor.")
        payload = cookie + nonce + bytes.fromhex(match[2])

        def proof(direction: str) -> bytes:
            return hmac.digest(
                f"Tor safe cookie authentication {direction} hash".encode(), payload, hashlib.sha256
            )

        if not hmac.compare_digest(proof("server-to-controller"), bytes.fromhex(match[1])):
            raise OSError("Проверка подлинности контроллера Tor не пройдена.")
        self.command("AUTHENTICATE " + proof("controller-to-server").hex())


@contextmanager
def connect(folder: Path) -> Iterator[Control]:
    """Connect only to the loopback address written into the private session directory."""
    match = re.fullmatch(
        r"PORT=127\.0\.0\.1:(\d{1,5})",
        (folder / "control.addr").read_text(encoding="ascii").strip(),
    )
    if not match or not 1 <= int(match[1]) <= 65535:
        raise ValueError("Не найден локальный контроллер Tor.")
    with (
        socket.create_connection(("127.0.0.1", int(match[1])), timeout=4) as sock,
        sock.makefile("rwb") as io,
    ):
        ctl = Control(io)
        ctl.authenticate((folder / "control.cookie").read_bytes())
        yield ctl


def relays(lines: list[str]) -> list[tuple[str, str]]:
    """Extract usable exit identities and advertised IPv4 addresses from Tor's consensus."""
    found = []
    relay = None
    for line in lines:
        fields = line.split()
        if line.startswith("r "):
            relay = None
            if len(fields) >= 8:
                try:
                    identity = base64.b64decode(
                        fields[2] + "=" * (-len(fields[2]) % 4), validate=True
                    )
                    address = ipaddress.IPv4Address(fields[-3])
                    if len(identity) == 20:
                        relay = (identity.hex().upper(), str(address))
                except (ValueError, binascii.Error):
                    pass
        elif relay and line.startswith("s "):
            flags = set(fields[1:])
            if {"Exit", "Running", "Valid"} <= flags and "BadExit" not in flags:
                found.append(relay)
            relay = None
    return found


def candidates(ctl: Control, region: str, skip: str, cancelled: Callable[[], bool]) -> list[str]:
    """Sample up to three distinct advertised addresses in the requested region."""
    nodes = relays(ctl.command("GETINFO ns/all"))
    secrets.SystemRandom().shuffle(nodes)
    chosen = []
    seen = set()
    for offset in range(0, len(nodes), 48):
        if cancelled():
            raise InterruptedError("Подбор выхода остановлен.")
        batch = nodes[offset : offset + 48]
        labels = {}
        if region:
            reply = ctl.command(
                "GETINFO "
                + " ".join("ip-to-country/" + ip for ip in dict.fromkeys(ip for _, ip in batch))
            )
            labels = dict(row.split("=", 1) for row in reply if "=" in row)
        for fp, ip in batch:
            if (
                fp != skip
                and ip not in seen
                and (not region or labels.get("ip-to-country/" + ip, "").upper() == region)
            ):
                chosen.append(fp)
                seen.add(ip)
                if len(chosen) == 3:
                    return chosen
    return chosen


def video_speed(port: int, stop: threading.Event) -> float | None:
    """Sample a fixed HTTPS file twice through this candidate's private Tor listener."""
    if not 1 <= port <= 65535:
        return None
    values = []
    for _ in range(2):
        if stop.is_set():
            raise InterruptedError("Проверка выхода отменена.")
        try:
            status, _, speed, _ = http_sample(
                DEFAULT_VIDEO,
                port,
                stop,
                video=True,
                follow=False,
                minimum_bytes=1048576,
                timeout=8,
            )
        except InterruptedError:
            raise
        except (OSError, ValueError):
            return None
        if status not in (200, 206) or speed is None or not math.isfinite(speed) or speed <= 0:
            return None
        values.append(speed)
    return min(values)


class TorExits:
    """Isolate trial circuits, measure them and expose only the confirmed exit."""

    def __init__(self, region: str) -> None:
        self.region = country(region)
        self.changes: SimpleQueue[str] = SimpleQueue()
        self.identity = ""
        self.current: ExitIP | None = None
        self.mbps: float | None = None

    def pending(self) -> str | None:
        """Read one explicit rotation request without blocking the Tor supervisor."""
        try:
            return self.changes.get_nowait()
        except Empty:
            return None

    def select(
        self,
        folder: Path,
        port: int,
        region: str,
        cancelled: Callable[[], bool],
        notify: Callable[[str], None],
        *,
        video_stop: threading.Event | None = None,
    ) -> str:
        """Select the fastest verified exit or recover the previous verified route."""
        region = country(region)
        previous = self.current.ip if self.current else ""
        public = f"SocksPort=127.0.0.1:{port}"
        with connect(folder) as ctl:
            ctl.command("SETCONF SocksPort=auto")
            try:
                listeners = ctl.command("GETINFO net/listeners/socks")
                match = re.fullmatch(
                    r'net/listeners/socks="127\.0\.0\.1:(\d{1,5})"',
                    listeners[0] if listeners else "",
                )
                if not match:
                    raise OSError("Не найден отдельный порт проверки Tor.")
                local = int(match[1])

                def lookup(ip: str) -> str:
                    key = "ip-to-country/" + str(ipaddress.ip_address(ip))
                    response = ctl.command("GETINFO " + key)
                    return response[0].removeprefix(key + "=").upper() if len(response) == 1 else ""

                ranked = []
                choices = candidates(ctl, region, self.identity, cancelled)
                for i, fp in enumerate(choices, 1):
                    if cancelled():
                        raise InterruptedError("Подбор выхода остановлен.")
                    notify(f"Tor · проверка выхода {i} из {len(choices)}")
                    ctl.command("SETCONF ExitNodes=$" + fp)
                    try:
                        result = probe(local, cancelled, tor_country=lookup)
                    except InterruptedError:
                        raise
                    except (OSError, ValueError):
                        continue
                    if eligible(result, region, previous):
                        speed = None
                        if video_stop is not None:
                            notify(f"Tor · замер скорости {i} из {len(choices)}")
                            speed = video_speed(local, video_stop)
                        ranked.append((speed, fp, result))
                if previous and video_stop is not None:
                    ranked = [row for row in ranked if row[0] is not None]
                for speed, fp, result in sorted(
                    ranked, key=lambda entry: (-(entry[0] or 0), entry[2].ms)
                ):
                    if cancelled():
                        raise InterruptedError("Подбор выхода остановлен.")
                    ctl.command("SETCONF ExitNodes=$" + fp)
                    try:
                        verified = probe(local, cancelled, tor_country=lookup)
                    except InterruptedError:
                        raise
                    except (OSError, ValueError):
                        continue
                    if verified.ip == result.ip and eligible(verified, region, previous):
                        if cancelled():
                            raise InterruptedError("Подбор выхода остановлен.")
                        ctl.command("SETCONF " + public + " ExitNodes=$" + fp)
                        self.identity, self.current, self.region = fp, result, region
                        self.mbps = speed
                        extra = ""
                        if video_stop is not None:
                            extra = (
                                f" · {speed:.2f} Мбит/с"
                                if speed
                                else " · нет замера скорости, выбор по отклику"
                            )
                        return "Выход · " + result.label() + extra
                raise ValueError("Подходящий выход с подтверждённым новым IP не найден.")
            except (OSError, ValueError) as err:
                if self.current is None or cancelled():
                    raise
                ctl.command("SETCONF " + public + " ExitNodes=$" + self.identity)
                return f"{err} Сохранён выход · {self.current.label()}"
