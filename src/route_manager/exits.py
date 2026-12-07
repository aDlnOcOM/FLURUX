"""Select and verify regional egress through a managed local SOCKS endpoint."""

import ipaddress
import json
import math
import re
import secrets
import subprocess
from collections.abc import Callable
from dataclasses import dataclass
from time import monotonic

from route_manager.countries import REGIONS
from route_manager.windows import system_curl

TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"


def country(value: str) -> str:
    """Convert a display name or an ISO country code to its stored form."""
    if not isinstance(value, str):
        raise ValueError("Укажите страну в виде двухбуквенного кода.")
    name = value.strip().casefold()
    if name == "авто":
        return ""
    for code, label in REGIONS.items():
        if name == label.casefold():
            return code
    code = value.strip().upper()
    if code and not re.fullmatch("[A-Z]{2}", code):
        raise ValueError("Выберите страну или введите её двухбуквенный код, например US или DE.")
    return code


@dataclass(frozen=True, slots=True)
class ExitIP:
    """A public address and HTTPS time observed through the candidate route."""

    ip: str
    country: str
    ms: float

    def label(self) -> str:
        """Format the verified egress for the connection view."""
        return f"{self.ip} · {self.country} · HTTPS {self.ms:.0f} мс"


def probe(
    port: int, cancelled: Callable[[], bool], *, tor_country: Callable[[str], str] | None = None
) -> ExitIP:
    """Query the fixed TLS endpoint strictly through the specified local SOCKS5 listener."""
    if not 1 <= port <= 65535 or cancelled():
        raise InterruptedError("Подбор выхода остановлен.")
    args = [
        str(system_curl()),
        "--disable",
        "--silent",
        "--fail",
        "--globoff",
        "--proto",
        "=https",
        "--noproxy",
        "",
        "--proxy",
        f"socks5h://127.0.0.1:{port}",
        "--connect-timeout",
        "9",
        "--max-time",
        "14",
        "--max-filesize",
        "4096",
    ]
    if tor_country:
        args.extend(("--proxy-user", "flurux-" + secrets.token_hex(12) + ":sample"))
    args.extend(
        (
            "--write-out",
            "\nstatus=%{http_code}\nseconds=%{time_starttransfer}\n",
            "--",
            "https://check.torproject.org/api/ip" if tor_country else TRACE_URL,
        )
    )
    with subprocess.Popen(
        args,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as process:
        deadline = monotonic() + 16
        try:
            while not cancelled() and monotonic() < deadline:
                try:
                    raw, _ = process.communicate(timeout=0.15)
                    break
                except subprocess.TimeoutExpired:
                    continue
            else:
                raise (
                    InterruptedError("Подбор выхода остановлен.")
                    if cancelled()
                    else TimeoutError("Истекло время проверки IP.")
                )
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
        if process.returncode:
            raise OSError("Сервис проверки IP недоступен через этот выход.")
    values = dict(
        line.split("=", 1)
        for line in raw.decode("ascii", errors="replace").splitlines()
        if "=" in line
    )
    try:
        if tor_country:
            data = json.loads(raw.split(b"\nstatus=", 1)[0])
            if (
                not isinstance(data, dict)
                or data.get("IsTor") is not True
                or not isinstance(data.get("IP"), str)
            ):
                raise ValueError
            ip = ipaddress.ip_address(data["IP"])
            region = tor_country(str(ip)) if ip.is_global else ""
        else:
            ip = ipaddress.ip_address(values["ip"])
            region = values["loc"]
        ms = float(values["seconds"]) * 1000
        if (
            values["status"] != "200"
            or not ip.is_global
            or not re.fullmatch("[A-Z]{2}", region)
            or not math.isfinite(ms)
            or ms <= 0
        ):
            raise ValueError
    except (ValueError, KeyError) as err:
        raise ValueError("Сервис не подтвердил публичный IP, страну и время ответа.") from err
    return ExitIP(str(ip), region, ms)


def eligible(result: ExitIP, region: str, previous: str) -> bool:
    """Enforce both the requested country and a genuinely different public IP."""
    return result.ip != previous and (not region or result.country == region)
