"""Optional, bounded cover traffic and engine-owned padding for one route."""

import ipaddress
import json
import os
import re
import subprocess
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from route_manager.windows import system_curl

TOR_PADDING = {
    "default": "Как в Tor",
    "reduced": "Экономный",
    "full": "Полный",
    "off": "Выключен",
}
SYSTEM_KINDS = {
    "awg",
    "dns_catalog",
    "dns_https",
    "dns_tls",
    "ech",
    "relay_tcp",
    "relay_udp",
    "masque_udp",
    "mesh_exit",
    "mesh_relay",
}


def https_path(kind: str, tun: bool = False) -> str:
    """Identify the explicit HTTP transport for this profile."""
    return "system" if tun or kind in SYSTEM_KINDS or kind == "zapret" else "socks"


def endpoint(url: str) -> str:
    """Accept a single HTTPS endpoint with no credentials, query or fragment."""
    if len(url) > 2048 or not url.isascii() or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        raise ValueError("Укажите HTTPS-адрес своего сервера в формате ASCII.")
    parts = urlsplit(url)
    host = parts.hostname
    if (
        parts.scheme != "https"
        or not host
        or parts.username is not None
        or "?" in url
        or "#" in url
        or "\\" in url
        or "%" in (host or "")
        or parts.port == 0
    ):
        raise ValueError("Нужен HTTPS-адрес своего сервера без пароля, параметров и фрагмента.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in host.split(".")
        ):
            raise ValueError("Проверьте имя HTTPS-сервера.") from None
    return url


@dataclass(frozen=True, slots=True)
class Noise:
    """Saved options for background HTTPS, Tor link padding and existing Zapret Fake rules."""

    path: str = "off"
    url: str = ""
    interval: int = 60
    size: int = 512
    budget: int = 64
    padding: str = "default"
    repeats: int = 0

    def validate(self, path: str, *, tor: bool, zapret: bool) -> None:
        """Reject invalid or incompatible options before launching a route."""
        if self.path not in ("off", path):
            raise ValueError("Маршрут HTTPS изменился. Откройте настройки шума и подтвердите путь.")
        if not isinstance(self.url, str):
            raise ValueError("Проверьте адрес своего HTTPS-сервера.")
        if self.path != "off":
            endpoint(self.url)
        for label, value, low, high in (
            ("Интервал в секундах", self.interval, 10, 3600),
            ("Размер запроса в байтах", self.size, 64, 4096),
            ("Лимит в КиБ", self.budget, 1, 1024),
            ("Повторы Fake", self.repeats, 0, 8),
        ):
            if type(value) is not int or not low <= value <= high:
                raise ValueError(f"{label} — целое число от {low} до {high}.")
        if self.path != "off" and self.budget * 1024 < self.size:
            raise ValueError("Лимит должен вмещать хотя бы один запрос.")
        if (
            not isinstance(self.padding, str)
            or self.padding not in TOR_PADDING
            or (not tor and self.padding != "default")
        ):
            raise ValueError("Заполнение канала доступно в профилях Tor.")
        if self.repeats and not zapret:
            raise ValueError("Настройка Fake доступна в профилях Zapret с действием Fake.")

    @classmethod
    def read(cls, data: object) -> "Noise":
        """Decode an existing profile or migrate a profile without options."""
        if not isinstance(data, dict):
            raise ValueError("Неверный формат настроек шума.")
        try:
            return cls(**data)
        except TypeError as err:
            raise ValueError("Неверные поля настроек шума.") from err

    def tor_lines(self) -> list[str]:
        """Render fixed directives; default delegates to the bundled Tor."""
        return {
            "default": [],
            "reduced": ["ConnectionPadding auto", "ReducedConnectionPadding 1"],
            "full": ["ConnectionPadding 1", "ReducedConnectionPadding 0"],
            "off": ["ConnectionPadding 0"],
        }[self.padding]


def stored(raw: str) -> dict[str, object]:
    """Read the encrypted settings' per-strategy map."""
    data = json.loads(raw)
    if not isinstance(data, dict):
        raise ValueError("Повреждён список настроек шума.")
    return data


def with_noise(raw: str, key: str, options: Noise) -> str:
    """Change only the selected strategy."""
    data = stored(raw)
    if options == Noise():
        data.pop(key, None)
    else:
        data[key] = asdict(options)
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"))


class CoverTraffic:
    """Own a bounded worker for exactly the lifetime of one route."""

    def __init__(self, options: Noise, notify: Callable[[str], None]) -> None:
        self.options = options
        self.notify = notify
        self.stop = threading.Event()
        self.thread: threading.Thread | None = None

    def start(self, port: int | None) -> None:
        """Start once, and refuse to fall back from SOCKS to the Windows route."""
        if self.options.path == "off" or self.thread is not None:
            return
        if self.options.path != ("system" if port is None else "socks"):
            raise ValueError("Путь фонового HTTPS не совпадает с выбранным маршрутом.")
        self.thread = threading.Thread(target=self._run, args=(port,), daemon=True)
        self.thread.start()

    def close(self) -> None:
        """Cancel a pending timer or curl transfer and reap the worker."""
        self.stop.set()
        if self.thread:
            self.thread.join()

    def _request(self, port: int | None) -> bool:
        opts = self.options
        args = [
            str(system_curl()),
            "--disable",
            "--globoff",
            "--silent",
            "--proto",
            "=https",
            "--proxy",
            "" if port is None else f"socks5h://127.0.0.1:{port}",
            "--noproxy",
            "",
            "--max-time",
            "8",
            "--connect-timeout",
            "5",
            "--max-filesize",
            "16384",
            "--limit-rate",
            "16K",
            "--output",
            "NUL",
            "--write-out",
            "%{http_code}",
            "--header",
            "Content-Type: application/octet-stream",
            "--data-binary",
            "@-",
            "--",
            opts.url,
        ]
        with subprocess.Popen(
            args,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW,
        ) as process:
            payload: bytes | None = os.urandom(opts.size)
            try:
                while not self.stop.is_set():
                    try:
                        output, _ = process.communicate(payload, timeout=0.12)
                        return process.returncode == 0 and output[:1] == b"2"
                    except subprocess.TimeoutExpired:
                        payload = None
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
        return False

    def _run(self, port: int | None) -> None:
        opts = self.options
        requests = opts.budget * 1024 // opts.size
        failures = 0
        self.notify(
            "Фоновый HTTPS включён · " + ("SOCKS5 маршрута." if port else "маршрут Windows.")
        )
        for _ in range(requests):
            if self.stop.wait(opts.interval):
                return
            try:
                ok = self._request(port)
            except (OSError, subprocess.SubprocessError):
                ok = False
            if self.stop.is_set():
                return
            failures = 0 if ok else failures + 1
            if failures == 3:
                self.notify(
                    "Фоновый HTTPS остановлен после трёх ошибок. Проверьте адрес, сертификат и ответ 2xx."
                )
                return
        self.notify("Фоновый HTTPS остановлен · израсходован лимит запросов на сеанс.")
