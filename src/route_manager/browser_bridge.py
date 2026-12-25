"""A short-lived authenticated loopback exchange for one selected browser profile."""

import ctypes as ct
import hmac
import re
import secrets
import socket
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from time import monotonic, time
from typing import cast

from route_manager.playback import LEVELS, Playback

HOST = "127.0.0.1"
PORT = 47863
PATH = "/flurux/v1"
OPENINGS = {"edge": "Отдельное окно Edge", "profile": "Привычный браузер · расширение"}
ISSUES = {
    "outdated": "Для проверки плеера обновите расширение FLURUX до версии 1.1 или новее.",
    "conflict": "Прокси уже настроен или управляется другим расширением. Выберите отдельное окно Edge.",
    "unsupported": "Расширению недоступны нужные разрешения. Проверьте доступ к сайтам или выберите отдельное окно Edge.",
    "failed": "Расширение не подтвердило маршрут. Проверьте его настройки или выберите отдельное окно Edge.",
    "timeout": "Нет ответа от расширения. Откройте связанный профиль браузера или выберите отдельное окно Edge.",
}
REPORT = re.compile(
    r"(v[123])\|([0-9]{10})\|([a-f0-9]{32})\|(chromium|firefox)\|"
    r"(ready|system|active|watch|conflict|unsupported|failed|closed|released)\|(-|[0-9a-f]{32})\|([0-9a-z,:-]{1,180})"
)


class BrowserError(Exception):
    """A public explanation containing no codes, profile addresses or URLs."""

    def __init__(self, message: str, reason: str = "extension_unavailable") -> None:
        super().__init__(message)
        self.incident_reason = reason


def pairing_key(code: str) -> bytes:
    """Decode the random local pairing code shown by this profile's extension."""
    if not re.fullmatch("FLX1-[0-9a-f]{64}", code):
        raise BrowserError("Вставьте код связи из расширения FLURUX в нужном профиле браузера.")
    return bytes.fromhex(code[5:])


class _ProxyConfig(ct.Structure):
    _fields_ = [
        ("auto", ct.c_int),
        ("script", ct.c_void_p),
        ("proxy", ct.c_void_p),
        ("bypass", ct.c_void_p),
    ]


def windows_direct() -> bool:
    """Allow a system-to-direct PAC rule only for an explicitly direct Windows connection."""
    config = _ProxyConfig()
    read = ct.WinDLL("winhttp").WinHttpGetIEProxyConfigForCurrentUser
    read.argtypes = [ct.POINTER(_ProxyConfig)]
    read.restype = ct.c_int
    if not read(ct.byref(config)):
        return False
    try:
        return not (config.auto or config.script or config.proxy)
    finally:
        release = ct.WinDLL("kernel32").GlobalFree
        release.argtypes = [ct.c_void_p]
        release.restype = ct.c_void_p
        for pointer in (config.proxy, config.script, config.bypass):
            if pointer:
                release(pointer)


@dataclass(frozen=True, slots=True)
class BrowserStatus:
    """No page URLs, cookie data, video titles or tunnel credentials cross this boundary."""

    platform: str
    state: str
    height: int
    seen: float
    playback: Playback = Playback()


class BrowserLink:
    """Issue one short-lived route, accepting acknowledgements for this run only."""

    def __init__(self, code: str, *, player_only: bool = False) -> None:
        self._key = pairing_key(code)
        self._player_only = player_only
        self._nonces: dict[str, float] = {}
        self._lock = threading.Lock()
        self._lease = secrets.token_hex(16)
        self._port = 0
        self._port_sent = False
        self._system = False
        self._version = ""
        self._quality = 0
        self._options = 0
        self._revision = 0
        self._revoking = False
        self._released = threading.Event()
        self._status = BrowserStatus("", "waiting", 0, monotonic())

    def set_quality(self, target: int, *, adaptive: bool = False, maximum: bool = False) -> None:
        """Publish an explicit user preference without touching either connection."""
        if target not in (0, *LEVELS):
            raise ValueError("Выберите качество из списка.")
        with self._lock:
            options = int(adaptive) + 2 * int(maximum)
            if (target, options) != (self._quality, self._options):
                self._quality = target
                self._options = options
                self._revision += 1
                self._status = replace(self._status, height=0, playback=Playback())

    def revoke(self) -> bool:
        """Keep the tunnel alive briefly until the extension releases its proxy rule."""
        with self._lock:
            self._revoking = True
            self._port = 0
            if not self._port_sent:
                return True
            supports_ack = self._version in ("v2", "v3")
        return supports_ack and self._released.wait(4)

    def status(self) -> BrowserStatus:
        """Stop waiting for an absent profile without retrying a different browser."""
        with self._lock:
            current = self._status
        if monotonic() - current.seen > (15 if current.state in ("active", "watch") else 45):
            raise BrowserError(ISSUES["timeout"], "extension_timeout")
        if current.state in ISSUES:
            raise BrowserError(ISSUES[current.state], "rule_rejected")
        return current

    def activate(self, local: int) -> None:
        """Publish only a verified local SOCKS port once a compatible profile answers."""
        if self._player_only:
            raise BrowserError("Во время замера без резерва нельзя менять маршрут.")
        if not 1 <= local <= 65535 or local == PORT:
            raise BrowserError("Проверьте локальный порт резерва.")
        with self._lock:
            if (
                self._revoking
                or self._status.state != "ready"
                or monotonic() - self._status.seen > 45
            ):
                raise BrowserError(
                    ISSUES.get(self._status.state, ISSUES["timeout"]), "rule_rejected"
                )
            self._port = local

    def exchange(self, data: bytes) -> bytes | None:
        """Authenticate a bounded request, reject replays and bind the reply to its nonce."""
        if len(data) > 384:
            return None
        body, sep, tag = data.rpartition(b".")
        if not sep or not hmac.compare_digest(
            hmac.digest(self._key, body, "sha256").hex().encode(), tag
        ):
            return None
        match = REPORT.fullmatch(body.decode("ascii", errors="replace"))
        if not match:
            return None
        version, stamp, nonce, platform, state, lease, report = match.groups()
        revision = ""
        if version == "v1":
            if not re.fullmatch("[0-9]{1,5}", report) or int(report) > 16384 or state == "released":
                return None
            playback = Playback(height=int(report), action="legacy")
        else:
            revision, _, metrics = report.partition(":")
            try:
                playback = Playback.parse(metrics) if metrics else Playback()
            except ValueError:
                # An invalid player sample cannot take down a working route.
                playback = Playback()
        now = time()
        if abs(now - int(stamp)) > 15:
            return None
        if playback.stream and (
            state != "watch" or (playback.stream.startswith("s") and not windows_direct())
        ):
            playback = replace(playback, stream="")
        with self._lock:
            self._nonces = {k: expiry for k, expiry in self._nonces.items() if expiry >= now}
            if nonce in self._nonces or len(self._nonces) >= 128:
                return None
            self._nonces[nonce] = now + 31
            if self._version and (self._version != version or self._status.platform != platform):
                return None
            if state == "watch" and (
                not self._player_only or version == "v1" or lease != self._lease
            ):
                return None
            if state in ("active", "closed", "released") and (
                lease != self._lease or not (self._port or self._revoking)
            ):
                return None
            if lease != "-" and lease != self._lease:
                return None
            self._version = version
            # The worker releases its proxy layer before sending terminal statuses.
            if lease == self._lease and state in ("closed", "conflict", "unsupported", "failed"):
                self._port_sent = False
                if self._revoking:
                    self._released.set()
            if self._revoking:
                if state == "released":
                    self._released.set()
                state = self._status.state if self._status.state in ISSUES else "closed"
            elif state == "released":
                return None
            elif self._status.state in ISSUES or self._status.state == "closed":
                state = self._status.state
            elif self._player_only:
                if version == "v1":
                    state = "outdated"
                elif state in ("system", "conflict"):
                    state = "ready"
            elif state == "system":
                self._system = True
                state = "ready"
            if self._system and not self._revoking and not windows_direct():
                state = "conflict"
                if self._port_sent and version != "v1":
                    self._revoking = True
            if state in ISSUES or state == "closed":
                self._port = 0
            if state not in ("active", "watch") or (
                version != "v1" and revision != str(self._revision)
            ):
                playback = Playback()
            self._status = BrowserStatus(platform, state, playback.height, monotonic(), playback)
            response = f"ok|{nonce}|{self._lease}|{self._port}".encode()
            # Only v2 and later can acknowledge an explicit revoke.
            # Track delivery even if shutdown races the first active status.
            if self._port:
                self._port_sent = True
            if version != "v1":
                command = (
                    1
                    if self._revoking
                    else 2
                    if self._player_only and state in ("ready", "watch")
                    else 0
                )
                response += f"|{self._quality}|{self._revision}|{command}".encode()
                if version == "v3":
                    response += f"|{self._options}".encode()
            return response + b"." + hmac.digest(self._key, response, "sha256").hex().encode()


class _Server(ThreadingHTTPServer):
    link: BrowserLink

    def server_bind(self) -> None:
        # No hostname lookups and no sharing a Windows listener with another process.
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        self.socket.bind(self.server_address)
        self.server_address = self.socket.getsockname()

    def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
        client, address = self.socket.accept()
        client.settimeout(0.75)
        return client, address

    def handle_error(self, request: object, client_address: object) -> None:
        # No request data in stderr or the application log.
        if isinstance(request, socket.socket):
            request.close()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:
        pass

    def do_POST(self) -> None:
        """Accept only a signed extension call on this exact loopback listener."""
        server = cast(_Server, self.server)
        lengths = self.headers.get_all("Content-Length") or []
        if (
            len(lengths) != 1
            or not re.fullmatch(r"[1-9][0-9]{0,2}", lengths[0])
            or int(lengths[0]) > 384
            or "Transfer-Encoding" in self.headers
        ):
            self.send_error(403)
            return
        # Closing a socket with unread request bytes can reset it on Windows
        # before the client receives the rejection. Read only a bounded frame.
        length = int(lengths[0])
        body = self.rfile.read(length)
        origins = self.headers.get_all("Origin") or []
        if (
            len(body) != length
            or self.path != PATH
            or self.headers.get_all("Host") != [f"{HOST}:{server.server_port}"]
            or self.headers.get_all("X-Flurux") != ["1"]
            or len(origins) > 1
            or (origins and not re.fullmatch(r"(?:chrome|moz)-extension://[a-z0-9-]+", origins[0]))
        ):
            self.send_error(403)
            return
        response = server.link.exchange(body)
        if response is None:
            self.send_error(403)
            return
        self.send_response(200)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


@contextmanager
def listen(link: BrowserLink, port: int = PORT) -> Iterator[int]:
    """Serve only while the user has requested a session with the paired profile."""
    try:
        server = _Server((HOST, port), _Handler)
    except OSError as error:
        raise BrowserError(
            f"Порт связи с браузером {port} недоступен. Проверьте другие экземпляры FLURUX.",
            "port_busy" if getattr(error, "winerror", 0) == 10048 else "extension_unavailable",
        ) from error
    with server:
        server.link = link
        server.server_port = server.socket.getsockname()[1]
        thread = threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True)
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()
