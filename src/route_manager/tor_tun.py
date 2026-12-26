"""Windows-only, bounded controller for a temporary Tor TUN. No commands or files over IPC."""

import ctypes as ct
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import wintypes as wt
from dataclasses import dataclass
from pathlib import Path
from time import monotonic, sleep

from route_manager import route_trace
from route_manager.operation_detail import REASONS
from route_manager.security import (
    check_engine,
    guard_path,
    guard_session,
    installed_desktop,
    program_files,
    protected_path,
    unlock_network,
)
from route_manager.tor_bundle import packaged_tor
from route_manager.tor_scope import MAX_POLICY, SCOPES, TorScope, tun_config
from route_manager.windows import (
    KERNEL,
    close_handle,
    elevated_process,
    managed_process,
    process_exit_code,
    route_interface,
    system_curl,
    wait_handle,
)

_PIPE = "\\\\.\\pipe\\FLURUX-Tor-"
_SIZE = MAX_POLICY + 128
_API = ct.WinDLL("kernel32", use_last_error=True)
_API.CreateNamedPipeW.argtypes = (wt.LPCWSTR, *([wt.DWORD] * 6), ct.c_void_p)
_API.CreateNamedPipeW.restype = wt.HANDLE
_API.GetProcessId.argtypes = (wt.HANDLE,)
_API.GetProcessId.restype = wt.DWORD
_API.QueryFullProcessImageNameW.argtypes = (wt.HANDLE, wt.DWORD, wt.LPWSTR, ct.POINTER(wt.DWORD))
_IP = ct.WinDLL("iphlpapi")
_IP.ConvertInterfaceAliasToLuid.argtypes = (wt.LPCWSTR, ct.POINTER(ct.c_uint64))
_IP.ConvertInterfaceAliasToLuid.restype = wt.ULONG
_IP.ConvertInterfaceLuidToIndex.argtypes = (ct.POINTER(ct.c_uint64), ct.POINTER(wt.DWORD))
_IP.ConvertInterfaceLuidToIndex.restype = wt.ULONG
_IP.GetExtendedTcpTable.argtypes = (
    ct.c_void_p,
    ct.POINTER(wt.DWORD),
    wt.BOOL,
    wt.ULONG,
    ct.c_int,
    wt.ULONG,
)
_ERRORS = {
    5: "Windows не разрешила запуск системного Tor.",
    87: "Не удалось проверить правила Tor или владельца порта SOCKS5.",
    1223: "Включение системного Tor отменено.",
    1067: "Системный адаптер Tor остановлен. Проверьте другие VPN и права Windows.",
    1460: "Адаптер Tor не подтвердил запуск.",
}


def _engine() -> Path:
    for root in dict.fromkeys((program_files() / "FLURUX", installed_desktop())):
        for folder in ("Security/engines", "engines"):
            path = root / folder / "sing-box/sing-box.exe"
            if path.is_file():
                check_engine(path, privileged=True)
                return path
    raise ValueError("Для системного Tor установите Full-STANDALONE с проверенным sing-box.")


def preflight(entry: Path) -> Path:
    """Require a protected, installed launcher before asking for elevation."""
    root = installed_desktop()
    runtime = root / "runtime/pythonw.exe"
    if entry != root / "run.pyw" or not runtime.is_file():
        raise ValueError(
            "Откройте установленный FLURUX для Windows. Из исходников доступен SOCKS5."
        )
    protected_path(entry)
    protected_path(runtime)
    _engine()
    guard_path()
    return runtime


def _owner(port: int) -> int:
    # MIB_TCPTABLE_OWNER_PID, IPv4 listeners only. SOCKS must bind exactly to loopback.
    size = wt.DWORD()
    for _ in range(4):
        table = ct.create_string_buffer(size.value) if size.value else None
        rc = _IP.GetExtendedTcpTable(table, ct.byref(size), False, socket.AF_INET, 3, 0)
        if rc == 122 and 0 < size.value <= 16_777_216:
            continue
        if rc or table is None:
            raise ct.WinError(rc or 13)
        raw = table.raw
        for i in range(struct.unpack_from("<I", raw)[0]):
            offset = 4 + 24 * i
            if (
                raw[offset + 4 : offset + 8] == b"\x7f\0\0\1"
                and struct.unpack_from(">H", raw, offset + 8)[0] == port
            ):
                return int(struct.unpack_from("<I", raw, offset + 20)[0])
        break
    return 0


def _bypass(tor: int, plugin: str) -> list[str]:
    path = ct.create_unicode_buffer(32768)
    size = wt.DWORD(len(path))
    if not _API.QueryFullProcessImageNameW(tor, 0, path, ct.byref(size)):
        raise ct.WinError(ct.get_last_error())
    exe = Path(path.value)
    if exe != packaged_tor() or plugin not in ("", "lyrebird.exe"):
        raise ValueError("Неверный процесс Tor.")
    # Do not grant a blanket exception to every program named tor.exe or lyrebird.exe.
    paths = [str(exe)]
    if plugin:
        paths.append(str(exe.parent / "pluggable_transports" / plugin))
    return paths


def _serve(token: str) -> int:
    handle = _API.CreateNamedPipeW(
        _PIPE + token, 3 | 0x80000, 8 | 4 | 2 | 1, 1, 65536, 256, 0, None
    )
    if handle == ct.c_void_p(-1).value:
        raise ct.WinError(ct.get_last_error())
    return int(handle)


def _peer(handle: int, pid: int, *, client: bool) -> None:
    result = wt.DWORD()
    query = _API.GetNamedPipeClientProcessId if client else _API.GetNamedPipeServerProcessId
    if not pid or not query(wt.HANDLE(handle), ct.byref(result)) or result.value != pid:
        raise ct.WinError(5)


def _send(handle: int, packet: bytes) -> None:
    size = wt.DWORD()
    if (
        len(packet) > _SIZE
        or not _API.WriteFile(wt.HANDLE(handle), packet, len(packet), ct.byref(size), None)
        or size.value != len(packet)
    ):
        raise ct.WinError(109)


def _receive(handle: int) -> bytes | None:
    size = wt.DWORD()
    if not _API.PeekNamedPipe(wt.HANDLE(handle), None, 0, None, ct.byref(size), None):
        raise ct.WinError(ct.get_last_error())
    if not size.value:
        return None
    if size.value > _SIZE:
        raise ValueError("Превышен размер сообщения.")
    packet = ct.create_string_buffer(size.value)
    if not _API.ReadFile(wt.HANDLE(handle), packet, len(packet), ct.byref(size), None):
        raise ct.WinError(ct.get_last_error())
    return packet.raw[: size.value]


class RouteChange(OSError):
    """Report the missing Windows route separately from a stopped helper."""

    def __init__(self, reason: str, code: int = 0) -> None:
        super().__init__(REASONS[reason])
        self.incident_reason = reason
        if code:
            self.winerror = code


class AdapterError(OSError):
    """The adapter helper has stopped and its original exit code was recorded."""


class ReleaseError(OSError):
    """Windows did not confirm an explicit release of the TOR lock."""


def _adapter_error(code: int) -> OSError:
    message = _ERRORS.get(code, f"Системный Tor завершён. Код Windows {code}.")
    if code != 1223:
        message += " После сбоя откройте «Маршрутизация TOR» → «Снять блокировку TOR»."
    error = AdapterError(message)
    error.winerror = code
    if code != 1223:
        route_trace.tun_event("tun_stopped")
    route_trace.failure(error, "user_stop" if code == 1223 else "tun_stopped")
    return error


@dataclass(frozen=True, slots=True)
class InterfaceChoice:
    """Keep one interface lookup in memory without storing its name or gateway."""

    index: int
    error: int = 0

    def label(self, adapter: int) -> str:
        """Explain what Windows selected for one control address."""
        if self.error:
            return f"Ошибка Windows · {self.error}"
        if not self.index:
            return "Интерфейс не определён"
        if not adapter:
            return "Интерфейс выбран · сравнение недоступно"
        return "Через адаптер TOR" if self.index == adapter else "Другой интерфейс"


type AdapterIdentity = tuple[int, int]


@dataclass(frozen=True, slots=True)
class InterfaceSnapshot:
    """Describe a point-in-time Windows routing decision for both address families."""

    adapter: InterfaceChoice
    ipv4: InterfaceChoice
    ipv6: InterfaceChoice
    luid: int

    @property
    def identity(self) -> AdapterIdentity:
        """Bind a proof to this adapter instance without persisting its identifiers."""
        return self.luid, self.adapter.index

    def issue(self) -> RouteChange | None:
        """Classify disagreement without treating two missing interfaces as a match."""
        index = self.adapter.index
        if not index:
            return RouteChange("tun_missing", self.adapter.error)
        v4, v6 = self.ipv4.index == index, self.ipv6.index == index
        if v4 and v6:
            return None
        reason = "tun_ipv6" if v4 else "tun_ipv4" if v6 else "tun_both"
        return RouteChange(reason, self.ipv4.error or self.ipv6.error)


def _choice(address: str) -> InterfaceChoice:
    try:
        return InterfaceChoice(route_interface(address, strict=True))
    except OSError as exc:
        return InterfaceChoice(0, (getattr(exc, "winerror", 0) or 0) & 0xFFFFFFFF)


def interface_snapshot() -> InterfaceSnapshot:
    """Query Windows locally without sending traffic or resolving any domain."""
    luid = ct.c_uint64()
    index = wt.DWORD()
    code = _IP.ConvertInterfaceAliasToLuid("FLURUX-Tor", ct.byref(luid))
    if not code:
        code = _IP.ConvertInterfaceLuidToIndex(ct.byref(luid), ct.byref(index))
    return InterfaceSnapshot(
        InterfaceChoice(0 if code else index.value, code & 0xFFFFFFFF),
        _choice("1.1.1.1"),
        _choice("2606:4700:4700::1111"),
        luid.value,
    )


def verify_interfaces() -> AdapterIdentity:
    """Verify that Windows selects this TUN for both control addresses."""
    snapshot = interface_snapshot()
    if issue := snapshot.issue():
        raise issue
    return snapshot.identity


def check_adapter(handle: int) -> None:
    """Fail the owning session if its TUN disappears."""
    if wait_handle(handle):
        code = process_exit_code(handle)
        raise _adapter_error(code)


@contextmanager
def adapter(
    entry: Path,
    scope: TorScope,
    pid: int,
    port: int,
    plugin: str,
    cancelled: Callable[[], bool],
    *,
    user_stop: Callable[[], bool] | None = None,
) -> Iterator[int]:
    """Keep the elevated adapter alive only for this running Tor session."""
    runtime = preflight(entry)
    token = f"{os.getpid()}-{secrets.token_hex(16)}"
    pipe = _serve(token)
    child = 0
    connected = False
    try:
        if cancelled():
            raise InterruptedError("Запуск Tor отменён.")
        child = elevated_process(
            runtime, ["-I", "-B", str(entry), "--tor-tun", token], entry.parent
        )
        deadline = monotonic() + 90
        while not cancelled() and monotonic() < deadline:
            check_adapter(child)
            if not connected:
                if not _API.ConnectNamedPipe(wt.HANDLE(pipe), None):
                    code = ct.get_last_error()
                    if code == 536:
                        sleep(0.05)
                        continue
                    if code != 535:
                        raise ct.WinError(code)
                _peer(pipe, _API.GetProcessId(wt.HANDLE(child)), client=True)
                _send(pipe, f"{pid}:{port}:{plugin}:".encode("ascii") + scope.encode().encode())
                connected = True
            if connected:
                try:
                    response = _receive(pipe)
                except OSError:
                    if wait_handle(child, 1000):
                        check_adapter(child)
                    raise
                if response == b"ready":
                    yield child
                    return
            sleep(0.08)
        if cancelled():
            raise InterruptedError("Запуск Tor отменён.")
        raise TimeoutError("Адаптер Tor не ответил. Проверьте разрешение Windows.")
    finally:
        release_failure: OSError | None = None
        if child and connected and user_stop and user_stop():
            try:
                route_trace.mark("tun_release")
                _send(pipe, b"stop")
                if not wait_handle(child, 20000):
                    raise TimeoutError("Не удалось подтвердить снятие блокировки Tor.")
                code = process_exit_code(child)
                if code not in (0, 1223):
                    raise _adapter_error(code)
            except OSError as exc:
                release_failure = exc
                route_trace.failure(exc, "tun_release_failed")
        close_handle(pipe)
        if child:
            try:
                wait_handle(child, 5000)
            finally:
                close_handle(child)
        if release_failure:
            raise ReleaseError(
                "Снятие защиты не подтверждено. Проверьте «Маршрутизация TOR» → «Снять блокировку TOR»."
            ) from release_failure


def _run_tun(pipe: int, tor: int, pid: int, port: int, scope: TorScope, plugin: str) -> int:
    engine = _engine()
    if wait_handle(tor) or _owner(port) != pid:
        return 87
    bypass = _bypass(tor, plugin)
    policy = tun_config(scope, port, bypass, probe=system_curl())
    # Elevated confirmation also protects direct invocation of the isolated helper.
    text = (
        f"Применить маршрут TOR для Windows?\n\n{SCOPES[scope.mode]}\n"
        f"Локальный порт Tor {port}. DNS через Tor. UDP на пути Tor блокируется.\n"
        "Проверка выхода через check.torproject.org. При сбое новые прямые подключения будут заблокированы до ручного снятия защиты или перезагрузки."
    )
    confirmed = threading.Event()
    finished = threading.Event()

    def confirm() -> None:
        try:
            if ct.windll.user32.MessageBoxW(None, text, "FLURUX · Системный TOR", 0x124) == 6:
                confirmed.set()
        finally:
            finished.set()

    # The helper must also exit if the user closes FLURUX with the prompt still open.
    threading.Thread(target=confirm, daemon=True).start()
    until = monotonic() + 70
    while not finished.wait(0.1):
        if wait_handle(tor) or _receive(pipe) is not None or monotonic() > until:
            return 1223
    if not confirmed.is_set():
        return 1223
    if _receive(pipe) is not None or wait_handle(tor) or _owner(port) != pid:
        return 87
    payload = json.dumps(policy, ensure_ascii=False, separators=(",", ":")).encode()
    ready = threading.Event()

    def observe(process: subprocess.Popen[bytes]) -> None:
        stream = process.stdout
        if stream:
            try:
                for line in iter(lambda: stream.readline(4096), b""):
                    if b"sing-box started (" in line:
                        ready.set()
            except (ValueError, OSError):
                # The job owner may close the pipe as soon as the session ends.
                return

    with guard_session(
        "tor-lock", [bypass[0], str(engine), str(int(bool(plugin)))], threading.Event()
    ) as guard:
        with managed_process(
            [str(engine), "run", "-c", "stdin"], engine.parent, None, input_data=payload
        ) as child:
            threading.Thread(target=observe, args=(child,), daemon=True).start()
            deadline = monotonic() + 20
            announced = False
            while True:
                if wait_handle(guard):
                    return process_exit_code(guard) or 1067
                if child.poll() is not None:
                    return child.returncode or 1067
                if wait_handle(tor, 100):
                    return 1067
                request = _receive(pipe)
                if request == b"stop":
                    break
                if request is not None:
                    return 87
                if not announced:
                    if ready.is_set() and _owner(port) == pid:
                        _send(pipe, b"ready")
                        announced = True
                    elif monotonic() > deadline:
                        return 1460
    # Only an explicit stop from the authenticated owner reaches this line.
    unlock_network(tor_only=True)
    return 0


def run_helper(token: str) -> int:
    """Accept exactly one policy from a local controller and stop on pipe closure."""
    match = re.fullmatch(r"([1-9][0-9]{0,9})-[0-9a-f]{32}", token)
    if not match or int(match[1]) > 0xFFFFFFFF or not ct.windll.shell32.IsUserAnAdmin():
        return 5
    # SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS prevents server impersonation.
    pipe = KERNEL.CreateFileW(_PIPE + token, 0xC0000000, 0, None, 3, 0x100000, None)
    if pipe == ct.c_void_p(-1).value:
        return 5
    try:
        _peer(pipe, int(match[1]), client=False)
        deadline = monotonic() + 10
        while (packet := _receive(pipe)) is None:
            if monotonic() > deadline:
                return 1460
            sleep(0.05)
        p, s, client, raw = packet.decode().split(":", 3)
        scope = TorScope.read(raw)
        if not re.fullmatch("[1-9][0-9]{0,9}", p) or not re.fullmatch("[1-9][0-9]{3,4}", s):
            return 87
        if int(p) > 0xFFFFFFFF:
            return 87
        tor = KERNEL.OpenProcess(0x101000, False, int(p))
        if not tor:
            return 5
        try:
            return _run_tun(pipe, tor, int(p), int(s), scope, client)
        finally:
            close_handle(tor)
    except (ValueError, OSError, subprocess.SubprocessError) as exc:
        code = getattr(exc, "winerror", None) or getattr(exc.__cause__, "winerror", None) or 87
        return ct.c_int32(code).value
    finally:
        close_handle(pipe)
