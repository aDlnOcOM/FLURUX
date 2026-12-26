"""One confirmed Windows adapter DNS session, with independent crash recovery."""

import ctypes as ct
import ipaddress
import json
import msvcrt
import os
import secrets
import socket
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from queue import SimpleQueue
from time import monotonic, sleep
from typing import BinaryIO
from uuid import UUID

from route_manager import ADMIN_PROFILE, FOLDER
from route_manager.dns_catalog import Resolver
from route_manager.dns_probe import dns_sample
from route_manager.dns_windows import (
    LOOPBACK,
    Adapter,
    Servers,
    adapters,
    read_servers,
    verify_listeners,
    write_servers,
)
from route_manager.security import installed_desktop, program_files, protected_path

JOURNAL = "dns-ipv4.json"
_RETRY = "Откройте «Системный VPN» и нажмите «Вернуть DNS»."
_TEST_IP = "192.0.2.53"
# Sharing violation, lock violation, device busy, retry. Never retry access denied.
_TRANSIENT = frozenset({32, 33, 170, 1237})


def challenge_name() -> str:
    """Make a unique, non-public hostname for one Windows resolver check."""
    return f"flurux-{secrets.token_hex(12)}.invalid"


def challenge_rule(name: str) -> dict[str, object]:
    """Answer only the session's test name locally, without an upstream request."""
    return {"domain": [name], "action": "predefined", "answer": [f"{name}. 0 IN A {_TEST_IP}"]}


def _system_check(name: str, results: SimpleQueue[bool]) -> None:
    try:
        answers = socket.getaddrinfo(name + ".", None, socket.AF_INET, socket.SOCK_STREAM)
        results.put({entry[4][0] for entry in answers} == {_TEST_IP})
    except OSError:
        results.put(False)


def validate_upstream(resolver: Resolver) -> None:
    """Reject DNS recursion and destinations that cannot be unicast resolvers."""
    resolver.server()
    if resolver.protocol == "local":
        raise ValueError("Для адаптера выберите внешний сервер вместо «DNS Windows».")
    address = ipaddress.ip_address(resolver.address)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if (
        address.is_loopback
        or address.is_unspecified
        or address.is_multicast
        or address.is_link_local
    ):
        raise ValueError("Выберите DNS-сервер с доступным внешним IP-адресом.")


def _directory() -> Path:
    if not sys.flags.isolated or not ct.windll.shell32.IsUserAnAdmin():
        raise ValueError("Для управления DNS откройте окно «Системный VPN».")
    data = program_files() / FOLDER / ADMIN_PROFILE
    protected_path(data)
    return data


@contextmanager
def _exclusive(data: Path, *, wait: bool = False) -> Iterator[Path]:
    # A cross-session lock prevents another admin window from undoing a live session.
    with (data / "dns-ipv4.lock").open("a+b") as lock:
        lock.seek(0)
        try:
            # A dying parent can close its pipe just before releasing the file lock.
            msvcrt.locking(lock.fileno(), msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise ValueError("Другой сеанс FLURUX управляет DNS. Остановите его.") from exc
        yield data / JOURNAL


def _save(path: Path, guid: UUID, previous: Servers) -> None:
    if path.exists():
        raise ValueError(f"Есть незавершённый сеанс DNS. {_RETRY}")
    record = {"version": 1, "guid": str(guid), "ipv4": previous}
    temporary = path.with_suffix(".tmp")
    with temporary.open("w", encoding="ascii") as out:
        json.dump(record, out)
        out.flush()
        os.fsync(out.fileno())
    temporary.rename(path)


def _restore(path: Path) -> str:
    # Remain under _exclusive. A failed call may have applied the change already.
    for delay in (0.1, 0.3):
        try:
            return _restore_once(path)
        except OSError as exc:
            if getattr(exc, "winerror", None) not in _TRANSIENT:
                raise
            sleep(delay)
    return _restore_once(path)


def _restore_once(path: Path) -> str:
    try:
        record = json.loads(path.read_text(encoding="ascii"))
        if (
            not isinstance(record, dict)
            or type(record.get("version")) is not int
            or record["version"] != 1
            or not isinstance(record.get("guid"), str)
            or not isinstance(record.get("ipv4"), list)
            or not all(isinstance(s, str) for s in record["ipv4"])
        ):
            raise ValueError
        guid = UUID(record["guid"])
        previous = tuple(str(ipaddress.IPv4Address(ip)) for ip in record["ipv4"])
        if not guid.int or LOOPBACK[0] in previous:
            raise ValueError
    except FileNotFoundError:
        return "Нет сохранённых изменений DNS."
    except (ValueError, TypeError, RecursionError) as exc:
        raise ValueError("Повреждена копия настроек DNS. Проверьте IPv4 вручную.") from exc
    current = read_servers(guid)
    if current == LOOPBACK:
        write_servers(guid, previous)
        if read_servers(guid) != previous:
            raise OSError("Windows не подтвердила возврат DNS.")
    elif current != previous:
        path.unlink()
        return "DNS изменён извне. FLURUX сохранил новый выбор."
    path.unlink()
    return "Прежние настройки DNS возвращены." if previous else "Возвращён автоматический DNS."


def recover_dns(*, wait: bool = False) -> str:
    """Restore a stale session from the protected installation directory only."""
    with _exclusive(_directory(), wait=wait) as path:
        try:
            return _restore(path)
        except OSError as exc:
            raise ValueError(f"Не удалось вернуть DNS. Проверьте адаптер. {_RETRY} {exc}") from exc


def watch_dns(source: BinaryIO, output: BinaryIO) -> int:
    """Recover on parent pipe loss. The pipe accepts no configuration or paths."""
    _directory()
    output.write(b"1")
    output.flush()
    try:
        closed = source.read(1) == b"0"
    except OSError:
        closed = False
    if not closed:
        recover_dns(wait=True)
    return 0


@contextmanager
def _watchdog() -> Iterator[subprocess.Popen[bytes]]:
    entry = installed_desktop() / "run.pyw"
    protected_path(entry)
    protected_path(Path(sys.executable))
    # Do not put the recovery process in the engine's kill-on-close job.
    with subprocess.Popen(
        [sys.executable, "-I", "-B", str(entry), "--dns-watch"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        cwd=entry.parent,
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as child:
        assert child.stdout is not None and child.stdin is not None
        ready = threading.Event()

        def handshake(pipe: BinaryIO) -> None:
            if pipe.read(1) == b"1":
                ready.set()

        threading.Thread(target=handshake, args=(child.stdout,), daemon=True).start()
        if not ready.wait(6) or child.poll() is not None:
            if child.poll() is None:
                child.kill()
            raise ValueError("Помощник возврата DNS не запустился. DNS не изменён.")
        try:
            yield child
        finally:
            if child.poll() is None:
                try:
                    child.stdin.write(b"0")
                    child.stdin.close()
                except OSError:
                    pass
                try:
                    child.wait(timeout=4)
                except subprocess.TimeoutExpired:
                    child.kill()


@contextmanager
def _override(path: Path, adapter: Adapter, notify: Callable[[str], None]) -> Iterator[None]:
    from route_manager import route_trace
    from route_manager.component_status import Stage

    guid = adapter.guid
    previous = read_servers(guid)
    if LOOPBACK[0] in previous:
        raise ValueError("В настройках адаптера уже есть 127.0.0.1. Проверьте DNS вручную.")
    _save(path, guid, previous)
    try:
        if read_servers(guid) != previous:
            raise ValueError("DNS изменился до подключения. Проверьте выбор адаптера.")
    except (OSError, ValueError):
        # The adapter has not been written. Do not arm recovery for a later
        # unrelated change, even if the second read lost the adapter.
        path.unlink(missing_ok=True)
        raise
    try:
        write_servers(guid, LOOPBACK)
        if read_servers(guid) != LOOPBACK:
            raise ValueError("Windows не подтвердила новый DNS.")
        route_trace.step(Stage.READY, ready=True)
        yield
    except Exception as error:
        route_trace.failure(error)
        raise
    finally:
        try:
            route_trace.step(Stage.STOP)
            route_trace.step(Stage.CLEANUP)
            notify(_restore(path))
        except (OSError, ValueError) as exc:
            route_trace.step(Stage.CLEANUP, cleanup="failed")
            raise ValueError(f"Не удалось вернуть DNS. {_RETRY} {exc}") from exc


@contextmanager
def adapter_session(
    adapter: Adapter, pid: int, stop: threading.Event, notify: Callable[[str], None], challenge: str
) -> Iterator[Callable[[], None]]:
    """Switch one IPv4 adapter after a live TCP and UDP check and arm rollback."""
    from route_manager import route_trace
    from route_manager.component_status import Stage

    route_trace.step(Stage.CHECK)
    data = _directory()
    notify("Проверка DNS FLURUX по UDP и TCP…")
    verify_listeners(pid)
    for tcp in (False, True):
        if stop.is_set():
            raise ValueError("Запуск DNS отменён.")
        try:
            dns_sample(53, "example.com", tcp=tcp)
        except OSError as exc:
            protocol = "TCP" if tcp else "UDP"
            raise ValueError(f"Нет ответа DNS по {protocol}. Настройки Windows сохранены.") from exc

    with _exclusive(data) as path, _watchdog() as child:
        results: SimpleQueue[bool] = SimpleQueue()
        deadline = 0.0

        def check() -> None:
            nonlocal deadline
            if child.poll() is not None:
                raise ValueError("Помощник возврата DNS остановлен.")
            if read_servers(adapter.guid) != LOOPBACK:
                raise ValueError("DNS адаптера изменился. Сеанс FLURUX остановлен.")
            verify_listeners(pid)
            if deadline and (not results.empty() or monotonic() >= deadline):
                deadline = 0
                if not results.empty() and results.get_nowait():
                    notify(
                        f"DNS IPv4 · {adapter.label} · UDP и TCP отвечают. Windows получила тестовый ответ FLURUX."
                    )
                else:
                    notify(
                        f"DNS IPv4 · {adapter.label} · UDP и TCP отвечают. Запрос Windows через FLURUX не подтверждён. Проверьте другие адаптеры и IPv6."
                    )

        verify_listeners(pid)
        if adapter not in adapters() or stop.is_set() or child.poll() is not None:
            raise ValueError("Запуск DNS отменён. Проверьте подключение адаптера.")
        with _override(path, adapter, notify):
            check()
            notify(f"DNS IPv4 · {adapter.label} · UDP и TCP отвечают. Проверка через Windows…")
            deadline = monotonic() + 12
            threading.Thread(target=_system_check, args=(challenge, results), daemon=True).start()
            yield check
