"""Local integrity and prerequisites for a desktop route, without starting it."""

import ctypes as ct
import hashlib
import json
import socket
import stat
import struct
import subprocess
from collections.abc import Callable
from ctypes import wintypes as wt
from dataclasses import dataclass
from pathlib import Path

from route_manager import FOLDER, VERSION, flowseal_install, flurux_policy, game_chat, zapret_bundle
from route_manager.config import (
    MODES,
    TRANSPORTS,
    Settings,
    prepare_tor,
    prepare_zapret,
    socks_port,
    webtunnel_domains,
)
from route_manager.operation_detail import BUILD_ID
from route_manager.security import guard_path, program_files, protected_path
from route_manager.task_policy import TASK_MODE
from route_manager.tor_bundle import VERSION as TOR_VERSION
from route_manager.tor_bundle import bundle_issues, check_packaged_tor, installed_tor, packaged_tor


def desktop_issues(root: Path, system: Path) -> tuple[int, list[str]]:
    """Check the MSI's size and SHA-256 list. Do not follow links outside its roots."""
    count, bad, _ = _inventory(root, system)
    return count, bad


def _inventory(root: Path, system: Path) -> tuple[int, list[str], bool]:
    core_verified = False
    inventory = root / "FLURUX-files.bin"
    protected_path(inventory)
    invalid = "Повреждена опись файлов. Восстановите FLURUX через установщик."
    if not inventory.is_file() or not 4 < inventory.stat().st_size <= 8 * 1024 * 1024:
        raise ValueError(invalid)
    bad: list[str] = []
    seen: set[Path] = set()
    hashes: dict[str, str] = {}
    with inventory.open("rb") as stream:

        def read(size: int) -> bytes:
            block = stream.read(size)
            if len(block) != size:
                raise ValueError(invalid)
            return block

        count = int.from_bytes(read(4), "little")
        if not 0 < count <= 50000:
            raise ValueError(invalid)
        for _ in range(count):
            length, digest, size = struct.unpack("<Q32sH", read(42))
            name = read(size).decode("utf-8")
            rel = Path(name)
            if (
                not rel.parts
                or rel.anchor
                or ".." in rel.parts
                or ":" in name
                or rel in seen
                or not name.isprintable()
            ):
                raise ValueError(invalid)
            seen.add(rel)
            path = system if rel.parts[0] == "Security" else root
            try:
                for part in rel.parts:
                    path /= part
                    info = path.lstat()
                    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                        raise ValueError(f"Ссылка в пути {name}. Восстановите FLURUX.")
                if not stat.S_ISREG(info.st_mode) or info.st_size != length:
                    bad.append(f"{name} — размер или тип изменён")
                    continue
                with path.open("rb") as source:
                    if hashlib.file_digest(source, "sha256").digest() != digest:
                        bad.append(f"{name} — изменён")
                    else:
                        hashes[rel.as_posix()] = digest.hex()
                        if rel == Path("FLURUX.Core.exe") and length:
                            core_verified = True
            except FileNotFoundError:
                bad.append(f"{name} — отсутствует")
            except OSError:
                bad.append(f"{name} — нет доступа")
        if (
            stream.read(1)
            or not {Path("FLURUX.exe"), Path("FLURUX-Components.exe"), Path("run.pyw")} <= seen
        ):
            raise ValueError(invalid)
    if BUILD_ID or "build-components.json" in hashes:
        mismatch = _build_mismatch(root, hashes)
        if mismatch:
            bad.insert(0, "Другая или неполная сборка · " + ", ".join(mismatch))
            core_verified = False
    return count, bad, core_verified


def _build_mismatch(root: Path, hashes: dict[str, str]) -> list[str]:
    """Compare verified file hashes with their build without launching them."""
    name = "build-components.json"
    marker = "src/route_manager/build-id.txt"
    if name not in hashes:
        return ["Опись сборки"]
    with (root / name).open("rb") as stream:
        metadata = json.loads(stream.read(65537))
    if not isinstance(metadata, dict) or not isinstance(metadata.get("sha256"), dict):
        return ["Опись сборки"]
    problems = []
    if (
        not BUILD_ID
        or metadata.get("build_id") != BUILD_ID
        or hashes.get(marker) != hashlib.sha256(BUILD_ID.encode("ascii")).hexdigest()
    ):
        problems.append("Python")
    for key, label in (
        ("FLURUX.Desktop.exe", "Desktop"),
        ("FLURUX.Core.exe", "Core"),
        ("FLURUX.exe", "Launcher"),
        ("Security/FluruxGuard.exe", "Guard"),
    ):
        if key not in hashes or metadata["sha256"].get(key) != hashes[key]:
            problems.append(label)
    return problems


def _port_available(raw: str) -> None:
    port = socks_port(raw)
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise ValueError(f"Порт {port} занят или недоступен. Выберите другой порт.") from exc


@dataclass(frozen=True, slots=True)
class Check:
    """An independent local check. Details stay in the local readiness window."""

    kind: str
    state: str
    code: int = 0
    details: tuple[str, ...] = ()


_TITLES = {
    "core": "Файлы запуска · сверка с ядром Rust",
    "installation": "Установка",
    "bundle": "Комплект Tor",
    "port": "Порт SOCKS5",
    "tor": "Tor",
    "helper": "Системный помощник",
    "base": "База 2.0.0",
    "flowseal": "Flowseal",
    "profile": "Профиль Zapret",
    "Appinfo": "Служба повышения прав Appinfo",
    "WinDivert": "Драйвер WinDivert",
}
_STATES = {
    "ok": "проверено",
    "failed": "ошибка",
    "missing": "не зарегистрирован",
    "denied": "нет прав на чтение состояния",
    "unknown": "состояние недоступно",
    "stopped": "остановлен",
    "running": "работает",
    "pending": "смена состояния",
    "paused": "приостановлен",
}


def _service(name: str) -> Check:
    """Read the status of one relevant service without starting it or changing its settings."""
    if name not in ("Appinfo", "WinDivert"):
        raise ValueError
    api = ct.WinDLL("advapi32.dll", use_last_error=True)
    api.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
    api.OpenSCManagerW.restype = wt.HANDLE
    api.OpenServiceW.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.DWORD]
    api.OpenServiceW.restype = wt.HANDLE
    api.QueryServiceStatus.argtypes = [wt.HANDLE, ct.POINTER(wt.DWORD)]
    api.CloseServiceHandle.argtypes = [wt.HANDLE]

    def failure() -> Check:
        code = ct.get_last_error()
        return Check(name, {5: "denied", 1060: "missing"}.get(code, "unknown"), code)

    manager = api.OpenSCManagerW(None, None, 1)  # SC_MANAGER_CONNECT
    if not manager:
        return failure()
    try:
        service = api.OpenServiceW(manager, name, 4)  # SERVICE_QUERY_STATUS
        if not service:
            return failure()
        try:
            status = (wt.DWORD * 7)()  # SERVICE_STATUS, dwCurrentState is its second field.
            if not api.QueryServiceStatus(service, status):
                return failure()
            return Check(
                name,
                {
                    1: "stopped",
                    2: "pending",
                    3: "pending",
                    4: "running",
                    5: "pending",
                    6: "pending",
                    7: "paused",
                }.get(status[1], "unknown"),
            )
        finally:
            api.CloseServiceHandle(service)
    finally:
        api.CloseServiceHandle(manager)


_STARTUP_FILES = (
    "FLURUX.exe",
    "FLURUX.Desktop.exe",
    "FLURUX-Components.exe",
    "run.pyw",
    "FLURUX-files.bin",
)


def _file_state(path: Path) -> str:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return "missing"
    except OSError:
        return "unreadable"
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT or not stat.S_ISREG(
        info.st_mode
    ):
        return "invalid"
    return "ready" if info.st_size else "empty"


def _compare_core(root: Path, verified: bool) -> Check:
    fallback = Check(
        "core", "unknown", details=("Сверка недоступна. Использована проверка Python.",)
    )
    if not verified:
        return fallback
    try:
        exe = root / "FLURUX.Core.exe"
        protected_path(exe)
        files = {name: _file_state(root / name) for name in _STARTUP_FILES}
        result = subprocess.run(
            [exe, "--component-status"],
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=True,
            timeout=3,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if len(result.stdout) > 2048:
            return fallback
        received = json.loads(result.stdout)
        if not isinstance(received, dict) or received.keys() != {"version", "files"}:
            return fallback
        if received["version"] != f"{VERSION}-dev":
            return fallback
        actual = received["files"]
        if not isinstance(actual, dict) or actual.keys() != files.keys():
            return fallback
    except (OSError, ValueError, RecursionError, subprocess.SubprocessError):
        return fallback
    different = [name for name in files if files[name] != actual[name]]
    if different:
        return Check(
            "core",
            "unknown",
            details=(
                "Результаты различаются. Использована проверка Python.",
                *different,
            ),
        )
    damaged = [name for name in files if files[name] != "ready"]
    if damaged:
        return Check("core", "failed", details=("Обе проверки обнаружили проблемы.", *damaged))
    return Check("core", "ok", details=(f"Результаты совпали для {len(files)} файлов.",))


def inspect_route(
    root: Path, data: Path, settings: Settings, *, compare_core: bool = False
) -> tuple[Check, ...]:
    """Collect independent results for one route without connecting or requesting elevation."""
    checks: list[Check] = []

    def check(kind: str, action: Callable[[], object]) -> None:
        try:
            action()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            code = (
                getattr(exc, "winerror", None)
                or getattr(exc, "raw_exit", None)
                or getattr(exc.__cause__, "winerror", None)
                or 0
            )
            checks.append(Check(kind, "failed", code, (str(exc),)))
        else:
            checks.append(Check(kind, "ok"))

    core_verified = False
    try:
        count, bad, core_verified = _inventory(root, program_files() / FOLDER)
        notes = [f"проверено {count}, отклонений {len(bad)}", *bad[:8]]
        if BUILD_ID:
            notes.append("Сборка · " + BUILD_ID)
        if bad:
            notes.append("Восстановите FLURUX через установщик.")
        checks.append(Check("installation", "failed" if bad else "ok", details=tuple(notes)))
    except (OSError, ValueError) as exc:
        checks.append(
            Check(
                "installation",
                "failed",
                getattr(exc, "winerror", 0) or 0,
                (f"Опись установки недоступна · {exc}",),
            )
        )

    if compare_core:
        checks.append(_compare_core(root, core_verified))

    try:
        managed = installed_tor(data)
        if managed == packaged_tor():
            check_packaged_tor()
            checks.append(
                Check(
                    "bundle", "ok", details=(f"Tor {TOR_VERSION} · проверены 5 файлов установки",)
                )
            )
        elif managed.parents[1].exists():
            issues = bundle_issues(managed.parents[1])
            checks.append(
                Check(
                    "bundle",
                    "failed" if issues else "ok",
                    details=(
                        f"Tor {TOR_VERSION} · "
                        + ("нужно восстановление" if issues else "проверены 5 файлов"),
                        *issues,
                    ),
                )
            )
    except (OSError, ValueError) as exc:
        checks.append(Check("bundle", "failed", getattr(exc, "winerror", 0) or 0, (str(exc),)))
    if settings.mode != "zapret":
        check("port", lambda: _port_available(settings.socks_port))
        check("tor", lambda: prepare_tor(settings))
    if settings.mode != "tor":
        check("helper", guard_path)
        for name in ("Appinfo", "WinDivert"):
            try:
                checks.append(_service(name))
            except OSError as exc:
                checks.append(Check(name, "unknown", getattr(exc, "winerror", 0) or 0))
        pinned = settings.flow_profile in (flurux_policy.MODE, game_chat.MODE, TASK_MODE)
        try:
            if (
                pinned
                or settings.flow_profile
                or flowseal_install.active(flowseal_install.folder().parent).is_dir()
            ):
                check(
                    "base" if pinned else "flowseal",
                    lambda: zapret_bundle.verify_installed(pinned=pinned),
                )
                component = (
                    flowseal_install.chat_base(flowseal_install.folder().parent)
                    if pinned
                    else flowseal_install.active(flowseal_install.folder().parent)
                )
                version = flowseal_install.installed_version(component) or "версия неизвестна"
                result = checks[-1]
                checks[-1] = Check(
                    result.kind,
                    result.state,
                    result.code,
                    (f"Flowseal {version} · " + _STATES[result.state], *result.details),
                )
        except OSError as exc:
            checks.append(Check("flowseal", "unknown", getattr(exc, "winerror", 0) or 0))

        def profile() -> None:
            domains = webtunnel_domains(prepare_tor(settings)) if settings.mode == "cascade" else ()
            prepare_zapret(settings, domains)

        check("profile", profile)
    return tuple(checks)


def describe(checks: tuple[Check, ...], settings: Settings) -> str:
    """Render the local checklist separately from the sanitized incident export."""
    lines = [f"Маршрут · {MODES[settings.mode]}"]
    for item in checks:
        title = _TITLES[item.kind]
        if item.kind == "tor":
            title += " · " + TRANSPORTS.get(settings.transport, "транспорт")
        message = _STATES[item.state]
        if item.kind == "Appinfo":
            message = {
                "stopped": "остановлена",
                "missing": "не зарегистрирована",
                "paused": "приостановлена",
            }.get(item.state, message)
        if item.details:
            message = "\n".join(item.details)
        if item.code:
            message += f" · код {item.code}"
        lines.append(f"{title} · {message}")
    if any(c.kind in ("WinDivert", "Appinfo") for c in checks):
        lines.append(
            "Служба и драйвер могут запускаться по запросу. По их состоянию нельзя установить причину сбоя."
        )
    lines.append("Доступ к сайтам и запрос прав Windows проверяются отдельно.")
    return "\n".join(lines)


def report(root: Path, data: Path, settings: Settings, *, compare_core: bool = False) -> str:
    """Report independent local failures for the selected route and optional components."""
    return describe(inspect_route(root, data, settings, compare_core=compare_core), settings)
