"""Local integrity and prerequisites for a desktop route, without starting it."""

import hashlib
import socket
import stat
import struct
import subprocess
from collections.abc import Callable
from pathlib import Path

from route_manager import flowseal_install, flurux_policy, game_chat, zapret_bundle
from route_manager.config import (
    MODES,
    TRANSPORTS,
    Settings,
    prepare_tor,
    prepare_zapret,
    socks_port,
    webtunnel_domains,
)
from route_manager.security import guard_path, program_files, protected_path
from route_manager.task_policy import TASK_MODE
from route_manager.tor_bundle import bundle_issues, installed_tor


def desktop_issues(root: Path, system: Path) -> tuple[int, list[str]]:
    """Check the MSI's size and SHA-256 list. Do not follow links outside its roots."""
    inventory = root / "FLURUX-files.bin"
    protected_path(inventory)
    invalid = "Повреждена опись файлов. Восстановите FLURUX через установщик."
    if not inventory.is_file() or not 4 < inventory.stat().st_size <= 8 * 1024 * 1024:
        raise ValueError(invalid)
    bad: list[str] = []
    seen: set[Path] = set()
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
            except FileNotFoundError:
                bad.append(f"{name} — отсутствует")
            except OSError:
                bad.append(f"{name} — нет доступа")
        if (
            stream.read(1)
            or not {Path("FLURUX.exe"), Path("FLURUX-Components.exe"), Path("run.pyw")} <= seen
        ):
            raise ValueError(invalid)
    return count, bad


def _port_available(raw: str) -> None:
    port = socks_port(raw)
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", port))
        except OSError as exc:
            raise ValueError(f"Порт {port} занят или недоступен. Выберите другой порт.") from exc


def report(root: Path, data: Path, settings: Settings) -> str:
    """Report independent local failures for the selected route and optional components."""
    lines = [f"Маршрут · {MODES[settings.mode]}"]

    def check(title: str, action: Callable[[], object]) -> None:
        try:
            action()
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            lines.append(f"{title} · {exc}")
        else:
            lines.append(f"{title} · проверено")

    try:
        count, bad = desktop_issues(root, program_files() / "FLURUX")
        lines.append(f"Установка · проверено {count}, отклонений {len(bad)}")
        if bad:
            lines.extend(bad[:8])
            lines.append("Восстановите FLURUX через установщик.")
    except (OSError, ValueError) as exc:
        lines.append(f"Опись установки недоступна · {exc}")

    managed = installed_tor(data)
    if managed.parents[1].exists():
        issues = bundle_issues(managed.parents[1])
        lines.append(
            "Комплект Tor · " + ("нужно восстановление" if issues else "проверены 5 файлов")
        )
        lines.extend(issues)
    if settings.mode != "zapret":
        check("Порт SOCKS5", lambda: _port_available(settings.socks_port))
        check(
            "Tor · " + TRANSPORTS.get(settings.transport, "транспорт"),
            lambda: prepare_tor(settings),
        )
    if settings.mode != "tor":
        check("Системный помощник", guard_path)
        pinned = settings.flow_profile in (flurux_policy.MODE, game_chat.MODE, TASK_MODE)
        if pinned or flowseal_install.folder().is_dir():
            check(
                "База 2.0.0" if pinned else "Flowseal",
                lambda: zapret_bundle.verify_installed(pinned=pinned),
            )

        def profile() -> None:
            domains = webtunnel_domains(prepare_tor(settings)) if settings.mode == "cascade" else ()
            prepare_zapret(settings, domains)

        check("Профиль Zapret", profile)
    lines.append("Доступ к сайтам и запрос прав Windows проверяются отдельно.")
    return "\n".join(lines)
