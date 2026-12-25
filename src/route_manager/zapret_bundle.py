"""Apply verified upstream archives through the protected desktop launcher."""

import hashlib
import io
import mmap
import struct
import subprocess
import threading
import uuid
import zipfile
from collections.abc import Callable
from pathlib import Path

from route_manager import flowseal as feed
from route_manager.component_status import LABELS, Stage, decode_status, mark, rights_advice
from route_manager.flowseal_install import active, folder, require_pinned_base
from route_manager.security import guard_path, installed_desktop, protected_path
from route_manager.session_consent import InstallCheckError
from route_manager.windows import close_handle, elevated_process, process_exit_code, wait_handle


def engine_folder() -> Path:
    """Locate the installed Flowseal binaries."""
    return active(folder().parent) / "bin"


class VerificationError(ValueError):
    """Retain the verifier exit code separately from the human-readable message."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.raw_exit = code


def verify_installed(*, pinned: bool = False) -> None:
    """Verify the selected installed release without starting the network engine."""
    mark(Stage.VERIFY)
    root = require_pinned_base(folder().parent) if pinned else active(folder().parent)
    result = subprocess.run(
        [guard_path(), "verify-base200" if pinned else "verify-flow", root],
        timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        action = "База 2.0.0 → Установить или восстановить" if pinned else "Восстановить"
        raise VerificationError(
            result.returncode, f"Проверка файлов не пройдена. Выберите «{action}»."
        )


class MaintenanceError(OSError):
    """Expose the failed step and the original Windows error to the UI."""

    def __init__(
        self, code: int, stage: str, *, action: str = "", raw_exit: int | None = None
    ) -> None:
        notes = {
            32: "Остановите активный Zapret перед обновлением.",
            23: "Проверка архива или файлов не пройдена. Повторите загрузку.",
            5: "Проверьте права папки FLURUX и её родительских папок.",
            1338: "Проверьте защиту файлов. Выберите «Восстановить» в установщике FLURUX.",
            1610: "Windows Installer не подтвердил путь к FLURUX. Восстановите установку.",
            31: "Не удалось проверить выпуск или записать файлы. Повторите попытку.",
            740: "Windows требует повышения прав для этой операции.",
            1223: "Вы отменили операцию при подтверждении прав.",
            1460: "Истекло время проверки файлов. Повторите установку.",
        }
        self.stage = stage
        self.raw_exit = raw_exit
        step = decode_status(raw_exit)[0] if raw_exit is not None else Stage.LAUNCH
        hint = rights_advice(step, action, code) or notes.get(code, "Операция прервана.")
        super().__init__(f"{stage} · Windows {code}. {hint}")
        self.winerror = code


def _maintenance(nonce: str) -> None:
    mark(Stage.PATH)
    launcher = installed_desktop() / "FLURUX-Components.exe"
    action = (
        nonce
        if nonce in ("remove", "chat-remove", "rollback")
        else ("install-chat" if nonce.startswith("chat-") else "install")
    )
    try:
        protected_path(launcher)
    except FileNotFoundError as exc:
        raise ValueError(
            "Помощник FLURUX-Components.exe отсутствует. Восстановите FLURUX через установщик."
        ) from exc
    mark(Stage.LAUNCH)
    try:
        handle = elevated_process(launcher, ["/flowseal", nonce], launcher.parent)
    except InstallCheckError:
        raise
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        if not code:
            raise
        raise MaintenanceError(code, "Запуск помощника", action=action) from exc
    try:
        mark(Stage.HELPER)
        wait_handle(handle, 0xFFFFFFFF)
        raw = process_exit_code(handle)
        if raw:
            stage, code = decode_status(raw)
            mark(stage)
            raise MaintenanceError(code, LABELS[stage], action=action, raw_exit=raw)
    finally:
        close_handle(handle)


def install(
    source: Path,
    stop: threading.Event,
    progress: Callable[[str], None],
    *,
    pinned_chat: bool = False,
) -> None:
    """Authenticate the ZIP before requesting Windows approval to activate it."""
    mark(Stage.READ)
    progress("Проверяем архив Flowseal…")
    with source.open("rb") as f:
        if source.stat().st_size > feed.MAX_ARCHIVE:
            raise ValueError("ZIP превышает 32 МиБ.")
        raw = f.read(feed.MAX_ARCHIVE + 1)
    if len(raw) > feed.MAX_ARCHIVE:
        raise ValueError("ZIP превышает 32 МиБ.")
    mark(Stage.CHECK_ARCHIVE)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        tag = feed.zip_tag(archive)
    if pinned_chat and tag != "2.0.0":
        raise ValueError("Для собственных режимов FLURUX нужен архив Flowseal 2.0.0.")
    if hashlib.sha256(raw).hexdigest() != feed.expected_hash(tag):
        raise ValueError("Проверка SHA-256 не пройдена.")
    if stop.is_set():
        raise InterruptedError("Установка отменена.")
    progress("Подтвердите установку в окне Windows или FLURUX.")
    mark(Stage.TRANSFER)
    nonce = uuid.uuid4().hex
    with mmap.mmap(-1, feed.MAX_ARCHIVE + 4, tagname="Local\\FLURUX-flow-" + nonce) as packet:
        packet.write(struct.pack("<I", len(raw)))
        packet.write(raw)
        _maintenance(("chat-" if pinned_chat else "") + nonce)


def rollback() -> None:
    """Ask the installed launcher to restore its verified previous package."""
    _maintenance("rollback")


def remove(*, pinned_chat: bool = False) -> None:
    """Remove the selected protected installation."""
    _maintenance("chat-remove" if pinned_chat else "remove")
