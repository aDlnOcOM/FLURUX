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
from route_manager.component_status import LABELS, Stage, decode_status, mark
from route_manager.flowseal_install import folder, require_pinned_base
from route_manager.security import guard_path, installed_desktop, protected_path
from route_manager.windows import close_handle, elevated_process, process_exit_code, wait_handle


def engine_folder() -> Path:
    """Locate the installed Flowseal binaries."""
    return folder() / "bin"


class VerificationError(ValueError):
    """Retain the verifier exit code separately from the human-readable message."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.raw_exit = code


def verify_installed(*, pinned: bool = False) -> None:
    """Verify the selected installed release without starting the network engine."""
    mark(Stage.VERIFY)
    root = require_pinned_base(folder().parent) if pinned else folder()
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
        self, code: int, stage: str, *, base: bool = False, raw_exit: int | None = None
    ) -> None:
        notes = {
            32: "Остановите активный Zapret перед обновлением.",
            23: "Проверка архива или файлов не пройдена. Повторите загрузку.",
            5: "Проверьте права папки FLURUX и её родительских папок.",
            1338: "Проверьте защиту файлов. Выберите «Восстановить» в установщике FLURUX.",
            1610: "Windows Installer не подтвердил путь к FLURUX. Восстановите установку.",
            31: "Не удалось проверить выпуск или записать файлы. Повторите попытку.",
            740: (
                "Нужны права администратора. Откройте FLURUX-Components.exe из папки FLURUX. "
                "Установите базу 2.0.0 и повторите подключение."
                if base
                else "Нужны права администратора. Подтвердите запрос Windows при повторе. "
                "Если запрос недоступен, обратитесь к администратору."
            ),
            1223: "Вы отменили операцию в окне Windows.",
            1460: "Истекло время проверки файлов. Повторите установку.",
        }
        self.stage = stage
        self.raw_exit = raw_exit
        super().__init__(f"{stage} · Windows {code}. {notes.get(code, 'Операция прервана.')}")
        self.winerror = code


def _maintenance(nonce: str) -> None:
    mark(Stage.PATH)
    launcher = installed_desktop() / "FLURUX-Components.exe"
    base = nonce.startswith("chat-") and nonce != "chat-remove"
    try:
        protected_path(launcher)
    except FileNotFoundError as exc:
        raise ValueError(
            "Помощник FLURUX-Components.exe отсутствует. Восстановите FLURUX через установщик."
        ) from exc
    mark(Stage.LAUNCH)
    try:
        handle = elevated_process(launcher, ["/flowseal", nonce], launcher.parent)
    except OSError as exc:
        code = getattr(exc, "winerror", None)
        if not code:
            raise
        raise MaintenanceError(code, "Запуск помощника", base=base) from exc
    try:
        mark(Stage.HELPER)
        wait_handle(handle, 0xFFFFFFFF)
        raw = process_exit_code(handle)
        if raw:
            stage, code = decode_status(raw)
            mark(stage)
            raise MaintenanceError(code, LABELS[stage], base=base, raw_exit=raw)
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
    progress("Подтвердите установку в окне Windows.")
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
