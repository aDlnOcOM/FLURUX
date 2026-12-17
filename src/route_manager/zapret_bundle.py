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
from route_manager.flowseal_install import folder, require_pinned_base
from route_manager.security import guard_path, installed_desktop, protected_path
from route_manager.windows import close_handle, elevated_process, process_exit_code, wait_handle


def engine_folder() -> Path:
    """Locate the installed Flowseal binaries."""
    return folder() / "bin"


def verify_installed(*, pinned: bool = False) -> None:
    """Verify the selected installed release without starting the network engine."""
    root = require_pinned_base(folder().parent) if pinned else folder()
    result = subprocess.run(
        [guard_path(), "verify-base200" if pinned else "verify-flow", root],
        timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        action = "База 2.0.0 → Установить или восстановить" if pinned else "Восстановить"
        raise ValueError(f"Проверка файлов не пройдена. Выберите «{action}».")


def _maintenance(nonce: str) -> None:
    launcher = installed_desktop() / "FLURUX.exe"
    protected_path(launcher)
    handle = elevated_process(launcher, ["/flowseal", nonce], launcher.parent)
    try:
        wait_handle(handle, 0xFFFFFFFF)
        code = process_exit_code(handle)
        if code:
            notes = {
                32: "Остановите активный Zapret перед обновлением.",
                23: "Архив не прошёл проверку подлинности или совместимости.",
                5: "Проверьте права папки FLURUX и её родительских папок. Для установки компонентов используйте защищённую папку Program Files.",
                1338: "Не удалось подтвердить защиту файлов FLURUX. Выберите «Восстановить» в установщике приложения.",
                1610: "Windows Installer не подтвердил путь к FLURUX. Откройте установленную копию через «Пуск» или восстановите её в установщике.",
                31: "Не удалось проверить выпуск или записать файлы. Повторите попытку.",
            }
            raise OSError(notes.get(code, f"Установка прервана. Код Windows {code}."))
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
    with source.open("rb") as f:
        if source.stat().st_size > feed.MAX_ARCHIVE:
            raise ValueError("ZIP превышает 32 МиБ.")
        raw = f.read(feed.MAX_ARCHIVE + 1)
    if len(raw) > feed.MAX_ARCHIVE:
        raise ValueError("ZIP превышает 32 МиБ.")
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        tag = feed.zip_tag(archive)
    if pinned_chat and tag != "2.0.0":
        raise ValueError("Для собственных режимов FLURUX нужен архив Flowseal 2.0.0.")
    if hashlib.sha256(raw).hexdigest() != feed.expected_hash(tag):
        raise ValueError("Проверка SHA-256 не пройдена.")
    if stop.is_set():
        raise InterruptedError("Установка отменена.")
    progress("Подтвердите установку в окне Windows.")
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
