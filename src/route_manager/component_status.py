"""Bounded component stage codes shared by the desktop and isolated helper."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from enum import IntEnum


class Stage(IntEnum):
    """Explicit numbers are part of the launcher exit-code protocol."""

    RIGHTS = 1
    RUNTIME = 2
    FOLDER = 3
    RECEIVE = 4
    HASH = 5
    CONTENTS = 6
    LEASE = 7
    TREE = 8
    STAGE_FILES = 9
    CHECK_STAGE = 10
    ACTIVATE = 11
    REMOVE = 12
    ROLLBACK = 13
    BACKUP = 14
    BEGIN = 20
    DOWNLOAD = 21
    READ = 22
    CHECK_ARCHIVE = 23
    TRANSFER = 24
    PATH = 25
    LAUNCH = 26
    HELPER = 27
    VERIFY = 28
    ENVIRONMENT = 29
    HELPER_INTEGRITY = 30
    HELPER_TOKEN = 31
    PREPARE_ROUTE = 40
    START_ROUTE = 41
    BOOTSTRAP = 42
    READY = 43
    CHECK = 44
    STOP = 45
    CLEANUP = 46
    FINISHED = 47
    BROWSER = 48
    WORK = 49


LABELS = {
    Stage.RIGHTS: "Проверка прав помощника",
    Stage.RUNTIME: "Запуск среды FLURUX",
    Stage.FOLDER: "Проверка каталога установки",
    Stage.RECEIVE: "Получение пакета помощником",
    Stage.HASH: "Сверка контрольной суммы помощником",
    Stage.CONTENTS: "Проверка содержимого пакета",
    Stage.LEASE: "Получение доступа к обновлению",
    Stage.TREE: "Проверка прав на файлы базы",
    Stage.STAGE_FILES: "Запись временной копии",
    Stage.CHECK_STAGE: "Проверка временной копии",
    Stage.ACTIVATE: "Замена базы",
    Stage.REMOVE: "Удаление базы",
    Stage.ROLLBACK: "Восстановление предыдущей базы",
    Stage.BACKUP: "Обработка резервной копии",
    Stage.BEGIN: "Начало операции",
    Stage.DOWNLOAD: "Подготовка или загрузка пакета",
    Stage.READ: "Чтение архива",
    Stage.CHECK_ARCHIVE: "Проверка архива и контрольной суммы",
    Stage.TRANSFER: "Подготовка передачи пакета",
    Stage.PATH: "Проверка пути к помощнику",
    Stage.LAUNCH: "Запуск помощника",
    Stage.HELPER: "Обслуживание компонентов",
    Stage.VERIFY: "Проверка установленной базы",
    Stage.ENVIRONMENT: "Снимок среды Windows",
    Stage.HELPER_INTEGRITY: "Уровень целостности помощника",
    Stage.HELPER_TOKEN: "Чтение прав помощника",
    Stage.PREPARE_ROUTE: "Проверка параметров маршрута",
    Stage.START_ROUTE: "Запуск маршрута",
    Stage.BOOTSTRAP: "Подключение Tor",
    Stage.READY: "Готовность подтверждена",
    Stage.CHECK: "Проверка связи",
    Stage.STOP: "Остановка",
    Stage.CLEANUP: "Выход из обработчика и очистка",
    Stage.FINISHED: "Завершение операции",
    Stage.BROWSER: "Подключение браузера",
    Stage.WORK: "Работа маршрута",
}


def rights_advice(stage: Stage, action: str, code: int) -> str:
    """Separate launcher errors from the rights and integrity of an already running helper."""
    if stage == Stage.HELPER_TOKEN:
        return "Помощник запущен. Windows не дала прочитать права процесса. Сохраните отчёт для администратора."
    if code != 740:
        return ""
    if stage == Stage.RUNTIME:
        return "Помощник запущен. Windows требует повышения прав для запуска среды FLURUX. Проверьте установку."
    if stage == Stage.LAUNCH:
        reason = "Windows требует повышения прав. Запуск помощника не подтверждён."
    elif stage == Stage.RIGHTS:
        reason = "Помощник запущен. Права группы администраторов не подтверждены."
    elif stage == Stage.HELPER_INTEGRITY:
        reason = "Помощник запущен. Уровень целостности его процесса ниже высокого."
    else:
        return ""
    if action not in ("install", "install-chat"):
        return reason + " Обратитесь к администратору для выполнения этой операции."
    package = "Zapret-FLURUX" if action == "install-chat" else "Zapret"
    return (
        reason + " В папке установки запустите FLURUX-Components.exe от имени администратора. "
        f"В версии 0.9.6-dev выберите «{package}» для установки 2.0.0."
    )


_observer: ContextVar[Callable[[Stage], None] | None] = ContextVar("component_stage", default=None)


@contextmanager
def observe(callback: Callable[[Stage], None]) -> Iterator[None]:
    """Attach one observer to the current operation, never to unrelated workers."""
    token = _observer.set(callback)
    try:
        yield
    finally:
        _observer.reset(token)


def mark(stage: Stage) -> None:
    """Notify the current observer without accepting paths, arguments or messages."""
    listener = _observer.get()
    if listener is not None:
        listener(stage)


# Existing native codes use 1 and 2 in the high word. Keep the low word for
# the original status and reserve a distinct range for Python helper failures.
_HELPER_TAG = 0x4600


def encode_status(stage: Stage, code: int) -> int:
    """Tag a helper failure. Preserve successes and non-standard full-width codes."""
    if not 0 < code <= 0xFFFF or not Stage.FOLDER <= stage <= Stage.BACKUP:
        return code
    return ((_HELPER_TAG + stage) << 16) | code


def decode_status(raw: int) -> tuple[Stage, int]:
    """Decode only known tags. Preserve unrelated process exits such as NTSTATUS."""
    tag, code = divmod(raw, 65536)
    if tag in (Stage.RIGHTS, Stage.RUNTIME) and code:
        return Stage(tag), code
    number = tag - _HELPER_TAG
    if (
        Stage.FOLDER <= number <= Stage.BACKUP
        or number in (Stage.HELPER_INTEGRITY, Stage.HELPER_TOKEN)
    ) and code:
        return Stage(number), code
    return Stage.HELPER, raw
