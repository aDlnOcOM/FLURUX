"""Local session milestones. Never accept or parse free-form process output."""

import json
import stat
import time
import uuid
from datetime import datetime
from pathlib import Path

from route_manager.component_incident import ID, Incident
from route_manager.incident_history import MAX_AGE
from route_manager.private_files import private_directory, safe_directory
from route_manager.profiles import protect

LIMIT = 300
MAX_BYTES = 64 * 1024
LABELS = {
    "open": "Начало сеанса",
    "close": "Сеанс завершён",
    "save": "Настройки сохранены",
    "start": "Подключение",
    "ready": "Компонент готов",
    "failed": "Ошибка",
    "cancel": "Запуск отменён",
    "stop": "Остановлен",
    "tested": "Проверка завершена",
    "installed": "Комплект подготовлен",
}
SOURCES = {
    "app": "FLURUX",
    "zapret": "Zapret",
    "tor": "Tor",
    "both": "Zapret + Tor",
    "cascade": "Каскад",
    "check": "Проверка",
}
type Entry = tuple[int, str, str, str, str, int]


class SessionLog:
    """Store a bounded encrypted summary for the desktop's single user session."""

    def __init__(self, data: Path, session: str, *, keep: bool, admin: bool = False) -> None:
        self.path = data / "journal" / "events.dpapi"
        self.session = session
        self.admin = admin
        self.warning = ""
        self.entries: list[Entry] = []
        self.enabled = False
        self.set_enabled(keep)

    def _read(self) -> list[Entry]:
        try:
            if not safe_directory(self.path.parent):
                raise OSError
            info = self.path.lstat()
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                or info.st_size > MAX_BYTES
            ):
                raise OSError
            with self.path.open("rb") as stream:
                raw = stream.read(MAX_BYTES + 1)
        except FileNotFoundError:
            return []
        if len(raw) > MAX_BYTES:
            raise ValueError
        rows = json.loads(protect(raw, decrypt=True))
        if not isinstance(rows, list) or len(rows) > LIMIT:
            raise ValueError
        now = int(time.time())
        result: list[Entry] = []
        for row in rows:
            if not isinstance(row, list) or len(row) != 6:
                raise ValueError
            stamp, session, source, action, operation, code = row
            if (
                type(stamp) is not int
                or not isinstance(session, str)
                or not ID.fullmatch(session)
                or not isinstance(source, str)
                or source not in SOURCES
                or not isinstance(action, str)
                or action not in LABELS
                or not isinstance(operation, str)
                or (operation and not ID.fullmatch(operation))
                or type(code) is not int
                or not 0 <= code <= 0xFFFFFFFF
            ):
                raise ValueError
            if now - MAX_AGE <= stamp <= now + 60:
                result.append((stamp, session, source, action, operation, code))
        return result

    def set_enabled(self, keep: bool) -> None:
        """Start a fresh segment without copying events from a private interval."""
        self.enabled = keep and not self.admin
        self.entries = []
        self.warning = ""
        if not self.enabled:
            return
        try:
            self.entries = self._read()
        except (OSError, ValueError, RecursionError):
            self.warning = (
                "Журнал не прочитан. Исходный файл сохранён. Очистите журнал для новой записи."
            )
            self.enabled = False
            return
        self.record("open")

    def record(self, action: str, source: str = "app", attempt: Incident | None = None) -> None:
        """Persist only infrequent transitions from the GUI thread, never raw messages."""
        if not self.enabled or action not in LABELS or source not in SOURCES:
            return
        operation = ""
        code = 0
        if attempt and attempt.session == self.session and ID.fullmatch(attempt.operation):
            operation = attempt.operation
            if attempt.domain == "win32" and 0 < attempt.code <= 0xFFFFFFFF:
                code = attempt.code
        now = int(time.time())
        self.entries = [row for row in self.entries[-(LIMIT - 1) :] if row[0] >= now - MAX_AGE]
        self.entries.append((now, self.session, source, action, operation, code))
        try:
            folder = private_directory(self.path.parent)
            encrypted = protect(json.dumps(self.entries, separators=(",", ":")).encode("ascii"))
            temp = folder / (uuid.uuid4().hex + ".part")
            stream = temp.open("xb")
            try:
                with stream:
                    stream.write(encrypted)
                temp.replace(self.path)
            finally:
                temp.unlink(missing_ok=True)
            self.warning = ""
        except OSError:
            self.warning = "Не удалось сохранить журнал. Новые события доступны в этом окне."

    def previous(self) -> list[str]:
        """Format previous sessions in local time with a linkable attempt number."""
        lines = []
        for stamp, session, source, action, operation, code in self.entries:
            if session == self.session:
                continue
            prefix = f"{datetime.fromtimestamp(stamp):%d.%m.%Y %H:%M:%S}  {session[:8].upper()}"
            line = f"{prefix}  {SOURCES[source]}  {LABELS[action]}"
            if operation:
                line += f" · Попытка {operation[:8].upper()}"
            if code:
                line += f" · Windows {code}"
            lines.append(line)
        return lines

    def clear(self, *, keep: bool) -> None:
        """Erase saved milestones even when the current session is private."""
        self.entries.clear()
        self.warning = ""
        if self.admin:
            return
        self.enabled = False
        try:
            if not safe_directory(self.path.parent):
                raise OSError
            self.path.unlink(missing_ok=True)
        except FileNotFoundError:
            pass
        except OSError:
            self.warning = "Файл журнала не удалён. Проверьте доступ к папке журнала."
            return
        self.enabled = keep
