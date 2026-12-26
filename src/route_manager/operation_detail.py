"""Bounded evidence for v2 incidents. Text from an exception is never persisted."""

import re
import socket
import subprocess
import urllib.error
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from pathlib import Path

BUILD = re.compile(r"(?:stable|dev)-[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}-[0-9a-f]{40}-[0-9]{1,20}")


def build_id() -> str:
    """Return the packaged identifier or an explicit unknown for a source checkout."""
    try:
        with Path(__file__).with_name("build-id.txt").open("rb") as source:
            value = source.read(128).decode("ascii").strip()
        return value if BUILD.fullmatch(value) else ""
    except (OSError, UnicodeError):
        return ""


BUILD_ID = build_id()
STEPS = {
    "": "",
    "edge": "Поиск Edge",
    "extension": "Связь с расширением",
    "tor": "Проверка Tor",
    "tor_files": "Проверка tor.exe",
    "tor_bridges": "Чтение встроенных мостов Snowflake",
    "tor_transport": "Проверка транспорта Tor",
    "tor_repair": "Восстановление комплекта Tor",
    "tor_packaged": "Проверка Tor в папке программы",
    "tor_state": "Подготовка папки данных Tor",
    "tor_session": "Создание файлов сеанса Tor",
    "tor_process": "Открытие журнала и запуск процесса Tor",
    "tun_helper": "Запуск системного адаптера TOR и защиты Windows",
    "tun_routes": "Выбор маршрутов IPv4 и IPv6 в Windows",
    "tun_recheck": "Повторная проверка маршрутов Windows",
    "tun_exit": "Контрольный запрос через системный адаптер TOR",
    "tun_active": "Контроль работающего адаптера TOR",
    "tun_release": "Снятие защиты TOR",
    "tor_repair_cache": "Проверка прежней папки Tor",
    "tor_repair_temp": "Создание временной папки Tor",
    "tor_repair_unpack": "Распаковка файлов Tor",
    "tor_repair_verify": "Проверка распакованных файлов Tor",
    "tor_repair_backup": "Перенос прежней папки Tor",
    "tor_repair_publish": "Установка проверенных файлов Tor",
    "tor_repair_cleanup": "Очистка временной папки Tor",
    "port": "Проверка порта",
    "page": "Запрос страницы",
    "rule": "Применение правила",
    "release": "Снятие правила",
    "monitor": "Работа маршрута",
    "source": "Выбор источника",
    "connect": "Соединение",
    "receive": "Получение данных",
    "read": "Чтение файла",
    "write": "Запись файла",
    "replace": "Замена файла",
    "size": "Размер архива",
    "digest": "Проверка SHA-256",
    "unpack": "Распаковка",
    "files": "Проверка файлов",
    "resolve": "Поиск адресов",
    "start": "Запуск процесса",
    "guard_rights": "Проверка прав FluruxGuard",
    "install_check": "Проверка установки перед запуском помощника",
    "driver": "Загрузка драйвера",
    "https": "Проверка HTTPS",
    "stop": "Остановка",
}
REASONS = {
    "": "",
    "edge_missing": "Microsoft Edge не найден. Проверьте установку браузера.",
    "extension_timeout": "Расширение не ответило вовремя. Откройте связанный профиль.",
    "extension_unavailable": "Нет связи с расширением. Проверьте профиль браузера.",
    "tor_missing": "Файл Tor не найден. Восстановите Tor в настройках.",
    "tor_config": "Проверьте настройки Tor и выбранный транспорт.",
    "tun_replaced": "Windows сменила адаптер TOR. Подтверждение предыдущего маршрута больше не действует.",
    "tun_missing": "Windows не нашла адаптер TOR. Проверьте его состояние в окне «Проверка ядра».",
    "tun_ipv4": "Контрольный маршрут IPv4 не проходит через TOR. Проверьте другие VPN.",
    "tun_ipv6": "Контрольный маршрут IPv6 не проходит через TOR. Проверьте маршрутизацию IPv6.",
    "tun_both": "Оба контрольных маршрута Windows проходят вне TOR или отсутствуют.",
    "tor_exit_direct": "Tor Project не подтвердил выход через Tor.",
    "tor_exit_invalid": "Сервис проверки Tor вернул некорректный ответ.",
    "tun_probe_failed": "Не получено подтверждение от Tor Project. Проверьте доступность сервиса.",
    "tun_stopped": "Системный помощник TOR завершился.",
    "tun_release_failed": "Снятие блокировки TOR не подтверждено.",
    "tor_read_denied": "Нет доступа к файлам Tor. Проверьте выбранный путь или восстановите Tor в настройках.",
    "tor_repair_denied": "Нет доступа к комплекту Tor. Проверьте права на папку данных FLURUX и журнал защиты Windows.",
    "tor_packaged_denied": "Windows запретила чтение Tor в папке программы. Проверьте журнал защиты Windows и права на чтение.",
    "tor_packaged_invalid": "Комплект Tor отсутствует или повреждён. Откройте установщик Full-STANDALONE и выберите «Восстановить».",
    "tor_data_denied": "Нет доступа к данным сеанса. Проверьте права записи в папку данных FLURUX.",
    "tor_process_denied": "Windows отказала в доступе при запуске Tor. Проверьте журнал защиты Windows и доступ к файлам сеанса.",
    "tor_retry_denied": "После восстановления Windows снова отказала в доступе. Проверьте журнал защиты Windows и сохраните отчёт в «Диагностике».",
    "tor_file_busy": "Файл Tor занят. Закройте другие экземпляры FLURUX и повторите подключение.",
    "port_busy": "Порт занят. Выберите свободный порт.",
    "rule_rejected": "Браузер не подтвердил применение правила. Проверьте расширение.",
    "release_unconfirmed": "Браузер не подтвердил отключение прокси. Проверьте расширение.",
    "owner_stop": "Основное подключение остановлено. Резерв отключён.",
    "owner_lost": "Связь с основным маршрутом потеряна. Проверьте подключение.",
    "user_stop": "Получен запрос на остановку.",
    "file_missing": "Файл не найден. Проверьте компоненты.",
    "write_denied": "Нет доступа для записи. Проверьте права на папку.",
    "file_error": "Ошибка файловой операции. Проверьте доступ и свободное место.",
    "size_mismatch": "Размер архива не совпал. Загрузите пакет заново.",
    "digest_mismatch": "SHA-256 не совпадает. Загрузите пакет заново.",
    "archive_invalid": "Проверьте целостность архива.",
    "dns_failed": "Имя не разрешено. Проверьте DNS.",
    "connect_timeout": "Источник не ответил вовремя. Повторите загрузку.",
    "receive_timeout": "Истёк срок ожидания данных. Повторите загрузку.",
    "timeout": "Истёк срок ожидания. Проверьте доступность компонента.",
    "network_error": "Ошибка соединения. Проверьте доступность источника.",
    "http_error": "Сервер вернул ошибку. Проверьте источник.",
    "no_eligible_address": "Нет подходящего адреса. Проверьте DNS и исключения.",
    "https_no_success": "Нет устойчивого ответа HTTPS. Проверьте доступность сайта.",
    "process_exit": "Процесс завершился. Проверьте его код завершения.",
    "guard_admin": "У FluruxGuard нет активных прав администратора. Откройте FLURUX через «Пуск». Если ошибка повторится, обратитесь к администратору.",
    "guard_integrity": "Уровень целостности FluruxGuard ниже высокого. Обратитесь к администратору.",
    "guard_token": "Windows не дала проверить права FluruxGuard. Сохраните отчёт для администратора.",
    "install_registration": "Windows Installer не подтвердил путь к FLURUX. Откройте установленную копию через «Пуск». Проверьте регистрацию в диагностике установщика.",
    "install_ancestor": "Проверка родительской папки или корня диска не пройдена. Проверьте владельца, права и ссылки в пути установки.",
    "install_directory": "Проверка папки FLURUX не пройдена. Проверьте владельца, права и тип диска.",
    "install_component": "Не удалось подтвердить защиту файлов FLURUX. Откройте диагностику установщика этой редакции.",
    "install_unknown": "Проверка установки не пройдена. Проверьте регистрацию MSI и защиту пути в диагностике установщика.",
    "guard_files": "Не удалось проверить FluruxGuard. Проверьте файлы и права в диагностике установщика этой редакции.",
    "driver_load_failed": "Не удалось загрузить драйвер. Проверьте версию и подпись.",
    "os_unknown": "Системная ошибка. Проверьте этап и код операции.",
    "validation": "Проверьте параметры и компоненты.",
    "unknown": "Причина не установлена. Сохраните отчёт об операции.",
    "ok": "Успешно",
}
KINDS = ("", "win32", "errno", "http", "hresult", "ntstatus", "process_exit")
FILE_STEPS = ("write", "read", "replace", "files")


@dataclass(frozen=True, slots=True)
class Finding:
    """One allowlisted result with a nullable, typed system code."""

    reason: str
    code_kind: str = ""
    code: int | None = None

    def __post_init__(self) -> None:
        if (
            not self.reason
            or self.reason not in REASONS
            or self.code_kind not in KINDS
            or bool(self.code_kind) != (self.code is not None)
            or self.code is not None
            and (type(self.code) is not int or not -(2**31) <= self.code <= 0xFFFFFFFF)
            or self.code_kind == "http"
            and not 100 <= int(self.code or 0) <= 599
        ):
            raise ValueError("Некорректная причина.")

    def label(self) -> str:
        """Display zero exit codes and omit absent codes."""
        return self.reason + (f" · {self.code_kind} {self.code}" if self.code is not None else "")


def classify(exc: BaseException, step: str, domain: str, reason: str = "") -> Finding:
    """Use the failing operation and typed signals, never error message fragments."""
    if isinstance(exc, urllib.error.HTTPError):
        return (
            Finding(reason or "http_error", "http", exc.code)
            if type(exc.code) is int and 100 <= exc.code <= 599
            else Finding("http_error")
        )
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, OSError):
        exc = exc.reason
    tag = getattr(exc, "incident_reason", "")
    if not reason and isinstance(tag, str) and tag in REASONS:
        reason = tag
    if reason and isinstance(exc.__cause__, OSError) and not isinstance(exc, OSError):
        exc = exc.__cause__
    if not reason:
        if isinstance(exc, InterruptedError):
            reason = "user_stop"
        elif isinstance(exc, socket.gaierror):
            reason = "dns_failed"
        elif isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
            reason = {
                "connect": "connect_timeout",
                "receive": "receive_timeout",
                "extension": "extension_timeout",
            }.get(step, "timeout")
        elif isinstance(exc, FileNotFoundError):
            reason = "file_missing"
        elif step in FILE_STEPS and isinstance(exc, OSError):
            reason = (
                "write_denied"
                if isinstance(exc, PermissionError) and step in ("write", "replace")
                else "file_error"
            )
        elif domain in ("connection", "dns", "tls", "http") or step in ("connect", "receive"):
            reason = "network_error"
        elif step in ("size", "digest", "unpack") and isinstance(exc, ValueError):
            reason = {
                "size": "size_mismatch",
                "digest": "digest_mismatch",
                "unpack": "archive_invalid",
            }[step]
        elif isinstance(exc, OSError):
            reason = "os_unknown"
        else:
            reason = {
                "exit": "process_exit",
                "validation": "validation",
                "archive": "archive_invalid",
            }.get(domain, "unknown")
    for attr, kind in (
        ("raw_exit", "process_exit"),
        ("ntstatus", "ntstatus"),
        ("hresult", "hresult"),
        ("winerror", "win32"),
        ("errno", "errno"),
    ):
        value = getattr(exc, attr, None)
        if type(value) is int and -(2**31) <= value <= 0xFFFFFFFF:
            return Finding(
                "process_exit" if kind == "process_exit" else reason,
                kind,
                value if kind == "errno" else value & 0xFFFFFFFF,
            )
    return Finding(reason)


_sink: ContextVar[Callable[[str, Finding | None], None] | None] = ContextVar(
    "transfer_sink", default=None
)


@contextmanager
def transfers(sink: Callable[[str, Finding | None], None]) -> Iterator[None]:
    """Bind an anonymous download observer to the current worker only."""
    token = _sink.set(sink)
    try:
        yield
    finally:
        _sink.reset(token)


@dataclass(slots=True)
class Transfer:
    """Track the current I/O operation locally without publishing every chunk."""

    step: str = "source"

    def report(self, finding: Finding | None = None) -> None:
        """Publish a transition or one result for the current source."""
        if sink := _sink.get():
            sink(self.step, finding)


@contextmanager
def source_attempt() -> Iterator[Transfer]:
    """Record one result for each attempt, without URLs, paths or body data."""
    transfer = Transfer("connect")
    transfer.report()
    try:
        yield transfer
    except Exception as error:
        transfer.report(classify(error, transfer.step, ""))
        raise
    else:
        transfer.report(Finding("ok"))


@dataclass(frozen=True, slots=True)
class Detail:
    """Independent startup, owner and cleanup evidence, shared by route and component records."""

    build_id: str = BUILD_ID
    substage: str = ""
    first: Finding | None = None
    first_error_ms: int | None = None
    cleanup: Finding | None = None
    sources: tuple[Finding, ...] = ()
    owner_operation_id: str = ""
    stop_origin: str = ""
    stop_seq: int | None = None
    ready_ms: int | None = None
    process_exited: bool = False

    def __post_init__(self) -> None:
        if (
            self.substage not in STEPS
            or self.stop_origin not in ("", "user_stop", "owner_stop", "owner_lost")
            or self.build_id != ""
            and not BUILD.fullmatch(self.build_id)
            or self.owner_operation_id != ""
            and not re.fullmatch("[0-9a-f]{16}", self.owner_operation_id)
            or (self.first is None) != (self.first_error_ms is None)
            or bool(self.stop_origin) != (self.stop_seq is not None)
            or type(self.process_exited) is not bool
            or any(
                v is not None and (type(v) is not int or not 0 <= v <= 0xFFFFFFFF)
                for v in (self.stop_seq, self.first_error_ms, self.ready_ms)
            )
            or type(self.sources) is not tuple
            or len(self.sources) > 8
            or any(type(v) is not Finding for v in self.sources)
            or any(v is not None and type(v) is not Finding for v in (self.first, self.cleanup))
        ):
            raise ValueError("Некорректные сведения об операции.")

    @classmethod
    def decode(cls, raw: object) -> "Detail":
        """Require every v2 field, including an explicit build identity or unknown."""
        if (
            not isinstance(raw, dict)
            or raw.keys() != cls.__dataclass_fields__.keys()
            or type(raw["sources"]) is not list
        ):
            raise ValueError
        for key in ("first", "cleanup"):
            if raw[key] is not None:
                raw[key] = Finding(**raw[key])
        raw["sources"] = tuple(Finding(**v) for v in raw["sources"])
        return cls(**raw)

    def failed(self, finding: Finding, ms: int) -> "Detail":
        """Keep the first failure intact across teardown."""
        if self.first:
            return self
        return replace(
            self,
            first=finding,
            first_error_ms=ms,
            process_exited=finding.code_kind == "process_exit",
        )

    def lines(self) -> list[str]:
        """Expose categorical evidence in the desktop and support report."""
        lines = ["Сборка · " + (self.build_id or "неизвестна")]
        if self.substage:
            lines.append("Операция · " + STEPS[self.substage])
        if self.ready_ms is not None:
            lines.append(f"Готовность через {self.ready_ms} мс")
        if self.first:
            lines.append(f"Первая причина · +{self.first_error_ms} мс · {self.first.label()}")
        for i, value in enumerate(self.sources, 1):
            lines.append(f"Источник {i} · {value.label()}")
        if self.owner_operation_id:
            lines.append("Основное подключение · " + self.owner_operation_id[:8].upper())
        if self.stop_origin:
            lines.append(f"Остановка · №{self.stop_seq} · {self.stop_origin}")
        if self.cleanup:
            lines.append("Очистка · " + self.cleanup.label())
        return lines
