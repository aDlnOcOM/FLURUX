"""Strict, text-free diagnostic records for component maintenance."""

import ctypes as ct
import http.client
import json
import re
import socket
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import uuid
import zipfile
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from ctypes import wintypes as wt
from dataclasses import asdict, dataclass, replace
from datetime import UTC, datetime
from pathlib import Path

from route_manager.component_status import LABELS, Stage, observe, rights_advice
from route_manager.event_checks import PHASES, Evidence, sources
from route_manager.operation_detail import REASONS, Detail, Finding, classify, transfers
from route_manager.private_files import adv, kernel, ptr
from route_manager.route_facts import (
    PURPOSES,
    ROUTES,
    TOR_PHASES,
    TOR_TLS_WAIT,
    TUN_EVENTS,
    RouteFacts,
)
from route_manager.security import sid_name

ACTIONS = {
    **ROUTES,
    "environment": "Диагностика среды",
    "install-chat": "Установка базы Flowseal 2.0.0",
    "install": "Установка Flowseal",
    "verify-base": "Проверка базы 2.0.0",
    "verify": "Проверка Flowseal",
    "remove": "Удаление Flowseal",
    "remove-chat": "Удаление базы 2.0.0",
    "rollback": "Возврат предыдущего пакета",
}
RESULTS = {
    "running": "Выполняется",
    "incomplete": "Завершение не записано",
    "success": "Успешно",
    "failed": "Ошибка",
    "cancelled": "Отменено",
    "skipped": "Пропущено",
    "partial": "Частично",
}
ERRORS = {
    "none": "",
    "win32": "Windows",
    "exit": "Код процесса",
    "archive": "Формат архива",
    "validation": "Проверка данных",
    "timeout": "Время ожидания истекло",
    "http": "Ошибка HTTP",
    "dns": "Ошибка разрешения имени",
    "tls": "Ошибка защищённого соединения TLS",
    "connection": "Ошибка сетевого соединения",
    "file": "Файл недоступен",
    "os_unknown": "Системная ошибка",
    "https": "Проверка HTTPS",
    "cancel": "Отмена операции",
    "unknown": "Неизвестная ошибка",
}
TOKEN_TYPES = {0: "нет данных", 1: "без связанного токена", 2: "полный", 3: "ограниченный"}
INTEGRITY = {0: "нет данных", 1: "низкий", 2: "средний", 3: "высокий", 4: "системный"}
ID = re.compile("[0-9a-f]{16}")
MAX_STEPS = 48


def _admin_group() -> int:
    # Effective membership is independent of TokenElevation on restricted tokens.
    sid = ct.create_string_buffer(68)
    size = wt.DWORD(ct.sizeof(sid))
    enabled = wt.BOOL()
    if not adv.CreateWellKnownSid(26, None, sid, ct.byref(size)):  # WinBuiltinAdministratorsSid
        return -1
    if not adv.CheckTokenMembership(None, sid, ct.byref(enabled)):
        return -1
    return int(bool(enabled.value))


def _token() -> tuple[int, int, int]:
    handle = wt.HANDLE()
    if not adv.OpenProcessToken(wt.HANDLE(-1), 8, ct.byref(handle)):
        return 0, -1, 0
    try:

        def number(kind: int, default: int) -> int:
            value = wt.DWORD()
            used = wt.DWORD()
            if adv.GetTokenInformation(
                handle, kind, ct.byref(value), ct.sizeof(value), ct.byref(used)
            ):
                return int(value.value)
            return default

        # TokenIntegrityLevel contains a mandatory label. Keep only its category.
        level = 0
        label = ct.create_string_buffer(256)
        size = wt.DWORD()
        if adv.GetTokenInformation(handle, 25, label, ct.sizeof(label), ct.byref(size)):
            sid = sid_name(ptr.from_buffer(label))
            if sid.startswith("S-1-16-"):
                level = min(int(sid[7:]) // 4096, 4)
        return number(18, 0), number(20, -1), level
    finally:
        kernel.CloseHandle(handle)


@dataclass(frozen=True, slots=True)
class Environment:
    """Capture only Windows and process properties that can affect elevation."""

    build: int
    revision: int
    bits: int
    token: int
    elevated: int
    integrity: int
    admin_group: int = -1

    @classmethod
    def current(cls) -> "Environment":
        """Collect the caller's actual process token without requesting elevation."""
        import winreg

        revision = -1
        try:
            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                0,
                winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
            ) as key:
                value, kind = winreg.QueryValueEx(key, "UBR")
                if kind == winreg.REG_DWORD:
                    revision = value
        except OSError:
            pass
        try:
            token = _token()
        except (OSError, ValueError):
            token = (0, -1, 0)
        return cls(
            sys.getwindowsversion().build,
            revision,
            struct.calcsize("P") * 8,
            *token,
            _admin_group(),
        )


def _error(exc: BaseException) -> tuple[str, int, int]:
    # Never store str(exc), repr(exc), exception args, filenames or child output.
    if getattr(exc, "incident_reason", "") == "https_no_success":
        return "https", 0, 0
    if isinstance(exc, urllib.error.HTTPError):
        return "http", exc.code if type(exc.code) is int and 100 <= exc.code <= 599 else 0, 0
    wrapped = isinstance(exc, urllib.error.URLError)
    if isinstance(exc, urllib.error.URLError) and isinstance(exc.reason, OSError):
        exc = exc.reason
    raw = getattr(exc, "raw_exit", None)
    code = getattr(exc, "winerror", None)
    if isinstance(exc, (socket.gaierror, ssl.SSLError, ConnectionError, TimeoutError)):
        number = code or exc.errno
        numeric = number if type(number) is int and 0 < number <= 0xFFFFFFFF else 0
        if isinstance(exc, socket.gaierror):
            return "dns", numeric, 0
        if isinstance(exc, ssl.SSLError):
            return "tls", numeric, 0
        return "timeout" if isinstance(exc, TimeoutError) else "connection", numeric, 0
    if type(raw) is int and 0 <= raw <= 0xFFFFFFFF:
        return "exit", code if type(code) is int and 0 < code <= 0xFFFFFFFF else raw, raw
    if type(code) is int and 0 < code <= 0xFFFFFFFF:
        return "win32", code, 0
    if isinstance(exc.__cause__, OSError):
        cause_code = getattr(exc.__cause__, "winerror", None)
        if type(cause_code) is int and 0 < cause_code <= 0xFFFFFFFF:
            return "win32", cause_code, 0
    if isinstance(exc, InterruptedError):
        return "cancel", 0, 0
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "timeout", 0, 0
    if isinstance(exc, http.client.HTTPException):
        return "http", 0, 0
    if isinstance(exc, zipfile.BadZipFile):
        return "archive", 0, 0
    if wrapped:
        return "connection", 0, 0
    if isinstance(exc, OSError):
        return (
            (
                "file"
                if isinstance(
                    exc, (FileNotFoundError, PermissionError, IsADirectoryError, NotADirectoryError)
                )
                else "os_unknown"
            ),
            0,
            0,
        )
    if isinstance(exc, ValueError):
        return "validation", 0, 0
    return "unknown", 0, 0


@dataclass(frozen=True, slots=True)
class Incident:
    """An immutable snapshot. The final step is the current or failed stage."""

    operation: str
    session: str
    version: str
    action: str
    simple: bool
    started: int
    environment: Environment
    steps: tuple[tuple[int, int], ...]
    elapsed: int = 0
    result: str = "running"
    domain: str = "none"
    code: int = 0
    raw_exit: int = 0
    skipped: int = 0
    schema: int = 2
    phase: str = "off"
    evidence: tuple[Evidence, ...] = ()
    route: RouteFacts | None = None
    detail: Detail | None = Detail()
    snapshot_id: str = ""

    def __post_init__(self) -> None:
        numbers = (
            self.started,
            self.elapsed,
            self.code,
            self.raw_exit,
            self.skipped,
            self.schema,
            *asdict(self.environment).values(),
        )
        env = self.environment
        if (
            not all(type(v) is int for v in numbers)
            or self.schema not in (1, 2)
            or (self.schema == 1 and self.detail is not None)
            or not isinstance(self.snapshot_id, str)
            or bool(self.snapshot_id)
            and (self.schema != 2 or not ID.fullmatch(self.snapshot_id))
            or (self.schema == 2 and not isinstance(self.detail, Detail))
            or (
                self.detail is not None
                and any(
                    ms is not None and ms > self.elapsed
                    for ms in (self.detail.first_error_ms, self.detail.ready_ms)
                )
            )
            or not ID.fullmatch(self.operation)
            or not ID.fullmatch(self.session)
            or not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", self.version)
            or self.action not in ACTIONS
            or (self.action in ROUTES) != isinstance(self.route, RouteFacts)
            or (self.route and self.route.tor_steps and self.route.tor_steps[-1][2] > self.elapsed)
            or (
                self.route and self.route.tun_events and self.route.tun_events[-1][1] > self.elapsed
            )
            or type(self.simple) is not bool
            or self.result not in RESULTS
            or self.domain not in ERRORS
            or not 0 < self.started < 32503680000
            or not 0 <= self.elapsed <= 0xFFFFFFFF
            or not 0 <= self.code <= 0xFFFFFFFF
            or not 0 <= self.raw_exit <= 0xFFFFFFFF
            or not 0 <= self.skipped <= 0xFFFFFFFF
            or not 0 <= env.build <= 999999
            or not -1 <= env.revision <= 0xFFFFFFFF
            or env.bits not in (32, 64)
            or env.token not in TOKEN_TYPES
            or env.elevated not in (-1, 0, 1)
            or env.admin_group not in (-1, 0, 1)
            or env.integrity not in INTEGRITY
            or not 1 <= len(self.steps) <= MAX_STEPS
        ):
            raise ValueError("Некорректная запись диагностики.")
        previous = 0
        for step, ms in self.steps:
            if (
                type(step) is not int
                or type(ms) is not int
                or step not in LABELS
                or (step >= 40) != (self.route is not None)
                or not previous <= ms <= self.elapsed
            ):
                raise ValueError("Некорректный этап диагностики.")
            previous = ms
        if (
            self.phase not in PHASES
            or type(self.evidence) is not tuple
            or (self.phase != "off" and (self.result != "failed" or not sources(self.stage)))
            or (
                self.evidence
                and (
                    self.phase == "off"
                    or tuple(e.source for e in self.evidence) != sources(self.stage)
                )
            )
            or (self.phase == "finished" and not self.evidence)
        ):
            raise ValueError("Некорректная сводка Windows.")

    @property
    def stage(self) -> Stage:
        """Get the recorded step without interpreting the text shown to the user."""
        return Stage(self.steps[-1][0])

    def encode(self) -> bytes:
        """Encode only validated fields."""
        data = asdict(self)
        if self.route and not self.route.tun_events:
            del data["route"]["tun_events"]
        if self.schema == 1:
            del data["detail"]
            del data["environment"]["admin_group"]
        if not self.snapshot_id:
            del data["snapshot_id"]
        raw = json.dumps(data, separators=(",", ":")).encode("ascii")
        if len(raw) > (8192 if self.schema == 1 else 16384):
            raise ValueError
        return raw

    @classmethod
    def read(cls, path: Path) -> "Incident":
        """Reject corrupt or extended files and mark interrupted operations."""
        with path.open("rb") as source:
            data = source.read(16385)
        if len(data) > 16384:
            raise ValueError
        obj = json.loads(data)
        if not isinstance(obj, dict) or obj.get("schema") not in (1, 2):
            raise ValueError
        if obj["schema"] == 1:
            if len(data) > 8192 or "detail" in obj:
                raise ValueError
            obj["detail"] = None
        else:
            obj["detail"] = Detail.decode(obj.get("detail"))
        obj["environment"] = Environment(**obj["environment"])
        if obj.get("route") is not None:
            for key in ("tor_steps", "tun_events"):
                if key in obj["route"]:
                    steps = obj["route"][key]
                    if not isinstance(steps, list) or not all(isinstance(x, list) for x in steps):
                        raise ValueError("Некорректные этапы Tor.")
                    obj["route"][key] = tuple(tuple(x) for x in steps)
            obj["route"] = RouteFacts(**obj["route"])
        obj["steps"] = tuple(tuple(item) for item in obj["steps"])
        if "evidence" in obj:
            reports = []
            for check in obj["evidence"]:
                check["events"] = tuple(check["events"])
                reports.append(Evidence(**check))
            obj["evidence"] = tuple(reports)
        entry = cls(**obj)
        if path.stem != entry.operation:
            raise ValueError
        if entry.phase in ("reading", "waiting"):
            return replace(entry, phase="interrupted")
        return replace(entry, result="incomplete") if entry.result == "running" else entry

    def last_completed(self) -> str:
        """Report only steps whose completion the caller actually observed."""
        if (
            self.action == "environment"
            and self.snapshot_id
            and self.result in ("partial", "success")
        ):
            return "Снимок среды сформирован"
        if self.route:
            if self.route.ready:
                return LABELS[Stage.READY]
            if self.route.bootstrap >= 0:
                return f"Tor · {self.route.bootstrap} %"
            if self.result == "success":
                return LABELS[Stage.FINISHED]
            return "нет подтверждённых этапов"
        if self.result == "success":
            return LABELS[self.stage]
        for step, _ in reversed(self.steps[:-1]):
            previous = Stage(step)
            if previous == Stage.HELPER:
                # A tagged failure inside the helper means the process started,
                # not that every intervening step completed successfully.
                if self.stage == Stage.VERIFY:
                    return "Помощник завершился успешно"
                continue
            if previous != Stage.BEGIN:
                return LABELS[previous]
        return "нет подтверждённых этапов"

    def advice(self) -> str:
        """Explain the available evidence without attributing a failure to an unobserved cause."""
        if self.action == "environment":
            return "Проверьте статус каждого источника. Недоступные данные не означают, что функция выключена."
        if self.detail:
            if self.detail.cleanup:
                return REASONS[self.detail.cleanup.reason]
            if self.detail.first and self.detail.first.reason not in (
                "os_unknown",
                "process_exit",
                "unknown",
                "validation",
                "file_error",
                "network_error",
                "timeout",
                "http_error",
                "dns_failed",
            ):
                return REASONS[self.detail.first.reason]
            if self.detail.stop_origin in ("owner_stop", "owner_lost") and not self.detail.first:
                return REASONS[self.detail.stop_origin]
        if self.route and self.result in ("failed", "partial", "skipped"):
            if self.result == "skipped":
                return "Измерений нет. Проверьте параметры и условия выбранного теста."
            if self.route.cleanup in ("pending", "failed"):
                return "Проверьте восстановление исходных настроек после остановки."
            if self.domain == "timeout":
                if (
                    self.route.failure == Stage.BOOTSTRAP
                    and self.route.tor_steps
                    and (hint := TOR_TLS_WAIT.get(self.route.tor_steps[-1][1]))
                ):
                    return (
                        hint
                        + " Сравните прямое подключение и мост в одной сети. Причина задержки неизвестна."
                    )
                return "Истёк срок ожидания. Сравните транспорт и прогресс с успешной попыткой. Причина задержки неизвестна."
            if self.code == 10048:
                return "Локальный порт занят. Проверьте порт в параметрах и повторите запуск."
            return "Сравните параметры с успешным запуском. Проверьте готовность и измерения по отдельности."
        if self.result == "success":
            return "Операция завершена. Доступ к сайтам проверяется отдельно."
        if self.result == "cancelled":
            return "Операция отменена. Для повтора нужна новая команда."
        if self.result == "running":
            return "Дождитесь результата."
        if self.result == "incomplete":
            return "Запись завершения отсутствует. Причина остановки неизвестна."
        if self.domain in ("http", "connection", "dns", "tls", "timeout"):
            return (
                "Проверьте доступ к источнику пакета и повторите загрузку."
                if self.stage == Stage.DOWNLOAD
                else "Проверьте последний этап операции и повторите попытку."
            )
        if self.stage == Stage.VERIFY and self.domain == "exit":
            return "Проверка файлов завершилась с ошибкой. Проверьте установленный пакет."
        if advice := rights_advice(self.stage, self.action, self.code):
            return advice
        if self.code == 740:
            return "Получен код 740. Проверьте права на указанном этапе."
        if any(n in (3077, 8004) for report in self.evidence for n in report.events):
            return "Windows зафиксировала запрет для файла этого этапа. Сохраните отчёт для администратора."
        if self.stage == Stage.PATH or self.code == 1610:
            return "Проверьте установку FLURUX и доступность FLURUX-Components.exe."
        if self.stage == Stage.VERIFY:
            return "Повторите проверку файлов. Если ошибка сохранится, восстановите пакет."
        if self.stage in (Stage.CHECK_ARCHIVE, Stage.HASH, Stage.CONTENTS, Stage.CHECK_STAGE):
            return "Проверьте версию и целостность пакета. Повторите загрузку."
        if self.code in (5, 1338):
            return "Проверьте права на файлы установки. Причина отказа требует проверки."
        if self.code == 32:
            return "Остановите активный Zapret перед обслуживанием."
        return "Причина не установлена. Сохраните отчёт с этапом ошибки."

    def summary(self, *, timeline: bool = True) -> str:
        """Make a shareable report with relative timings and no machine identifiers."""
        env = self.environment
        build = str(env.build) + (f".{env.revision}" if env.revision >= 0 else "")
        states = {-1: "нет данных", 0: "нет", 1: "да"}
        mode = "Простой режим" if self.simple else "Полный режим"
        lines = [
            f"FLURUX {self.version} · {ACTIONS[self.action]}",
            f"{mode} · Попытка {self.operation[:8].upper()}",
            f"{RESULTS[self.result]} · {LABELS[Stage(self.route.failure) if self.route and self.route.failure else self.stage]}",
        ]
        lines.extend(self.detail.lines() if self.detail else ["Сборка неизвестна"])
        if self.route:
            lines.extend(f"{key} · {value}" for key, value in self.route.fields().items())
        if self.domain != "none":
            lines.append(ERRORS[self.domain] + (f" {self.code}" if self.code else ""))
        if self.raw_exit:
            source = (
                "движка"
                if self.route
                else "проверки файлов"
                if self.stage == Stage.VERIFY
                else "помощника"
            )
            lines.append(f"Исходный код завершения {source} · 0x{self.raw_exit:08X}")
        if self.result not in ("success", "running"):
            lines.append(f"Последний успешный шаг · {self.last_completed()}")
        lines.extend(
            [
                self.advice(),
                "",
                f"Windows · сборка {build} · процесс {env.bits} бит",
                f"Токен клиента · {TOKEN_TYPES[env.token]} · Признак повышения Windows · {states[env.elevated]}",
                f"Группа администраторов активна у клиента · {states[env.admin_group]}",
                f"Уровень целостности клиента · {INTEGRITY[env.integrity]}",
            ]
        )
        if self.detail and self.detail.first:
            reason = self.detail.first.reason
            if reason.startswith("install_") or reason == "guard_files":
                lines.append("FluruxGuard · запуск остановлен до проверки токена помощника")
            elif reason == "guard_admin":
                lines.append("Группа администраторов активна у FluruxGuard · нет")
            elif reason == "guard_integrity":
                lines.append("Уровень целостности FluruxGuard · ниже высокого")
            elif reason == "guard_token":
                lines.append("Токен FluruxGuard · проверка не удалась")
        lines.append(f"Длительность · {self.elapsed} мс")
        if self.phase != "off":
            lines.extend(["", PHASES[self.phase]])
            for check in self.evidence:
                lines.extend(check.lines())
            if self.evidence and not any(check.events for check in self.evidence):
                lines.append("Отсутствие совпадений не исключает ограничений Windows.")
        if timeline:
            lines.extend(["", "Ход операции · время от начала"])
            events = [(ms, LABELS[Stage(step)]) for step, ms in self.steps]
            if self.route:
                events.extend(
                    (ms, f"Tor · {percent} % · {TOR_PHASES.get(tag, 'Подключение')}")
                    for percent, tag, ms in self.route.tor_steps
                )
                events.extend((ms, f"TOR · {TUN_EVENTS[key]}") for key, ms in self.route.tun_events)
            lines.extend(f"+{ms} мс   {label}" for ms, label in sorted(events, key=lambda x: x[0]))
        if self.skipped:
            lines.append(f"Пропущено этапов · {self.skipped}")
        return "\n".join(lines)

    def title(self) -> str:
        """Make a local picker label. Absolute timestamps are omitted from exported reports."""
        stamp = datetime.fromtimestamp(self.started, UTC).astimezone()
        detail = " · " + PURPOSES[self.route.purpose] if self.route else ""
        return f"{stamp:%d.%m %H:%M:%S} · {self.operation[:8].upper()} · {RESULTS[self.result]} · {ACTIONS[self.action]}{detail}"


@contextmanager
def record(
    action: str, simple: bool, session: str, version: str, publish: Callable[[Incident], None]
) -> Iterator[str]:
    """Record one worker's stages, retaining the original exception for the caller."""
    start = time.monotonic_ns()
    try:
        entry = Incident(
            uuid.uuid4().hex[:16],
            session,
            version,
            action,
            simple,
            int(time.time()),
            Environment.current(),
            ((int(Stage.BEGIN), 0),),
        )
    except (OSError, ValueError, OverflowError, RuntimeError):
        # An unavailable diagnostic source must not prevent component maintenance.
        yield ""
        return

    def emit(snapshot: Incident) -> None:
        try:
            publish(snapshot)
        except (OSError, ValueError, RuntimeError):
            # The result of the original operation takes precedence over logging.
            return

    emit(entry)

    def elapsed() -> int:
        return min(0xFFFFFFFF, max(entry.elapsed, (time.monotonic_ns() - start) // 1_000_000))

    def advance(stage: Stage) -> None:
        nonlocal entry
        if entry.stage == stage:
            return
        ms = elapsed()
        steps = entry.steps
        full = len(steps) == MAX_STEPS
        if full:
            steps = steps[:1] + steps[2:]
        entry = replace(
            entry,
            steps=(*steps, (int(stage), ms)),
            elapsed=ms,
            skipped=entry.skipped + int(full),
            detail=replace(entry.detail, substage="") if entry.detail else None,
        )
        emit(entry)

    def transfer(step: str, result: Finding | None) -> None:
        nonlocal entry
        if d := entry.detail:
            outcomes = (*d.sources, result) if result and len(d.sources) < 8 else d.sources
            entry = replace(
                entry, detail=replace(d, substage=step, sources=outcomes), elapsed=elapsed()
            )
            emit(entry)

    with observe(advance), transfers(transfer):
        try:
            yield entry.operation
        except Exception as exc:
            domain, code, raw = _error(exc)
            cancelled = domain == "cancel" or (
                code == 1223
                and (domain == "win32" or (domain == "exit" and entry.stage != Stage.VERIFY))
            )
            result = "cancelled" if cancelled else "failed"
            ms = elapsed()
            previous = entry.detail or Detail()
            step = previous.substage or {
                Stage.READ: "read",
                Stage.HASH: "digest",
                Stage.DOWNLOAD: "connect",
                Stage.STAGE_FILES: "write",
                Stage.ACTIVATE: "replace",
                Stage.LAUNCH: "start",
            }.get(entry.stage, "")
            detail = replace(previous, substage=step).failed(classify(exc, step, domain), ms)
            emit(
                replace(
                    entry,
                    result=result,
                    domain=domain,
                    code=code,
                    raw_exit=raw,
                    elapsed=ms,
                    detail=detail,
                )
            )
            raise
        else:
            emit(replace(entry, result="success", elapsed=elapsed()))
