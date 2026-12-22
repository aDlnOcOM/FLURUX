"""Match Windows policy events to the operation in memory. Keep only allowlisted results."""

import ctypes as ct
import os
import sys
import time
import xml.etree.ElementTree as ET
from ctypes import wintypes as wt
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path, PureWindowsPath
from typing import TYPE_CHECKING

from route_manager import FOLDER
from route_manager.component_status import Stage
from route_manager.event_log import CHANNELS, MAX_XML_BYTES, read_events
from route_manager.security import installed_desktop, program_files

if TYPE_CHECKING:
    from route_manager.component_incident import Incident

_MILLISECOND = timedelta(milliseconds=1)
SOURCES = {
    "integrity": "Контроль целостности кода",
    "applocker": "AppLocker",
    "folders": "Защита папок Windows",
    "network": "Сетевые события Security",
}
COVERAGE = {
    "ok": "совпадений нет",
    "denied": "нет прав на чтение",
    "disabled": "журнал отключён",
    "missing": "журнал отсутствует",
    "unavailable": "журнал недоступен",
    "timeout": "время ожидания истекло",
    "unknown": "неизвестный формат части событий",
    "limited": "выборка неполная из-за ограничения размера",
}
FINDINGS = {
    3076: "аудит файла. Эта запись не подтверждает блокировку.",
    3077: "Windows заблокировала загрузку совпавшего файла.",
    8003: "аудит запуска. Эта запись не подтверждает блокировку.",
    8004: "Windows заблокировала запуск совпавшего файла.",
    1123: "Windows запретила программе запись в папку операции. Связь со сбоем возможна.",
    1124: "аудит записи в папку. Эта запись не подтверждает блокировку.",
    5157: "Windows заблокировала исходящее соединение этого процесса по TCP 443. Связь с загрузкой возможна, адрес назначения не сверялся.",
}
PHASES = {
    "off": "",
    "reading": "Проверяем события Windows…",
    "waiting": "Повторим проверку через несколько секунд.",
    "finished": "Проверка событий Windows завершена.",
    "interrupted": "Проверка событий Windows не завершена.",
    "timeout": "Истекло время проверки событий Windows.",
    "unavailable": "Не удалось проверить события Windows.",
}
EXECUTABLES = {
    Stage.LAUNCH: "помощник установки",
    Stage.RUNTIME: "среда FLURUX",
    Stage.CHECK_STAGE: "проверка копии",
    Stage.VERIFY: "проверка базы",
}
WRITES = (Stage.STAGE_FILES, Stage.ACTIVATE, Stage.REMOVE, Stage.BACKUP)


@dataclass(frozen=True, slots=True)
class Evidence:
    """Safe result from one channel. Never keep paths, account names, PIDs or XML."""

    source: str
    status: str
    events: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if (
            self.source not in CHANNELS
            or self.status not in COVERAGE
            or type(self.events) is not tuple
            or len(self.events) > 2
            or any(type(n) is not int or n not in CHANNELS[self.source].ids for n in self.events)
            or tuple(sorted(set(self.events))) != self.events
        ):
            raise ValueError("Неизвестное событие диагностики.")

    def lines(self) -> list[str]:
        """Describe matched policy actions separately from incomplete coverage."""
        label = SOURCES[self.source]
        lines = [f"{label} · {code} · {FINDINGS[code]}" for code in self.events]
        if not lines or self.status != "ok":
            lines.append(f"{label} · {COVERAGE[self.status]}")
        return lines


def sources(stage: Stage) -> tuple[str, ...]:
    """Limit OS queries to the resources used by this step."""
    if stage in EXECUTABLES:
        return ("integrity", "applocker")
    if stage == Stage.DOWNLOAD:
        return ("folders", "network")
    if stage in WRITES:
        return ("folders",)
    return ()


def _paths(path: Path) -> tuple[PureWindowsPath, ...]:
    # Code Integrity and WFP can use NT device paths instead of drive letters.
    paths = [PureWindowsPath(path)]
    if len(path.drive) == 2 and path.is_absolute():
        api = ct.WinDLL("kernel32", use_last_error=True)
        api.QueryDosDeviceW.argtypes = [wt.LPCWSTR, wt.LPWSTR, wt.DWORD]
        api.QueryDosDeviceW.restype = wt.DWORD
        buffer = ct.create_unicode_buffer(32768)
        if api.QueryDosDeviceW(path.drive, buffer, len(buffer)):
            paths.append(PureWindowsPath(buffer.value, *path.parts[1:]))
    return tuple(paths)


@dataclass(frozen=True, slots=True, repr=False)
class Target:
    """Short-lived local match criteria. Never attached to an incident."""

    files: tuple[PureWindowsPath, ...]
    folders: tuple[PureWindowsPath, ...] = ()

    @classmethod
    def for_attempt(cls, item: "Incident", data: Path) -> "Target":
        """Resolve only known executable locations and the selected package directory."""
        if item.stage == Stage.DOWNLOAD:
            return cls(_paths(Path(sys.executable)), _paths(data / "flowseal-updates"))
        if item.stage in (Stage.CHECK_STAGE, Stage.VERIFY):
            return cls(_paths(program_files() / FOLDER / "Security" / "FluruxGuard.exe"))
        desktop = installed_desktop()
        if item.stage == Stage.LAUNCH:
            return cls(_paths(desktop / "FLURUX-Components.exe"))
        runtime = _paths(desktop / "runtime" / "pythonw.exe")
        if item.stage == Stage.RUNTIME:
            return cls(runtime)
        base = "flowseal-2.0.0" if item.action in ("install-chat", "remove-chat") else "flowseal"
        root = program_files() / FOLDER / "Security"
        suffixes = {
            Stage.STAGE_FILES: (".stage",),
            Stage.ACTIVATE: (".stage", "", ".previous"),
            Stage.REMOVE: ("", ".stage", ".previous", ".backup"),
            Stage.BACKUP: (".previous", ".backup"),
        }[item.stage]
        return cls(runtime, tuple(path for ext in suffixes for path in _paths(root / (base + ext))))

    def matches(self, source: str, fields: dict[str, str]) -> bool:
        """Require full path equality, plus the write destination or network context."""
        key = {
            "integrity": "FileName",
            "applocker": "FilePath",
            "network": "Application",
            "folders": "ProcessName",
        }[source]
        raw = fields.get("FullFilePath", "") if source == "applocker" else ""
        raw = raw or fields[key]
        path = PureWindowsPath(raw.removeprefix("\\\\?\\").removeprefix("\\??\\"))
        if not path.root or ".." in path.parts:
            raise ValueError
        if path not in self.files:
            return False
        if source == "folders":
            dest = PureWindowsPath(fields["Path"])
            return ".." not in dest.parts and any(
                dest.is_relative_to(folder) for folder in self.folders
            )
        if source == "network":
            return (
                int(fields["ProcessID"], 0) == os.getpid()
                and fields["Direction"] == "%%14593"
                and fields["Protocol"] == "6"
                and fields["DestPort"] == "443"
            )
        return True


def _match(xml: str, source: str, target: Target, start: int, end: int) -> int | None:
    if len(xml) > MAX_XML_BYTES or "<!" in xml:
        raise ValueError
    spec = CHANNELS[source]
    root = ET.fromstring(xml)
    system = root.find("{*}System")
    if system is None or root.tag.rsplit("}", 1)[-1] != "Event":
        raise ValueError
    provider = system.find("{*}Provider")
    stamp = system.find("{*}TimeCreated")
    if provider is None or stamp is None:
        raise ValueError
    number = int(system.findtext("{*}EventID", ""))
    if (
        provider.get("Name") != spec.provider
        or system.findtext("{*}Channel") != spec.name
        or number not in spec.ids
    ):
        return None
    when = datetime.fromisoformat(stamp.attrib["SystemTime"])
    if when.tzinfo is None:
        raise ValueError
    delta = when - datetime(1970, 1, 1, tzinfo=UTC)
    at = delta // _MILLISECOND
    if not start <= at <= end:
        return None
    if not 0 <= int(system.findtext("{*}Version", "")) <= spec.max_version:
        raise ValueError
    fields: dict[str, str] = {}
    parts = root.findall("{*}EventData/{*}Data")
    if source == "applocker":
        parts += root.findall("{*}UserData/{*}RuleAndFileData/*")
    for part in parts:
        key = part.get("Name", part.tag.rsplit("}", 1)[-1]).replace(" ", "").removesuffix("Buffer")
        if key in (
            "FileName",
            "FullFilePath",
            "FilePath",
            "ProcessName",
            "Path",
            "ProcessID",
            "Application",
            "Direction",
            "Protocol",
            "DestPort",
        ):
            if key in fields:
                raise ValueError
            fields[key] = part.text or ""
    return number if target.matches(source, fields) else None


def collect(item: "Incident", data: Path, end: int, deadline: float) -> tuple[Evidence, ...]:
    """Check only the failing stage. Ignore events from later attempts, even on re-read."""
    channels = sources(item.stage)
    if not channels:
        return ()
    target = Target.for_attempt(item, data)
    since = item.steps[-1][1]
    if item.stage in WRITES or item.stage in (Stage.RUNTIME, Stage.CHECK_STAGE):
        since = next((ms for step, ms in reversed(item.steps) if step == Stage.HELPER), since)
    elapsed = (
        item.detail.first_error_ms
        if item.detail and item.detail.first_error_ms is not None
        else item.elapsed
    )
    start = end - min(30_000, max(0, elapsed - since))
    upper = min(end + 10_000, time.time_ns() // 1_000_000)
    if upper < end:
        raise ValueError("Системное время изменилось.")
    result = []
    for source in channels:
        hits: set[int] = set()
        unknown = False

        def visit(xml: str) -> None:
            nonlocal unknown
            try:
                code = _match(xml, source, target, start, end)
                if code is not None:
                    hits.add(code)
            except (ET.ParseError, ValueError, OverflowError, KeyError):
                unknown = True

        status = read_events(source, end - 30_000, upper, visit, deadline)
        if unknown and status == "ok":
            status = "unknown"
        result.append(Evidence(source, status, tuple(sorted(hits))))
    return tuple(result)
