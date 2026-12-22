"""Typed, bounded, local-only environment snapshots for Windows."""

import json
import re
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_SNAPSHOT = 65536
SOURCES = {
    "architecture": "Архитектура Windows и процесса",
    "cpuid": "Процессор · Rust Core",
    "processor": "Модель CPU · WMI",
    "device_guard": "Защита Windows · WMI",
    "video": "Видеоконтроллеры · WMI",
    "wpf": "Графика WPF и DXGI",
    "inventory": "Установленные компоненты",
}
STATUS = {
    "ok": "получено",
    "timeout": "истекло время ожидания",
    "denied": "нет прав на чтение",
    "unavailable": "нет данных",
    "not_requested": "не запрашивалось",
    "not_applicable": "не применяется",
}
FEATURES = frozenset(
    "SSE SSE2 SSE3 SSSE3 SSE4.1 SSE4.2 AES-NI AVX FMA BMI2 AVX2 AVX512F AVX512DQ AVX512BW AVX512VL".split()
)
ARCHS = ("x64", "x86", "arm64", "arm")
ID = re.compile("[0-9a-f]{16}")


def _number(value: object, maximum: int = 0xFFFFFFFF) -> bool:
    return type(value) is int and 0 <= value <= maximum


def _name(value: object) -> bool:
    return (
        isinstance(value, str)
        and bool(re.fullmatch(r"[\w .()@+\-®,™[\]]{1,128}", value))
        and not re.search(
            r"\bS-1-\d|[0-9a-f]{8}-[0-9a-f]{4}-|\b(?:\d{1,3}\.){3}\d{1,3}\b", value, re.I
        )
    )


def _valid(source: str, data: dict[str, Any]) -> bool:
    if source == "architecture":
        return set(data) == {"os", "process"} and all(x in ARCHS for x in data.values())
    if source == "cpuid":
        flags = ("osxsave", "guest", "xmm", "ymm", "zmm")
        return (
            set(data) == {"vendor", "family", "model", "stepping", "hardware", "available", *flags}
            and data["vendor"] in ("Intel", "AMD", "other")
            and all(_number(data[k], 4095) for k in ("family", "model", "stepping"))
            and all(type(data[k]) is bool for k in flags)
            and all(
                type(data[k]) is list
                and len(data[k]) <= len(FEATURES)
                and all(isinstance(f, str) and f in FEATURES for f in data[k])
                and len(set(data[k])) == len(data[k])
                for k in ("hardware", "available")
            )
            and set(data["available"]) <= set(data["hardware"])
        )
    if source == "processor":
        return set(data) == {"manufacturer", "name"} and all(_name(v) for v in data.values())
    if source == "device_guard":
        return (
            set(data) == {"vbs", "configured", "running"}
            and (data["vbs"] is None or _number(data["vbs"], 2))
            and all(
                data[key] is None or type(data[key]) is bool for key in ("configured", "running")
            )
            and any(v is not None for v in data.values())
        )
    if source == "video":
        rows = data.get("adapters")
        return (
            set(data) == {"adapters"}
            and type(rows) is list
            and 0 < len(rows) <= 16
            and all(
                type(row) is dict
                and set(row) == {"name", "version", "date"}
                and _name(row["name"])
                and (
                    row["date"] is None
                    or isinstance(row["date"], str)
                    and re.fullmatch(r"\d{4}-\d{2}-\d{2}", row["date"])
                )
                and (
                    row["version"] is None
                    or isinstance(row["version"], str)
                    and re.fullmatch(r"[0-9]{1,8}(?:\.[0-9]{1,8}){1,5}", row["version"])
                )
                for row in rows
            )
        )
    if source == "wpf":
        return (
            (
                set(data) == {"tier", "remote", "animation"}
                or (
                    set(data)
                    == {
                        "tier",
                        "remote",
                        "animation",
                        "dpi",
                        "software",
                        "mode",
                        "active_ms",
                        "background_ms",
                        "input_ms",
                        "dxgi",
                    }
                    and type(data["software"]) is bool
                    and _number(data["dpi"], 1920)
                    and data["dpi"] > 0
                    and data["mode"] in ("system", "off", "on", "reduced")
                    and all(
                        data[k] is None or _number(data[k], 60000)
                        for k in ("active_ms", "background_ms", "input_ms")
                    )
                    and (
                        data["dxgi"] is None
                        or (
                            type(data["dxgi"]) is list
                            and len(data["dxgi"]) == 2
                            and all(_number(n, 32) for n in data["dxgi"])
                        )
                    )
                )
            )
            and _number(data["tier"], 2)
            and all(type(data[k]) is bool for k in ("remote", "animation"))
        )
    if source == "inventory":
        return (
            set(data) == {"files", "problems", "core_verified"}
            and all(_number(data[key], 50000) for key in ("files", "problems"))
            and type(data["core_verified"]) is bool
        )
    return False


@dataclass(frozen=True, slots=True)
class Reading:
    """One allowlisted observation, with no raw exceptions, paths or device IDs."""

    source: str
    status: str
    duration_ms: int
    observed_at_utc: int
    data: dict[str, Any]

    def __post_init__(self) -> None:
        if (
            self.source not in SOURCES
            or self.status not in STATUS
            or not _number(self.duration_ms)
            or not _number(self.observed_at_utc, 32503680000)
            or type(self.data) is not dict
            or (not _valid(self.source, self.data) if self.status == "ok" else bool(self.data))
        ):
            raise ValueError("Недопустимое наблюдение.")

    def fields(self, *, local: bool = False) -> dict[str, Any]:
        """Remove free-form hardware names and processor signatures from exported fields."""
        self.__post_init__()
        result = asdict(self)
        data = result["data"]
        if local or not data:
            return result
        if self.source == "processor":
            result["data"] = {}
        elif self.source == "cpuid":
            for key in ("family", "model", "stepping"):
                del data[key]
        elif self.source == "video":
            for row in data["adapters"]:
                del row["name"]
        return result

    def describe(self, *, local: bool = False) -> str:
        """Format missing fields as unknown, independently for VBS and HVCI."""
        heading = SOURCES[self.source]
        if self.status != "ok":
            return f"{heading} · {STATUS[self.status]}"
        d = self.fields(local=local)["data"]
        yes = {True: "да", False: "нет", None: "нет данных"}
        if self.source == "architecture":
            return f"Windows · {d['os']}   /   Процесс · {d['process']}"
        if self.source == "cpuid":
            extra = (
                f" · семейство {d['family']}, модель {d['model']}, степпинг {d['stepping']}"
                if local
                else ""
            )
            hidden = [f for f in d["hardware"] if f not in d["available"]]
            return "\n".join(
                [
                    f"CPU · {d['vendor']}{extra}",
                    f"Признак гипервизора · {yes[d['guest']]}",
                    "Состояние ОС · "
                    + ", ".join(
                        f"{k.upper()} {yes[d[k]]}" for k in ("osxsave", "xmm", "ymm", "zmm")
                    ),
                    "Доступно процессу · "
                    + (", ".join(d["available"]) or "нет отмеченных расширений"),
                    "Заявлено CPU, недоступно процессу · " + (", ".join(hidden) or "нет"),
                ]
            )
        if self.source == "processor":
            return (
                f"{d['manufacturer']} · {d['name']}"
                if local
                else f"{heading} · получено, модель скрыта"
            )
        if self.source == "device_guard":
            states = {0: "выключена", 1: "включена без запуска", 2: "работает", None: "нет данных"}
            return f"VBS · {states[d['vbs']]}\nЦелостность памяти (HVCI) · настроена — {yes[d['configured']]}, работает — {yes[d['running']]}"
        if self.source == "video":
            return "\n".join(
                f"GPU {i} · "
                + (row["name"] + " · " if local else "")
                + f"драйвер {row['version'] or 'нет данных'} · {row['date'] or 'дата неизвестна'}"
                for i, row in enumerate(d["adapters"], 1)
            )
        if self.source == "wpf":
            label = f"WPF · уровень {d['tier']} · удалённый сеанс — {yes[d['remote']]} · системная анимация — {yes[d['animation']]}"
            if "dpi" not in d:
                return label
            modes = {"system": "авто", "off": "выкл.", "on": "вкл.", "reduced": "упрощённая"}
            dxgi = d["dxgi"]
            adapters = (
                "нет данных" if dxgi is None else f"аппаратных {dxgi[0]}, программных {dxgi[1]}"
            )
            times = [
                "—" if d[k] is None else str(d[k])
                for k in ("active_ms", "background_ms", "input_ms")
            ]
            return (
                label
                + f"\nDXGI · {adapters} · масштаб {round(d['dpi'] * 100 / 96)}% · программный режим — {yes[d['software']]}"
                + f"\nАнимация · {modes[d['mode']]} · интервал обновления, мс · окно {times[0]}, фон {times[1]} · задержка ввода, мс · {times[2]}"
            )
        return f"Проверено файлов · {d['files']}, отклонений · {d['problems']}, Core проверен · {yes[d['core_verified']]}"


@dataclass(frozen=True, slots=True)
class Snapshot:
    """A separate record shared by the operations following this measurement."""

    session_id: str
    snapshot_id: str
    number: int
    readings: tuple[Reading, ...]
    schema: int = 1

    def __post_init__(self) -> None:
        if (
            type(self.schema) is not int
            or self.schema != 1
            or not ID.fullmatch(self.session_id)
            or not ID.fullmatch(self.snapshot_id)
            or not _number(self.number)
            or not self.number
            or tuple(r.source for r in self.readings) != tuple(SOURCES)
        ):
            raise ValueError("Недопустимый снимок среды.")

    def describe(self, *, local: bool = False) -> str:
        """Explain the measured environment without attributing a failure to it."""
        stamp = datetime.fromtimestamp(self.readings[0].observed_at_utc, UTC)
        rows = [r.describe(local=local) for r in self.readings]
        return "\n".join(
            [
                f"Снимок среды №{self.number} · {stamp:%Y-%m-%d %H:%M:%S} UTC",
                *filter(None, rows),
                "Состояние защиты и список адаптеров сами по себе не объясняют причину сбоя.",
            ]
        )

    def encode(self, *, local: bool = False) -> bytes:
        """Prepare a validated local file or a model-free export, never arbitrary JSON."""
        self.__post_init__()
        payload = {
            "schema": self.schema,
            "snapshot_id": self.snapshot_id,
            "number": self.number,
            "sources": [r.fields(local=local) for r in self.readings],
        }
        if local:
            payload["session_id"] = self.session_id
        encoded = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False).encode("utf-8")
        if len(encoded) > MAX_SNAPSHOT:
            raise ValueError("Превышен размер снимка.")
        return encoded

    @classmethod
    def read(cls, path: Path, session: str) -> "Snapshot":
        """Check the filename, schema, owner and all fields before using a saved snapshot."""
        with path.open("rb") as stream:
            buf = stream.read(MAX_SNAPSHOT + 1)
        if len(buf) > MAX_SNAPSHOT:
            raise ValueError
        obj = json.loads(buf)
        if (
            not isinstance(obj, dict)
            or set(obj) != {"session_id", "snapshot_id", "number", "schema", "sources"}
            or obj["session_id"] != session
            or obj["snapshot_id"] != path.stem
            or not isinstance(obj["sources"], list)
            or len(obj["sources"]) != len(SOURCES)
        ):
            raise ValueError
        return cls(
            session,
            path.stem,
            obj["number"],
            tuple(Reading(**row) for row in obj["sources"]),
            obj["schema"],
        )
