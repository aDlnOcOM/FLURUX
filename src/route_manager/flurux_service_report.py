"""Link a completed service check to its in-memory route without exporting identity."""

import math
import re
from dataclasses import dataclass, field
from time import strftime
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from route_manager.flurux_checks import Reading

TASKS = {
    *(
        f"{kind} · {site}"
        for kind in ("Сайт", "HTTP/3")
        for site in ("YouTube", "Discord", "Свой сайт")
    ),
    "Видео · превью",
    "Видео · сегменты",
    *(f"Видео · сегмент {i}/{n}" for n in range(2, 7) for i in range(1, n + 1)),
    "STUN · голосовой порт",
    "STUN · контроль UDP",
    "STUN",
}
FAMILIES = {"IPv4", "IPv6", "Авто"}
UNMEASURED = {"Пропущено", "Не измерено"}
STATES = {"Успешно", "Частично", "Сбой", *UNMEASURED}
STAGES = {
    "",
    "DNS",
    "Подключение TCP",
    "Согласование TLS",
    "Установка QUIC",
    "Ожидание первого байта",
    "Загрузка ответа",
    "Этап не определён",
}


def known_stage(value: str) -> bool:
    """Keep only standard stage labels and HTTP status codes."""
    return value in STAGES or bool(re.fullmatch(r"HTTP [3-5][0-9]{2}", value))


def _rounded(value: float | None, limit: int, scale: int = 1) -> int | None:
    if value is None or not math.isfinite(value) or not 0 <= value <= limit:
        return None
    return round(value * scale)


@dataclass(frozen=True, slots=True)
class ServiceSample:
    """Numeric values in fixed units with no endpoints, hashes or free-form details."""

    task: str
    family: str
    status: str
    stage: str
    ms: int | None
    mbps10: int | None
    loss10: int | None
    jitter_ms: int | None

    def __post_init__(self) -> None:
        if self.task not in TASKS or self.family not in FAMILIES or self.status not in STATES:
            raise ValueError
        if not known_stage(self.stage) or self.status == "Успешно" and self.stage:
            raise ValueError
        voice = self.task.startswith("STUN")
        if not voice and (self.loss10 is not None or self.jitter_ms is not None):
            raise ValueError
        if voice and self.mbps10 is not None:
            raise ValueError
        if self.status == "Частично" and not voice:
            raise ValueError
        for number, limit in (
            (self.ms, 60000),
            (self.mbps10, 10_000_000),
            (self.loss10, 1000),
            (self.jitter_ms, 60000),
        ):
            if number is not None and (
                type(number) is not int or not 0 <= number <= limit or self.status in UNMEASURED
            ):
                raise ValueError

    @classmethod
    def from_row(cls, row: "Reading") -> "ServiceSample":
        """Keep the requested service and actual IP family independent of the route score."""
        task = row.name
        if task == "Голос · STUN":
            task = {True: "STUN · голосовой порт", False: "STUN · контроль UDP", None: "STUN"}[
                row.voice_in_scope
            ]
        m = row.measurement
        return cls(
            task,
            row.family,
            row.status,
            row.value if known_stage(row.value) else "",
            _rounded(m.ms, 60000) if m else None,
            _rounded(m.mbps, 1_000_000, 10) if m else None,
            _rounded(m.loss, 100, 10) if m else None,
            _rounded(m.jitter, 60000) if m else None,
        )

    def line(self) -> str:
        """Show absent metrics as absent, preserving genuine zero loss or latency."""
        parts = [self.task, self.family, self.status]
        if self.stage:
            parts.append(self.stage)
        if self.ms is not None:
            parts.append(f"{self.ms} мс")
        if self.mbps10 is not None:
            parts.append(f"{self.mbps10 / 10:g} Мбит/с")
        if self.loss10 is not None:
            parts.append(f"потери {self.loss10 / 10:g}%")
        if self.jitter_ms is not None:
            parts.append(f"джиттер {self.jitter_ms} мс")
        return " · ".join(parts)


@dataclass(frozen=True, slots=True)
class ServiceRun:
    """Last manual series, including explicitly unmeasured tasks."""

    timestamp: str
    rows: tuple[ServiceSample, ...]

    def __post_init__(self) -> None:
        keys = {(row.task, row.family) for row in self.rows}
        if not 1 <= len(self.rows) <= 28 or len(keys) != len(self.rows):
            raise ValueError
        if all(row.status in UNMEASURED for row in self.rows):
            raise ValueError

    def summary(self) -> str:
        """Separate measured successes and misses from unavailable checks."""
        skipped = sum(r.status in UNMEASURED for r in self.rows)
        successes = sum(r.status == "Успешно" for r in self.rows)
        partial = sum(r.status == "Частично" for r in self.rows)
        summary = f"Диагностика · успешно {successes} из {len(self.rows) - skipped}"
        if partial:
            summary += f" · частично {partial}"
        return f"{summary} · без измерения {skipped}"

    def lines(self) -> list[str]:
        """Keep diagnostics separate from the earlier selection and from user experience."""
        lines = [f"Диагностика · {self.timestamp} · тот же сеанс и сеть"]
        lines.extend(row.line() for row in self.rows)
        if any(row.task.startswith("Видео") for row in self.rows):
            lines.append("Загрузка превью и сегментов не подтверждает воспроизведение.")
        if any(row.task.startswith("STUN") for row in self.rows):
            lines.append("STUN проверяет UDP. По этому замеру нельзя оценить слышимость в Discord.")
        return lines


@dataclass(frozen=True, slots=True, eq=False)
class ReviewScope:
    """An identity unique to one activation, even on the same network and method."""

    marker: bytes = field(repr=False)

    @classmethod
    def for_networks(cls, networks: tuple[bytes, ...]) -> "ReviewScope | None":
        """Decline ambiguous or unknown networks without preventing service diagnostics."""
        from route_manager.flurux_checks import network_marker

        if not networks or not networks[0] or len(set(networks)) != 1:
            return None
        return cls(network_marker(networks[0]))

    def collect(self, readings: list["Reading"]) -> ServiceRun | None:
        """Require evidence for every measured row and at least one real measurement."""
        if not self.marker:
            return None
        for row in readings:
            if row.route_changed:
                return None
            if row.measurement is not None:
                if row.measurement.network != self.marker:
                    return None
            elif row.status not in UNMEASURED:
                return None
        try:
            return ServiceRun(
                strftime("%Y-%m-%d %H:%M:%S"), tuple(ServiceSample.from_row(r) for r in readings)
            )
        except ValueError:
            return None
