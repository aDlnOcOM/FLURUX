"""Anonymous measurements for one stability trial and a counterbalanced video series."""

import math
from dataclasses import dataclass, field
from statistics import median

from route_manager.playback import LEVELS, Playback
from route_manager.tor_channels import Channels

UNKNOWN = "не измерено"


@dataclass(slots=True)
class VideoMetrics:
    """Use only observed intervals with a fresh player and increasing timestamps."""

    seconds: float = 0.0
    playing: float = 0.0
    heights: dict[int, float] = field(default_factory=dict)
    dropped_known: bool = True
    changed_stream: bool = False

    def add(self, seconds: float, old: Playback, new: Playback, level: int) -> None:
        """Exclude intentional pauses, seeks and unobserved changes of height."""
        if old.seeks != new.seeks or any(
            p.state in ("paused", "seeking", "hidden", "starting") for p in (old, new)
        ):
            return
        if old.frames == new.frames and old.waiting_ms == new.waiting_ms:
            return
        self.seconds += seconds
        self.dropped_known &= old.dropped is not None and new.dropped is not None
        if (
            old.frames == new.frames
            or not level
            or (old.width, old.height) != (new.width, new.height)
        ):
            return
        # Waiting is not playback at the selected quality.
        played = max(0.0, seconds - (new.waiting_ms - old.waiting_ms) / 1000)
        if played:
            self.playing += played
            self.heights[level] = self.heights.get(level, 0.0) + played

    def share(self, target: int) -> float | None:
        """Return the fraction of known playback at or above a fixed target."""
        if not self.playing or target not in LEVELS:
            return None
        return sum(s for level, s in self.heights.items() if level >= target) / self.playing

    def describe(self, target: int, stalls: int, waiting: int, drops: int) -> list[str]:
        """Report absence explicitly, even when there was a single valid frame."""
        if not self.seconds:
            return [
                "Остановки, ожидание и пропуски кадров · не измерено",
                "Фактическое качество · не измерено",
            ]
        rate = 600 / self.seconds
        lines = [
            f"Наблюдение · {self.seconds:.1f} с   Остановки · {stalls}   Ожидание · {waiting / 1000:.2f} с",
            f"На 10 минут наблюдения · {stalls * rate:.2f} остановок   Ожидание · {waiting * rate / 1000:.2f} с",
            "Пропуски кадров · " + (str(drops) if self.dropped_known else UNKNOWN),
            "Фактическое качество · "
            + (
                "   ".join(
                    f"{level}p · {seconds:.1f} с" for level, seconds in sorted(self.heights.items())
                )
                or UNKNOWN
            ),
        ]
        share = self.share(target)
        if target:
            lines.append(
                f"Не ниже {target}p · "
                + (
                    f"{share:.1%} из {self.playing:.1f} с воспроизведения"
                    if share is not None
                    else UNKNOWN
                )
            )
        if self.changed_stream:
            lines.append("Изменился поток или сбросились счётчики. Сравнение ограничено.")
        return lines


@dataclass(slots=True)
class DatagramMetrics:
    """Sample individual binding requests, never averages of batch medians."""

    replies: list[float] = field(default_factory=list)
    sent: int = 0
    outages: int = 0
    missing: int = 0
    offline: bool = False

    def add(self, times: tuple[float, ...] | None) -> bool:
        """Count four sent requests only after a completed measurement."""
        if times is None or len(times) > 4 or any(not math.isfinite(t) or t < 0 for t in times):
            self.missing += 1
            return False
        self.sent += 4
        self.replies.extend(times)
        if not times and not self.offline:
            self.outages += 1
        self.offline = not times
        return True

    def describe(self) -> list[str]:
        """Separate the UDP reference endpoint from gameplay and voice reports."""
        duration = UNKNOWN
        if self.replies:
            values = sorted(self.replies)
            p95 = values[math.ceil(0.95 * len(values)) - 1]
            duration = f"медиана {median(values):.1f} мс   P95 {p95:.1f} мс"
        loss = f"{1 - len(self.replies) / self.sent:.1%}" if self.sent else UNKNOWN
        return [
            f"UDP · STUN · {duration}",
            f"Ответы · {len(self.replies)}/{self.sent}   Потери · {loss}   Пропущено серий · {self.missing}",
            "Периоды без ответов · " + (str(self.outages) if self.sent else UNKNOWN),
            "Проверен только контрольный узел STUN. Связь в игре и голос требуют подтверждения.",
        ]


@dataclass(slots=True)
class CircuitMetrics:
    """Read only anonymous counters already exposed by the Tor monitor."""

    peak: int | None = None
    linked: int = 0
    readings: int = 0
    multi: int = 0

    def add(self, channels: Channels) -> None:
        """Distinguish unknown traffic from a measured zero."""
        if channels.built is None or not channels.rates:
            return
        self.linked = max(self.linked, len(channels.rates))
        if channels.total is None:
            return
        active = sum(rate is not None and rate > 0 for rate in channels.rates)
        self.peak = max(self.peak or 0, active)
        self.readings += 1
        self.multi += active >= 2

    def describe(self) -> str:
        """Label traffic as a group-level observation, not a video measurement."""
        if self.peak is None:
            return "Принимающие цепочки · не измерено"
        return (
            f"Пик принимающих цепочек · {self.peak}   Максимум связанных · {self.linked}\n"
            f"Две и более принимали данные · {self.multi} из {self.readings} наблюдений группы Tor"
        )


@dataclass(frozen=True, slots=True)
class VideoResult:
    """Keep aggregate observations only, without browser or network identifiers."""

    first_ms: int
    stalls: float
    wait_seconds: float
    share: float

    def describe(self) -> str:
        """Show the same unit and denominator for each trial."""
        return (
            f"первый кадр {self.first_ms} мс · {self.stalls:.2f} остановок · "
            f"ожидание {self.wait_seconds:.2f} с · качество {self.share:.1%}"
        )


@dataclass(slots=True)
class VideoSeries:
    """Two opposite-order pairs. Retain only a single series in memory."""

    results: list[VideoResult] = field(default_factory=list)
    conditions: tuple[object, ...] = field(default=(), repr=False)

    @property
    def expected(self) -> str:
        """Return the next required Conflux preference."""
        return "0110"[len(self.results) : len(self.results) + 1]

    @property
    def hint(self) -> str:
        """Guide the user without changing an active session."""
        if not self.expected:
            return "Серия завершена. Сбросьте её для нового сравнения."
        name = "A · один путь" if self.expected == "0" else "B · несколько путей"
        return f"Следующий замер {len(self.results) + 1}/4 · {name}"

    def check(self, preference: str, conditions: tuple[object, ...]) -> None:
        """Require the planned order and matching controlled variables."""
        if not self.expected or preference != self.expected:
            raise ValueError(self.hint + " Проверьте режим Conflux до подключения.")
        if self.results and self.conditions != conditions:
            raise ValueError("Условия отличаются. Верните исходные параметры или сбросьте серию.")

    def add(self, preference: str, conditions: tuple[object, ...], result: VideoResult) -> None:
        """Append one complete trial after validating it against the first one."""
        self.check(preference, conditions)
        self.conditions = conditions
        self.results.append(result)

    def summary(self) -> str:
        """Compare the two pairs without converting a tie into advice to switch."""
        lines = [
            "Сравнение Conflux · A один путь, B несколько путей",
            "Остановки и ожидание приведены к 10 минутам. Качество — доля времени не ниже цели.",
        ]
        for i, row in enumerate(self.results):
            lines.append(f"{i + 1}. {'ABBA'[i]} · {row.describe()}")
        if len(self.results) < 4:
            lines.append(self.hint)
        else:
            a1, b1, b2, a2 = self.results

            def better(x: VideoResult, y: VideoResult) -> bool:
                return (
                    x.wait_seconds < y.wait_seconds
                    and x.stalls <= y.stalls
                    and x.share >= y.share
                    and x.first_ms <= y.first_ms
                )

            if better(a1, b1) and better(a2, b2):
                lines.append(
                    "В обоих сравнениях меньше ожидания у A без ухудшения остальных показателей."
                )
            elif better(b1, a1) and better(b2, a2):
                lines.append(
                    "В обоих сравнениях меньше ожидания у B без ухудшения остальных показателей."
                )
            else:
                lines.append("Устойчивого преимущества нет. Оставьте текущий режим.")
            lines.append(
                "Сравнение относится к этим четырём замерам. Маршрут вкладки не подтверждён."
            )
        return "\n".join(lines)
