"""Monotonic, address-free timing of one selection or recovery attempt."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from time import monotonic_ns

from route_manager.engine_metrics import EngineReading
from route_manager.flurux_policy import method_label

MAX_STEPS = 48
MAX_MS = 86_400_000
ORIGINS = ("Подключение", "Восстановление")
LAUNCH_PHASES = ("Запуск метода", "Запуск выбранного метода", "Возврат к прежнему методу")
PHASES = (
    "Поиск адресов",
    *LAUNCH_PHASES,
    "Первая проба",
    "Повторная проба",
    "Другой адрес",
    "Проверка YouTube",
    "Из памяти",
    "После запуска",
)
INTERRUPTIONS = ("", "отменено", "тайм-аут", "сеть изменилась", "ошибка")


class RouteChanged(OSError):
    """The current round no longer uses the original Windows interfaces."""


@dataclass(frozen=True, slots=True)
class Probe:
    """Public site label, IP family and either a failure or a first-byte time."""

    name: str
    family: str
    failure: str
    ms: int | None

    def label(self) -> str:
        """Never imply that a DNS lookup measured first-byte latency."""
        value = self.failure or (f"{self.ms} мс" if self.ms is not None else "адрес найден")
        return " · ".join(part for part in (self.name, self.family, value) if part)


@dataclass(frozen=True, slots=True)
class Step:
    """A single sequential operation, with parallel site replies kept together."""

    start_ms: int
    duration_ms: int
    phase: str
    method: str
    interruption: str
    probes: tuple[Probe, ...]

    def label(self) -> str:
        """Show the method without exposing the request or any endpoint."""
        return self.phase + (" · " + method_label(self.method) if self.method else "")


@dataclass(frozen=True, slots=True)
class EngineUsage:
    """Counters for one recorded launch, with an optional delta up to engine shutdown."""

    step: int
    start_us: int
    work_us: int | None
    peak_kib: int
    reads: int

    def label(self) -> str:
        """Distinguish a live engine from a measured zero CPU delta."""
        work = "нет замера" if self.work_us is None else f"{self.work_us / 1000:.1f} мс"
        return (
            f"CPU · пуск {self.start_us / 1000:.1f} мс · работа {work}"
            f" · пик {self.peak_kib / 1024:.1f} МиБ · чтений {self.reads}"
        )


@dataclass(frozen=True, slots=True)
class Timeline:
    """Elapsed time is measured independently from individual site response times."""

    origin: str
    duration_ms: int
    steps: tuple[Step, ...]
    truncated: bool

    def heading(self) -> str:
        """Identify the attempt and signal a partial recording before any totals."""
        summary = f"{self.origin} · {self.duration_ms} мс · этапов {len(self.steps)}"
        if self.truncated:
            summary += " · показано начало"
        return summary

    def first_deviation(self) -> str:
        """Show the first observed anomaly without inferring a root cause."""
        for index, step in enumerate(self.steps, 1):
            errors = [r.label() for r in step.probes if r.failure]
            if step.interruption:
                errors.append(step.interruption)
            if errors:
                return f"Первое отклонение · №{index} · {step.label()} · " + " / ".join(errors)
        return ""

    def summary(self) -> str:
        """Report elapsed time and any anomaly together in the full review."""
        return "\n".join(filter(None, (self.heading(), self.first_deviation())))

    def cost_lines(self, engine: tuple[EngineUsage, ...] = ()) -> list[str]:
        """Count completed observations, using wall time once per parallel round."""
        if not self.steps:
            return ["Нет записанных этапов для расчёта затрат."]
        launches = [s for s in self.steps if s.phase in LAUNCH_PHASES]
        checks = [
            s for s in self.steps if s.phase not in LAUNCH_PHASES and s.phase != "Поиск адресов"
        ]
        lookups = [s for s in self.steps if s.phase == "Поиск адресов"]
        timing = "Время"
        for name, group in (("DNS", lookups), ("запуски", launches), ("HTTPS", checks)):
            if group:
                timing += f" · {name} {sum(s.duration_ms for s in group)} мс"
        if self.truncated:
            timing += " · только записанные этапы"
        else:
            timing += (
                f" · вне этапов {self.duration_ms - sum(s.duration_ms for s in self.steps)} мс"
            )
        lines = [timing]
        ready = sum(not s.interruption for s in launches)
        returns = sum(s.phase == "Возврат к прежнему методу" for s in launches)
        if launches:
            launches_line = f"Запуски winws2 · готово {ready} из {len(launches)}"
            if self.origin == "Восстановление":
                restarts = sum(s.phase != "Запуск метода" and not s.interruption for s in launches)
                launches_line += f" · перезапусков маршрута {restarts}"
            if returns:
                launches_line += f" · попыток возврата {returns}"
            lines.append(launches_line)
        if checks:
            lines.extend(self._probe_lines(checks))
        if engine:
            cpu = sum(entry.start_us + (entry.work_us or 0) for entry in engine)
            peak = max(entry.peak_kib for entry in engine)
            closed = sum(entry.work_us is not None for entry in engine)
            lines.append(
                f"Замеры winws2 · пусков {len(engine)} из {ready} · с замером работы {closed}"
            )
            lines.append(
                f"По замерам · CPU {cpu / 1000:.1f} мс · пик памяти {peak / 1024:.1f} МиБ"
                f" · чтений {sum(entry.reads for entry in engine)}"
            )
        elif ready:
            lines.append("Нет замеров CPU и памяти winws2.")
        number, slow = max(enumerate(self.steps, 1), key=lambda pair: pair[1].duration_ms)
        if slow.duration_ms:
            lines.append(f"Дольше всего · №{number} · {slow.label()} · {slow.duration_ms} мс")
        interrupted = sum(bool(s.interruption) for s in self.steps)
        if interrupted:
            lines.append(
                f"Прервано этапов {interrupted}. Учтены только записанные результаты проб."
            )
        return lines

    @staticmethod
    def _probe_lines(checks: list[Step]) -> list[str]:
        probes = [p for s in checks for p in s.probes]
        if not probes:
            return ["Пробы HTTPS · нет записанных результатов"]
        passed = sum(not p.failure for p in probes)
        timeouts = sum(p.failure.startswith("тайм-аут") for p in probes)
        limited = sum(p.failure == "HTTP 429" for p in probes)
        alternate = sum(len(s.probes) for s in checks if s.phase == "Другой адрес")
        counts = [f"Пробы HTTPS · успешно {passed} из {len(probes)}"]
        if timeouts:
            counts.append(f"тайм-аутов {timeouts}")
        if limited:
            counts.append(f"HTTP 429 — {limited}")
        if alternate:
            counts.append(f"на другом адресе {alternate}")
        lines = [" · ".join(counts)]
        sites: dict[str, list[Probe]] = {}
        for probe in probes:
            sites.setdefault(probe.name, []).append(probe)
        if len(sites) > 1:
            lines.append(
                "Все пробы · "
                + " · ".join(
                    f"{name} {sum(not p.failure for p in replies)}/{len(replies)}"
                    for name, replies in sites.items()
                )
            )
        return lines

    def lines(self, engine: tuple[EngineUsage, ...] = ()) -> list[str]:
        """Render relative timings in completion order without reconstructing missing data."""
        result = ["Ход попытки · время от начала и длительность каждого этапа"]
        samples = {entry.step: entry for entry in engine}
        for i, step in enumerate(self.steps, 1):
            result.append(
                f"{i}. +{step.start_ms} мс · {step.label()} · {step.duration_ms} мс"
                + (f" · {step.interruption}" if step.interruption else "")
            )
            if step.probes:
                result.append("   " + " / ".join(probe.label() for probe in step.probes))
            if i in samples:
                result.append("   " + samples[i].label())
        return result


@dataclass(slots=True)
class Recorder:
    """Collect immutable outcomes only while an attempt is pending."""

    origin: str
    start_ns: int = field(default_factory=lambda: monotonic_ns())
    steps: list[Step] = field(default_factory=list)
    truncated: bool = False
    engine: list[EngineUsage] = field(default_factory=list)
    launch: int = 0

    def measure(self, reading: EngineReading) -> None:
        """Pair guard events by launch within this attempt, never by a process or method name."""
        if not self.launch:
            return
        cpu = round(reading.cpu_ms * 1000)
        if reading.startup:
            if self.launch == len(self.steps) + 1 and (
                not self.engine or self.engine[-1].step != self.launch
            ):
                self.engine.append(
                    EngineUsage(self.launch, cpu, None, reading.peak_kib, reading.reads)
                )
        elif self.engine and self.engine[-1].step == self.launch:
            previous = self.engine[-1]
            self.engine[-1] = replace(
                previous,
                work_us=cpu,
                peak_kib=max(previous.peak_kib, reading.peak_kib),
                reads=previous.reads + reading.reads,
            )
            self.launch = 0

    def elapsed(self) -> int:
        """Use the same clock for durations and offsets, regardless of wall clock updates."""
        return min(MAX_MS, max(0, (monotonic_ns() - self.start_ns) // 1_000_000))

    def finish(self) -> Timeline:
        """Publish a snapshot without keeping an active timer in the report."""
        elapsed = self.elapsed()
        return Timeline(
            self.origin, elapsed, tuple(self.steps), self.truncated or elapsed == MAX_MS
        )


@contextmanager
def timed(recorder: Recorder | None, phase: str, method: str = "") -> Iterator[list[Probe]]:
    """Capture the failing phase even if the worker is cancelled or an engine exits."""
    probes: list[Probe] = []
    if recorder is not None and phase in LAUNCH_PHASES:
        recorder.launch = len(recorder.steps) + 1 if len(recorder.steps) < MAX_STEPS else 0
    if recorder is None or len(recorder.steps) >= MAX_STEPS:
        if recorder is not None:
            recorder.truncated = True
        yield probes
        return
    start = recorder.elapsed()
    error = ""
    try:
        yield probes
    except InterruptedError:
        error = "отменено"
        raise
    except TimeoutError:
        error = "тайм-аут"
        raise
    except RouteChanged:
        error = "сеть изменилась"
        raise
    except Exception:
        error = "ошибка"
        raise
    finally:
        if error and phase in LAUNCH_PHASES:
            if recorder.engine and recorder.engine[-1].step == len(recorder.steps) + 1:
                recorder.engine.pop()
            recorder.launch = 0
        recorder.steps.append(
            Step(start, recorder.elapsed() - start, phase, method, error, tuple(probes))
        )
