"""Monotonic, address-free timing of one selection or recovery attempt."""

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from time import monotonic_ns

from route_manager.flurux_policy import method_label

MAX_STEPS = 48
MAX_MS = 86_400_000
ORIGINS = ("Подключение", "Восстановление")
PHASES = (
    "Поиск адресов",
    "Запуск метода",
    "Первая проба",
    "Повторная проба",
    "Другой адрес",
    "Проверка YouTube",
    "Запуск выбранного метода",
    "Из памяти",
    "После запуска",
    "Возврат к прежнему методу",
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
class Timeline:
    """Elapsed time is measured independently from individual site response times."""

    origin: str
    duration_ms: int
    steps: tuple[Step, ...]
    truncated: bool

    def summary(self) -> str:
        """Report time spent and the first observed anomaly, not a root cause."""
        summary = f"{self.origin} · {self.duration_ms} мс · этапов {len(self.steps)}"
        if self.truncated:
            summary += " · показано начало"
        for index, step in enumerate(self.steps, 1):
            errors = [r.label() for r in step.probes if r.failure]
            if step.interruption:
                errors.append(step.interruption)
            if errors:
                return (
                    summary
                    + f"\nПервое отклонение · №{index} · {step.label()} · "
                    + " / ".join(errors)
                )
        return summary

    def lines(self) -> list[str]:
        """Render relative timings in completion order without reconstructing missing data."""
        result = ["Ход попытки · время от начала и длительность каждого этапа"]
        for i, step in enumerate(self.steps, 1):
            result.append(
                f"{i}. +{step.start_ms} мс · {step.label()} · {step.duration_ms} мс"
                + (f" · {step.interruption}" if step.interruption else "")
            )
            if step.probes:
                result.append("   " + " / ".join(probe.label() for probe in step.probes))
        return result


@dataclass(slots=True)
class Recorder:
    """Collect immutable outcomes only while an attempt is pending."""

    origin: str
    start_ns: int = field(default_factory=lambda: monotonic_ns())
    steps: list[Step] = field(default_factory=list)
    truncated: bool = False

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
        recorder.steps.append(
            Step(start, recorder.elapsed() - start, phase, method, error, tuple(probes))
        )
