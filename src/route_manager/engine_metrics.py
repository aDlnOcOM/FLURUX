"""Read-only process counters from the two event-delimited guard samples."""

import struct
from dataclasses import dataclass

from route_manager.flurux_policy import SELECTIONS, method_label

_SAMPLE = struct.Struct("<4sIQIQ")


@dataclass(frozen=True, slots=True)
class EngineReading:
    """Time and I/O for one phase, together with the process lifetime peak working set."""

    method: str
    startup: bool
    elapsed_ms: int
    cpu_ms: float
    peak_kib: int
    reads: int

    @property
    def phase(self) -> str:
        """Distinguish engine readiness from subsequent activities."""
        return "Пуск" if self.startup else "Работа"

    def summary(self) -> str:
        """Format a counter sample without addresses, command lines or user data."""
        return (
            f"winws2 · {self.method} · {self.phase} · {self.elapsed_ms} мс · CPU {self.cpu_ms:.1f} мс"
            f" · пик памяти {self.peak_kib / 1024:.1f} МиБ · чтений {self.reads}"
        )


def engine_reading(slot: bytes, method: int, *, startup: bool) -> EngineReading | None:
    """Ignore missing or invalid samples and report deltas only for a completed pair."""
    if len(slot) != 64 or not 0 <= method < len(SELECTIONS):
        return None
    tag, elapsed, cpu, peak, reads = _SAMPLE.unpack_from(slot, 8)
    if tag != b"FLX1" or not peak:
        return None
    if not startup:
        end_tag, end, total, high, count = _SAMPLE.unpack_from(slot, 8 + _SAMPLE.size)
        if end_tag != tag or end < elapsed or total < cpu or high < peak or count < reads:
            return None
        elapsed, cpu, peak, reads = end - elapsed, total - cpu, high, count - reads
    return EngineReading(
        method_label(SELECTIONS[method]), startup, elapsed, cpu / 10000, peak, reads
    )
