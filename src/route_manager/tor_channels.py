"""On-demand observation of one Tor session. Never export relay or circuit identifiers."""

import re
import threading
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from time import monotonic

from route_manager.tor_exits import connect

WINDOW = 4.0


@dataclass(frozen=True, slots=True)
class Channels:
    """Anonymous reading for the most active linked set in this Tor process."""

    built: int | None = None
    rates: tuple[float | None, ...] = ()

    @property
    def total(self) -> float | None:
        """Return observed incoming traffic only when there is an actual sample."""
        known = [v for v in self.rates if v is not None]
        return sum(known) if known else None

    @property
    def label(self) -> str:
        """Distinguish a linked set from actual use of its members."""
        if self.built is None:
            return "Нет данных контроллера"
        if not self.rates:
            return f"Готовых цепочек · {self.built}   /   Связь не подтверждена"
        count = sum(1 for v in self.rates if v and v > 0)
        return f"Связаны · {len(self.rates)}   /   Принимают данные · {count}"


class CircuitWindow:
    """Accumulate the byte deltas supplied by CIRC_BW during a limited interval."""

    def __init__(self, start: float) -> None:
        self.start = start
        self.circuits: dict[str, str] = {}
        self.samples: dict[str, deque[tuple[float, int]]] = {}

    def observe(self, line: str, now: float) -> None:
        """Consume a circuit-status row or a single control event without logging it."""
        row = line.removeprefix("650 ").removeprefix("CIRC ").split()
        if len(row) < 2:
            return
        fields = dict(item.split("=", 1) for item in row if "=" in item)
        if row[0] == "CIRC_BW":
            key = fields.get("ID", "")
            size = fields.get("READ", "")
            if self.circuits.get(key) and re.fullmatch("[0-9]{1,12}", size):
                self.samples.setdefault(key, deque(maxlen=16)).append((now, int(size)))
            return
        key, status = row[:2]
        if not re.fullmatch("[A-Za-z0-9]{1,16}", key):
            return
        if status in ("FAILED", "CLOSED", "LAUNCHED"):
            self.circuits.pop(key, None)
            self.samples.pop(key, None)
        elif status == "BUILT" and (key in self.circuits or len(self.circuits) < 512):
            group = fields.get("CONFLUX_ID", "")
            if not re.fullmatch("[0-9a-fA-F]{32,64}", group) or not group.strip("0"):
                group = ""
            if self.circuits.get(key) != group:
                self.samples.pop(key, None)
            self.circuits[key] = group

    def refresh(self, rows: list[str], now: float) -> None:
        """Reconcile links established after BUILT and remove retired circuits."""
        snapshot = CircuitWindow(now)
        for row in rows:
            snapshot.observe(row, now)
        self.samples = {
            key: samples
            for key, samples in self.samples.items()
            if key in snapshot.circuits and snapshot.circuits[key] == self.circuits.get(key)
        }
        self.circuits = snapshot.circuits

    def reading(self, now: float) -> Channels:
        """Keep independent Conflux sets separate and expire idle measurements."""
        elapsed = max(1.0, min(WINDOW, now - self.start))
        groups: dict[str, list[float | None]] = {}
        for key, group in self.circuits.items():
            if not group:
                continue
            values = self.samples.get(key)
            while values and values[0][0] <= now - WINDOW:
                values.popleft()
            rate = sum(n for _, n in values) * 8 / elapsed / 1e6 if values else None
            groups.setdefault(group, []).append(rate)
        best = max(
            (rates for rates in groups.values() if len(rates) >= 2),
            key=lambda rates: sum(n or 0 for n in rates),
            default=[],
        )
        return Channels(len(self.circuits), tuple(best))


class ChannelMonitor:
    """Read Tor events on a separate SAFECOOKIE connection while the panel is visible."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder
        self._lock = threading.Lock()
        self._window: CircuitWindow | None = None
        self._until = 0.0
        self._retry = 0.0
        self._thread: threading.Thread | None = None
        self._closed = threading.Event()

    def close(self) -> None:
        """Expire observations when the owning session ends."""
        self._closed.set()
        with self._lock:
            self._window = None

    def snapshot(self) -> Channels:
        """Request observation without waiting for control I/O in the GUI."""
        now = monotonic()
        with self._lock:
            if self._closed.is_set():
                return Channels()
            self._until = now + 3
            if (not self._thread or not self._thread.is_alive()) and now >= self._retry:
                self._thread = threading.Thread(
                    target=self._listen, name="tor-channels", daemon=True
                )
                self._thread.start()
            return self._window.reading(now) if self._window else Channels()

    def _listen(self) -> None:
        try:
            with connect(self._folder) as ctl:
                window = CircuitWindow(monotonic())
                window.refresh(ctl.command("GETINFO circuit-status"), monotonic())
                # The BW heartbeat keeps an idle authenticated stream alive.
                ctl.command("SETEVENTS CIRC CIRC_BW BW")
                refresh_at = monotonic() + WINDOW

                def event(line: str) -> None:
                    if line.startswith(("650 CIRC ", "650 CIRC_BW ")):
                        with self._lock:
                            window.observe(line, monotonic())

                with self._lock:
                    if self._closed.is_set():
                        return
                    self._window = window
                while not self._closed.is_set() and monotonic() < self._until:
                    raw = ctl.stream.readline(16385)
                    if not raw.endswith(b"\n") or len(raw) > 16384:
                        break
                    event(raw.decode("ascii", errors="replace"))
                    if monotonic() >= refresh_at:
                        rows = ctl.command("GETINFO circuit-status", event=event)
                        with self._lock:
                            window.refresh(rows, monotonic())
                        refresh_at = monotonic() + WINDOW
        except (ValueError, OSError):
            # A controller without this capability must not interrupt the route.
            pass
        finally:
            with self._lock:
                self._window = None
                self._retry = monotonic() + 1
