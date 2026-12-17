"""Short-lived player evidence for a future comparison on the same network."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Lock
from time import monotonic

from route_manager.flurux_policy import METHODS
from route_manager.playback import LEVELS, Playback

WINDOW = 20
MAX_GAP = 5
LIFETIME = 3600


@dataclass(frozen=True, slots=True)
class _Route:
    key: str
    method: str
    check: Callable[[], None]
    since: float


@dataclass(frozen=True, slots=True)
class _Result:
    level: int
    stable: bool
    seen: float

    def score(self, target: int) -> int:
        if not self.stable:
            return -1 if not target or target >= self.level else 0
        if target:
            return target if self.level >= target else 0
        return self.level


@dataclass(slots=True)
class _Window:
    start: float
    first: Playback
    last: Playback
    level: int

    def continues(self, sample: Playback) -> bool:
        old = self.last
        return (
            sample.stream == old.stream
            and sample.seeks == old.seeks
            and sample.waits >= old.waits
            and sample.waiting_ms >= old.waiting_ms
            and (sample.frames or 0) >= (old.frames or 0)
            and (sample.frames != old.frames or sample.waiting_ms > old.waiting_ms)
            and (sample.dropped or 0) >= (old.dropped or 0)
        )

    def result(self, seen: float) -> _Result | None:
        first, last = self.first, self.last
        frames = (last.frames or 0) - (first.frames or 0)
        dropped = (last.dropped or 0) - (first.dropped or 0)
        waits = last.waits - first.waits
        delay = last.waiting_ms - first.waiting_ms
        # Sparse frames or decoder overload are inconclusive about the connection.
        if frames < WINDOW * 5 or dropped * 100 > frames:
            return None
        if not waits and not delay:
            return _Result(self.level, True, seen)
        if waits >= 2 and delay >= 4000:
            return _Result(self.level, False, seen)
        return None


class VideoFeedback:
    """Share only the last measured results in memory between local engine sessions."""

    def __init__(self, target: int, enabled: bool) -> None:
        self._lock = Lock()
        self._target = target
        self._enabled = enabled
        self._route: _Route | None = None
        self._key = ""
        self._results: dict[str, _Result] = {}
        self._window: _Window | None = None
        self._last_seen = 0.0
        self._compared = False

    def configure(self, target: int, enabled: bool) -> None:
        """Discard an unfinished interval on changes and erase evidence on opt-out."""
        with self._lock:
            self._target = target
            self._enabled = enabled
            self._window = None
            self._compared = False
            if not enabled:
                self._results.clear()

    def clear(self) -> None:
        """Forget samples alongside the remembered method or a previous pairing."""
        with self._lock:
            self._results.clear()
            self._window = None
            self._compared = False

    @contextmanager
    def active(self, key: str, selection: str, check: Callable[[], None]) -> Iterator[None]:
        """Associate samples only with the verified phase of one engine lease."""
        route = _Route(key, selection.split("+")[-1], check, monotonic())
        with self._lock:
            if self._key != key:
                self._results.clear()
                self._compared = False
                self._key = key
            self._window = None
            self._route = route
        try:
            yield
        finally:
            with self._lock:
                if self._route is route:
                    self._route = None
                    self._window = None

    def priorities(self, key: str, saved: str = "") -> tuple[dict[str, int], bool]:
        """Compare fresh observations once before reusing an otherwise valid cached method."""
        with self._lock:
            if not self._enabled or not key or key != self._key:
                return {}, False
            now = monotonic()
            scores = {
                name: result.score(self._target)
                for name, result in self._results.items()
                if 0 <= now - result.seen < LIFETIME
            }
            compare = bool(
                saved
                and not self._compared
                and max(scores.get(method, 0) for method in METHODS)
                > scores.get(saved.split("+")[-1], 0)
            )
            if compare:
                self._compared = True
            return scores, compare

    def end_sample(self) -> None:
        """Don't bridge a stop and a new player-only session."""
        with self._lock:
            self._window = None

    def observe(self, target: int, sample: Playback, seen: float) -> str:
        """Consume one fresh report on the measurement thread, never initiating a search."""
        with self._lock:
            route = self._route
            if not self._enabled or target != self._target:
                return ""
            if not route or not route.key or seen < route.since:
                return "Для подбора нужен активный автоподбор YouTube с памятью метода."
            gap = seen - self._last_seen
            if gap <= 0:
                return ""
            self._last_seen = seen
            level = max((n for n in LEVELS if n <= min(sample.height, sample.width)), default=0)
            eligible = (
                sample.action == "request" and target in sample.formats
                if target
                else sample.action == "auto"
            )
            if not (
                sample.stream
                and level
                and eligible
                and sample.frames
                and sample.dropped is not None
            ):
                self._window = None
                return "Только отчёт · нет подходящей серии для подбора."
            window = self._window
            if not window or gap > MAX_GAP or not window.continues(sample):
                self._window = _Window(seen, sample, sample, level)
                return f"Оценка для подбора · 0 из {WINDOW} с"
            window.level = min(window.level, level)
            window.last = sample
            elapsed = int(seen - window.start)
            if elapsed < WINDOW:
                return f"Оценка для подбора · {elapsed} из {WINDOW} с"
            result = window.result(seen)
            if not result:
                self._window = None
                return "Данных недостаточно · продолжаем замер."
        # Windows adapter checks must not hold a lock used by the GUI.
        try:
            route.check()
        except OSError:
            with self._lock:
                if self._route is route:
                    self._route = None
                    self._window = None
            return "Сеть изменилась · замер не учтён."
        with self._lock:
            if self._route is not route or self._window is not window:
                return ""
            self._window = _Window(seen, sample, sample, level)
            previous = self._results.get(route.method)
            if (
                previous
                and previous.stable
                and result.stable
                and previous.level > result.level
                and seen - previous.seen < LIFETIME
            ):
                return f"Стабильно {result.level}p · лучший замер {previous.level}p."
            if previous is None or previous.score(target) != result.score(target):
                self._compared = False
            self._results[route.method] = result
            if not result.stable:
                return "Повторные остановки · учтём при следующем подборе."
            if target and result.level < target:
                return f"Стабильно {result.level}p · цель {target}p пока не подтверждена."
            return f"Стабильно {result.level}p · учтём при следующем подборе."
