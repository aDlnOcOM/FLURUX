"""Time-based service trials. Automatic, human and synthetic evidence are disjoint."""

import math
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

from route_manager.playback import LEVELS, Playback
from route_manager.stability_metrics import (
    CircuitMetrics,
    DatagramMetrics,
    VideoMetrics,
    VideoResult,
)
from route_manager.theme import VERSION

TASKS = {
    "youtube": "Сайт YouTube",
    "discord": "Сайт Discord",
    "video": "Воспроизведение",
    "listen": "Слышу собеседника",
    "speak": "Собеседник слышит меня",
    "messages": "Сообщения Discord",
    "stable": "Устойчивое качество",
    "seek": "Перемотка",
    "screen": "Показ экрана",
    "quality": "Смена качества",
    "reconnect": "Возврат в звонок",
    "simulation": "Учебный сбой",
    "udp": "UDP · STUN",
    "game": "Связь в игре",
    "chat": "Игровой чат",
}
SITES = ("youtube", "discord")
PLAYER = ("video", "stable", "seek", "quality")
CALL = ("listen", "speak")
CONTINUOUS = (*CALL, "game", "chat")
HUMAN = (*CONTINUOUS, "messages", "screen", "reconnect")
PRESETS = {"10": tuple(TASKS)[:6], "30": tuple(TASKS)[:9], "60": tuple(TASKS)[:12]}
NETWORKS = ("Не указано", "Wi-Fi", "Ethernet", "Мобильная сеть", "VPN", "Другое")
BROWSERS = (
    "Не указан",
    "Edge",
    "Chrome",
    "Firefox",
    "Opera",
    "Brave",
    "Яндекс Браузер",
    "Chromium-Gost",
    "Другой",
)
INTERVALS = (15, 30, 60)


def clock(seconds: float) -> str:
    """Display elapsed minutes without wrapping at one hour."""
    minute, second = divmod(int(seconds), 60)
    return f"{minute:02d}:{second:02d}"


def source(task: str) -> str:
    """Identify how a task can be confirmed."""
    if task == "udp":
        return "STUN"
    if task in SITES:
        return "HTTPS"
    if task in PLAYER:
        return "Плеер"
    return "Вручную" if task in HUMAN else "Имитация"


@dataclass(frozen=True, slots=True)
class Plan:
    """An immutable plan containing no user-supplied locations or free-form notes."""

    preset: str
    minutes: int
    tasks: tuple[str, ...]
    interval: int = 30
    network: str = NETWORKS[0]
    browser: str = BROWSERS[0]
    browser_version: str = ""
    target: int = 0

    def __post_init__(self) -> None:
        if type(self.target) is not int or self.target not in (0, *LEVELS):
            raise ValueError("Выберите качество для сравнения.")
        if type(self.minutes) is not int or not 1 <= self.minutes <= 240:
            raise ValueError("Укажите от 1 до 240 минут.")
        if self.preset != "custom" and (
            self.preset not in PRESETS
            or str(self.minutes) != self.preset
            or self.tasks != PRESETS[self.preset]
        ):
            raise ValueError("Для изменённых испытаний выберите свой сценарий.")
        if (
            not self.tasks
            or len(set(self.tasks)) != len(self.tasks)
            or not set(self.tasks) <= TASKS.keys()
        ):
            raise ValueError("Отметьте хотя бы одну задачу.")
        if (
            self.interval not in INTERVALS
            or self.network not in NETWORKS
            or self.browser not in BROWSERS
        ):
            raise ValueError("Проверьте параметры испытания.")
        if self.browser_version and not re.fullmatch(
            r"[0-9]{1,5}(?:\.[0-9]{1,6}){0,4}", self.browser_version
        ):
            raise ValueError("В версии браузера укажите только цифры и точки.")

    @property
    def seconds(self) -> int:
        """Return the wall-clock budget in seconds."""
        return self.minutes * 60


@dataclass(frozen=True, slots=True)
class Probe:
    """One bounded observation. Never include the request URL or diagnostic detail."""

    task: str
    start: float
    end: float
    status: str
    family: str = ""
    ms: float | None = None
    stage: str = ""
    datagrams: tuple[float, ...] | None = None


@dataclass(slots=True)
class Evidence:
    """Counters for one task plus the beginning of any unresolved outage."""

    slots: set[int] = field(default_factory=set)
    observed: float = 0.0
    failures: int = 0
    outage: float | None = None
    done: bool = False
    note: str = "Нет данных"
    recovery_seconds: list[float] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class Finding:
    """Describe one activity from this run without inferring it from another protocol."""

    title: str
    result: str
    action: str = ""


@dataclass(slots=True)
class _Video:
    last: tuple[float, Playback, bool] | None = None
    first: int | None = None
    height: int = 0
    width: int = 0
    peak: int = 0
    stable_since: float = 0
    stalls: int = 0
    waiting: int = 0
    drops: int = 0
    seek_count: int = 0
    last_seek: int | None = None
    pending_seek: bool = False
    missing_since: float | None = None
    stable_frames: int = 0
    stable_drops: int = 0


class Stability:
    """Accumulate monotonic observations on one thread without operating any route."""

    def __init__(
        self, plan: Plan, *, backup_off: bool, protect: bool, started: datetime | None = None
    ) -> None:
        self.plan = plan
        self.started = started or datetime.now().astimezone()
        self.backup_off = backup_off
        self.protect = protect
        self.elapsed = 0.0
        self.ended = False
        self.cancelled = False
        self.tasks = {name: Evidence() for name in plan.tasks}
        self.events: list[tuple[float, str, str]] = []
        self.video = _Video()
        self.metrics = VideoMetrics()
        self.udp = DatagramMetrics()
        self.circuits = CircuitMetrics()
        self.paths = ""
        self.monitor_paths = True
        self.series_note = ""
        self.route_changed = False
        self.protected_restart = False
        self.sim_start: float | None = None
        self.rejoin: float | None = None
        self.backup_active = False
        self.engine_ready = True
        self._heartbeat = 0.0
        self.gap = False

    def _event(self, at: float, task: str, note: str) -> None:
        self.events.append((at, task, note))
        if task in self.tasks:
            self.tasks[task].note = note

    def tick(self, at: float) -> None:
        """Advance the independent clock. Never turn a sleep gap into observed time."""
        if self.ended:
            return
        at = max(self.elapsed, min(at, float(self.plan.seconds)))
        if at - self._heartbeat > self.plan.interval:
            self.gap = True
            self._event(at, "timer", "Пропуск наблюдений · проверьте сон компьютера")
        self._heartbeat = self.elapsed = at
        if self.video.last and at - self.video.last[0] > 5:
            self._missing_player(self.video.last[0] + 5)
        if self.sim_start is not None and at >= self.sim_start + 5:
            self._restore("simulation", at)
            self.tasks["simulation"].done = True
            self.sim_start = None

    def finish(self, at: float, *, cancelled: bool = False) -> None:
        """Seal automatic evidence, retaining incomplete and cancelled reports."""
        if self.ended:
            return
        self.tick(at)
        self.cancelled = cancelled or at < self.plan.seconds
        self.ended = True
        self._event(
            self.elapsed, "timer", "Остановлено досрочно" if self.cancelled else "Таймер завершён"
        )

    def _fail(self, task: str, at: float) -> None:
        entry = self.tasks[task]
        if entry.outage is not None:
            return
        entry.outage = at
        if task == "simulation":
            self._event(at, task, "Условный обрыв на 5 с · сеть и звонок не меняются")
            return
        entry.failures += 1
        note = "Сбой"
        if task in CALL or task in ("discord", "messages", "screen"):
            note = "Неожиданный сбой Discord"
            if self.backup_off:
                note += " · резерв YouTube был выключен"
            if task in CALL and self.protect:
                note += " · обрыв в режиме «Беречь Discord»"
        self._event(at, task, note)

    def _restore(self, task: str, at: float) -> None:
        entry = self.tasks[task]
        if entry.outage is not None:
            seconds = at - entry.outage
            entry.recovery_seconds.append(seconds)
            self._event(at, task, f"Восстановление через {seconds:.1f} с")
            entry.observed += seconds if task == "simulation" else 0
            entry.outage = None

    def manual(self, task: str, action: str) -> None:
        """Note deliberate actions and user reports separately from automated measurements."""
        if task not in self.tasks or self.cancelled:
            return
        at = self.elapsed
        entry = self.tasks[task]
        if self.ended and action != "confirm":
            return
        if (
            task == "simulation"
            and action == "simulate"
            and self.sim_start is None
            and not entry.done
        ):
            self.sim_start = at
            self._fail(task, at)
        if task not in HUMAN:
            return
        if action == "fail":
            self._fail(task, at)
        elif action == "restore":
            self._restore(task, at)
        elif action == "confirm" and entry.outage is None:
            if task == "reconnect":
                if self.ended or entry.done:
                    return
                if self.rejoin is None:
                    self.rejoin = at
                    self._event(at, task, "Пользователь начал переподключение к звонку")
                elif at > self.rejoin:
                    entry.observed = at - self.rejoin
                    entry.done = True
                    self._event(at, task, f"Возврат подтверждён через {entry.observed:.1f} с")
                return
            if task in CONTINUOUS:
                entry.observed = at
                entry.done = self.ended
            else:
                if self.ended or entry.done:
                    return
                entry.done = True
            self._event(
                at,
                task,
                "Подтверждено за весь тест" if self.ended else "Подтверждено пользователем",
            )

    def probe(self, reading: Probe) -> None:
        """Count only the scheduled round in which the request actually ran."""
        task = reading.task
        if (
            self.ended
            or task not in self.tasks
            or task not in (*SITES, "udp")
            or not 0 <= reading.start <= reading.end <= self.plan.seconds
        ):
            return
        entry = self.tasks[task]
        slot = int(reading.start // self.plan.interval)
        if slot in entry.slots or reading.start >= self.plan.seconds:
            return
        if task == "udp":
            if not self.udp.add(reading.datagrams):
                self._event(reading.end, task, "Нет измерения UDP")
                return
            entry.slots.add(slot)
            self._event(reading.end, task, f"Ответы STUN · {len(reading.datagrams or ())}/4")
            if reading.datagrams:
                self._restore(task, reading.end)
            else:
                self._fail(task, reading.end)
            return
        valid = reading.status in ("ok", "failed")
        if valid:
            entry.slots.add(slot)
            entry.observed += reading.end - reading.start
        note = {
            "ok": "Доступен",
            "failed": "Сбой HTTPS",
            "limited": "HTTP 429 · запросы прекращены",
            "disabled": "Выключено в профиле",
        }.get(reading.status, "Не измерено")
        if reading.family in ("IPv4", "IPv6"):
            note += f" · {reading.family}"
        if reading.stage in (
            "DNS",
            "Подключение TCP",
            "Согласование TLS",
            "Ожидание первого байта",
            "Загрузка ответа",
            "Этап не определён",
        ) or re.fullmatch(r"HTTP [1-5][0-9]{2}", reading.stage):
            note += f" · {reading.stage}"
        if reading.ms is not None and math.isfinite(reading.ms) and reading.ms > 0:
            delay = "<1" if reading.ms < 1 else f"{reading.ms:.0f}"
            note += f" · первый байт {delay} мс"
        self._event(reading.end, task, note)
        if reading.status == "ok":
            self._restore(task, reading.end)
        elif reading.status == "failed":
            self._fail(task, reading.end)

    def route(self, backup: bool) -> None:
        """Distinguish local checks from playback in the reserve browser."""
        if not self.ended and backup != self.backup_active:
            self.route_changed = True
            self.backup_active = backup
            self._event(self.elapsed, "route", "Резерв включён" if backup else "Резерв отключён")

    def engine(self, ready: bool) -> None:
        """Note interruptions of the base connection independently of both service probes."""
        if self.ended or ready == self.engine_ready:
            return
        self.engine_ready = ready
        if not ready:
            self.gap = True
        self._event(
            self.elapsed,
            "route",
            "Основной профиль снова готов"
            if ready
            else "Проверка приостановлена · основной профиль не готов",
        )

    def restart(self) -> None:
        """Record an observed engine restart separately from a reported call failure."""
        if self.ended or not any(k in self.tasks for k in CALL) or not self.protect:
            return
        self.protected_restart = True
        self._event(
            self.elapsed,
            "route",
            "Повторный подбор стратегии в режиме «Беречь Discord». Сохранение звонка не подтверждено.",
        )

    def _missing_player(self, at: float) -> None:
        if self.video.last and self.video.missing_since is None:
            self.video.missing_since = at
            self._event(at, "video", "Нет свежих данных плеера")

    def player(self, at: float, p: Playback, *, backup: bool = False) -> None:
        """Accumulate deltas only for fresh samples of the same running player."""
        if (
            self.ended
            or not 0 <= at <= self.plan.seconds
            or not any(k in self.tasks for k in PLAYER)
        ):
            return
        v = self.video
        previous = v.last
        if previous and at <= previous[0]:
            return
        if not p.height or not p.width or p.frames is None:
            self._missing_player(at)
            return
        # The extension omits the stream identifier while seeking or paused.
        # Preserve the last identified frame until playback resumes.
        if previous and previous[1].stream and not p.stream and not backup and not previous[2]:
            self._missing_player(at)
            return
        if previous and at - previous[0] > 5:
            self._missing_player(previous[0] + 5)
        gap = v.missing_since is not None
        if v.missing_since is not None:
            self._event(at, "video", f"Данные плеера вернулись через {at - v.missing_since:.1f} с")
            v.missing_since = None
        v.last = (at, p, backup)
        same = False
        if previous:
            last, old, reserve = previous
            same = (
                reserve == backup
                and old.stream == p.stream
                and (not gap or bool(p.stream))
                and old.frames is not None
                and p.frames >= old.frames
                and (p.dropped or 0) >= (old.dropped or 0)
                and p.waits >= old.waits
                and p.seeks >= old.seeks
                and p.waiting_ms >= old.waiting_ms
            )
        resolution = (p.width, p.height)
        level = max((n for n in LEVELS if n <= min(resolution)), default=0)
        if not same or gap:
            v.stable_since = at
            v.stable_frames = v.stable_drops = 0
        if not same:
            self.metrics.changed_stream |= previous is not None
            v.pending_seek = False
        if v.first is None and p.first_ms is not None:
            v.first = p.first_ms
            self._event(at, "video", f"Первый кадр · {v.first} мс")
        if (v.width, v.height) != resolution or not same:
            if same and not gap and (v.width, v.height) != resolution and "quality" in self.tasks:
                self.tasks["quality"].done = True
                origin = "выбор в плеере" if p.action == "user" else "причина не подтверждена"
                self._event(
                    at, "quality", f"{v.width} × {v.height} → {p.width} × {p.height} · {origin}"
                )
            v.width, v.height = resolution
            v.stable_since = at
            v.stable_frames = v.stable_drops = 0
            route = (
                "резерв"
                if backup
                else "основной профиль"
                if p.stream and not self.paths
                else "маршрут не подтверждён"
            )
            self._event(at, "video", f"{v.width} × {v.height} · {route}")
        if not same or not previous:
            return
        last, old, _ = previous
        frames = p.frames - (old.frames or 0)
        dropped = max(0, (p.dropped or 0) - (old.dropped or 0))
        waits = p.waits - old.waits
        delay = p.waiting_ms - old.waiting_ms
        before = self.metrics.seconds
        if not gap:
            self.metrics.add(at - last, old, p, level)
            if self.metrics.seconds > before:
                v.drops += dropped
                v.stalls += waits
                v.waiting += delay
        observed = self.metrics.seconds > before
        if waits and observed:
            self._event(at, "video", f"Остановки · +{waits}")
        if p.seeks > old.seeks:
            v.seek_count += p.seeks - old.seeks
            v.pending_seek = True
        if v.pending_seek and p.seek_ms is not None:
            v.last_seek = p.seek_ms
            v.pending_seek = False
            if "seek" in self.tasks:
                self.tasks["seek"].done = True
                self.tasks["seek"].observed += p.seek_ms / 1000
                self._event(at, "seek", f"После перемотки · {p.seek_ms} мс")
        if gap:
            return
        if not observed or not frames or waits or delay:
            v.stable_since = at
            v.stable_frames = v.stable_drops = 0
        elif v.stable_since < at:
            v.stable_frames += frames
            v.stable_drops += dropped
        if observed:
            for name in ("video", "stable"):
                if name in self.tasks:
                    self.tasks[name].observed += at - last
                    self.tasks[name].slots.add(int(last // self.plan.interval))
        if at - v.stable_since >= 20:
            if (
                v.stable_frames >= 5 * (at - v.stable_since)
                and v.stable_drops * 100 <= v.stable_frames
                and level > v.peak
            ):
                v.peak = level
                self._event(at, "stable", f"Стабильно 20 с · {level}p")
            v.stable_since = at
            v.stable_frames = v.stable_drops = 0

    def complete(self, key: str) -> bool:
        """Require data in every planned interval, including the end of the run."""
        entry = self.tasks[key]
        if entry.outage is not None:
            return False
        if key in (*SITES, "udp"):
            return len(entry.slots) == self.plan.seconds // self.plan.interval
        if key in ("video", "stable"):
            covered = (
                len(entry.slots) == self.plan.seconds // self.plan.interval
                and self.plan.seconds - entry.observed <= min(15, self.plan.seconds * 0.1)
            )
            return (
                covered
                and self.video.missing_since is None
                and (self.video.first is not None if key == "video" else bool(self.video.peak))
            )
        return entry.done

    @property
    def verdict(self) -> str:
        """Never issue a pass from a synthetic recovery, partial task or interrupted clock."""
        if self.cancelled:
            return "Остановлено · неполный отчёт"
        if not self.ended:
            return "Проверка идёт"
        failures = self.protected_restart or any(entry.failures for entry in self.tasks.values())
        if self.gap or not all(self.complete(key) for key in self.tasks):
            return "Не завершено · есть сбои" if failures else "Не завершено"
        if failures:
            return "Обнаружены сбои"
        if self.plan.tasks == ("simulation",):
            return "Только имитация"
        if self.video.stalls or self.video.waiting:
            return "Были остановки видео"
        if self.udp.sent > len(self.udp.replies):
            return "Есть потери UDP"
        return "Пройдено"

    def row(self, key: str) -> tuple[str, str, str, str]:
        """Describe the source, completeness and measured scope of one task."""
        entry = self.tasks[key]
        state = "Выполнено" if self.complete(key) else "Неполно" if self.ended else "Ожидание"
        if entry.failures:
            state = f"Сбоев · {entry.failures}"
        if key in SITES:
            facts = f"{len(entry.slots)}/{self.plan.seconds // self.plan.interval} проб · {entry.observed:.1f} с"
        elif key == "udp":
            facts = f"{len(self.udp.replies)}/{self.udp.sent} ответов" if self.udp.sent else "—"
        elif key in (*CONTINUOUS, "video", "stable"):
            facts = f"{clock(entry.observed)} / {clock(self.plan.seconds)}"
        elif key in ("messages", "screen", "quality"):
            facts = f"{int(entry.done)}/1"
        else:
            facts = f"{entry.observed:.1f} с" if entry.done else "—"
        return TASKS[key], source(key), state, facts

    def video_result(self) -> VideoResult | None:
        """Only compare a complete run with real playback at a fixed target."""
        share = self.metrics.share(self.plan.target)
        if (
            not self.ended
            or self.cancelled
            or self.gap
            or self.route_changed
            or self.metrics.changed_stream
            or self.video.first is None
            or share is None
            or "video" not in self.tasks
            or not self.complete("video")
            or self.plan.seconds - self.metrics.seconds > min(15, self.plan.seconds * 0.1)
        ):
            return None
        rate = 600 / self.metrics.seconds
        return VideoResult(
            self.video.first, self.video.stalls * rate, self.video.waiting * rate / 1000, share
        )

    def _finding(self, title: str, keys: tuple[str, ...], hint: str) -> Finding:
        measured = [key for key in keys if key in self.tasks]
        if not measured:
            return Finding(title, "Не выбрано")
        failures = [key for key in measured if self.tasks[key].failures]
        if failures:
            names = ", ".join(TASKS[key] for key in failures)
            return Finding(title, "Были сбои · " + names, "Сверьте время сбоев в событиях.")
        if self.cancelled:
            return Finding(title, "Тест прерван")
        if keys == CALL and self.protected_restart:
            return Finding(title, "Смена стратегии", "Повторите проверку звука в обе стороны.")
        if "video" in keys and (self.video.stalls or self.video.waiting):
            return Finding(title, "Были остановки", "Проверьте запас видео и пропущенные кадры.")
        missing = [TASKS[k] for k in keys if k not in self.tasks or not self.complete(k)]
        if not self.ended and len(measured) == len(keys):
            if keys[0] in (*SITES, "udp") and self.tasks[keys[0]].slots:
                return Finding(title, "Идёт измерение")
            if (
                keys[0] in ("video", "stable")
                and self.video.last
                and self.video.missing_since is None
            ):
                return Finding(title, "Поступают данные плеера")
        if missing:
            if len(measured) < len(keys):
                hint = "Включите обе проверки звука в новом тесте."
            elif self.ended and all(key in CONTINUOUS for key in keys):
                hint = "Выберите проверенную задачу и нажмите «Весь период»."
            elif self.ended:
                hint = "Повторите тест. " + hint
            return Finding(title, "Нет подтверждения · " + ", ".join(missing), hint)
        if self.gap:
            return Finding(title, "Пропуск наблюдений", "Повторите без перерыва в наблюдении.")
        if not self.ended:
            return Finding(title, "Есть данные · тест идёт")
        return Finding(title, "Подтверждено вручную" if keys[0] in HUMAN else "Проверено")

    def findings(self) -> list[Finding]:
        """Summarize actual task evidence, including omitted and incomplete activities."""
        rows = [
            self._finding("Видео", ("video",), "Откройте ролик в связанном браузере."),
            self._finding("Звонок Discord", CALL, "Проверьте звук в обе стороны."),
            self._finding("Сообщения Discord", ("messages",), "Подтвердите обмен сообщениями."),
            self._finding("Игра", ("game",), "Проверьте связь в игре до конца таймера."),
        ]
        if "chat" in self.tasks:
            rows.append(self._finding("Игровой чат", ("chat",), "Проверьте чат в игре."))
        if not self.paths:
            rows.append(Finding("TOR", "Не проверялся"))
        elif self.route_changed or self.gap or self.cancelled:
            rows.append(
                Finding(
                    "TOR",
                    "Условия изменились или замер прерван",
                    "Повторите замер на одном маршруте.",
                )
            )
        elif not self.monitor_paths:
            rows.append(Finding("TOR", "Выбран один путь · группа Conflux не измеряется"))
        elif not self.circuits.readings:
            rows.append(
                Finding(
                    "TOR", "Нет измерений цепочек", "Проверьте режим путей и данные контроллера."
                )
            )
        else:
            rows.append(
                Finding(
                    "TOR",
                    f"Два пути и более · {self.circuits.multi} из {self.circuits.readings} наблюдений группы",
                )
            )
        for key in (*SITES, "udp", "stable", "seek", "quality", "screen", "reconnect"):
            if key not in self.tasks:
                continue
            if key == "udp" and self.udp.sent > len(self.udp.replies):
                rows.append(Finding(TASKS[key], "Есть потери", "Сверьте ответы контрольного узла."))
                continue
            hint = {
                "screen": "Подтвердите показ экрана.",
                "reconnect": "Отметьте выход и возврат в звонок.",
                "quality": "Измените качество в плеере.",
                "seek": "Перемотайте ролик.",
                "stable": "Оставьте ролик на одном качестве.",
            }.get(key, "Дождитесь всех интервалов проверки.")
            rows.append(self._finding(TASKS[key], (key,), hint))
        return sorted(rows, key=lambda item: (not item.action, not item.result.startswith("Были")))

    def next_step(self, rows: list[Finding]) -> str:
        """Choose an actionable instruction before the full event log."""
        if self.cancelled:
            return "Запустите новый тест для полной оценки."
        if not self.ended and not self.engine_ready:
            return "Дождитесь восстановления основного профиля."
        for row in rows:
            if row.action:
                return f"{row.title} · {row.action}"
        return "Сверьте детали проверки." if self.ended else "Дождитесь завершения таймера."

    def report(self) -> str:
        """Create a reproducible, local, address-free report for display and export."""
        plan = self.plan
        win = sys.getwindowsversion()
        rows = self.findings()
        name = "Свой" if plan.preset == "custom" else plan.preset + " мин"
        lines = [
            f"FLURUX {VERSION} · Стабильность · {self.verdict}",
            "Следующий шаг · " + self.next_step(rows),
            "",
            "Сводка по задачам",
            *(f"{row.title} · {row.result}" for row in rows),
            "",
            f"{self.started.isoformat(timespec='seconds')} · Windows {win.major}.{win.minor}.{win.build}",
            f"{name} · прошло {clock(self.elapsed)} из {clock(plan.seconds)} · интервал {plan.interval} с",
            f"Сеть · {plan.network}   Браузер · {plan.browser} {plan.browser_version}".rstrip(),
            "Резерв на старте · " + ("выключен" if self.backup_off else "разрешён"),
            "Беречь Discord · " + ("да" if self.protect else "нет"),
            "",
            "Задачи · для каждой запланировано окно " + clock(plan.seconds),
        ]
        if any(key in self.tasks for key in SITES):
            lines.append("Для HTTPS указаны число проб и суммарное время запросов.")
        for key, entry in self.tasks.items():
            lines.append(" | ".join(self.row(key)))
            if entry.outage is not None:
                lines.append("  Возврат не подтверждён.")
        v = self.video
        if any(k in self.tasks for k in PLAYER):
            first = "не измерено" if v.first is None else f"{v.first} мс"
            peak = f"{v.peak}p" if v.peak else "не измерено"
            lines.extend(
                [
                    "",
                    f"Первый кадр · {first}   Лучшее за 20 с · {peak}",
                    *self.metrics.describe(plan.target, v.stalls, v.waiting, v.drops),
                    (
                        "Перемотки · "
                        + (str(v.seek_count) if self.metrics.seconds else "не измерено")
                    )
                    + (f"   Последняя · {v.last_seek} мс" if v.last_seek is not None else ""),
                ]
            )
        if self.paths:
            lines.extend(
                [
                    "",
                    "TOR · запрошено · " + self.paths,
                    self.circuits.describe(),
                    "Наблюдение за группой Tor не подтверждает маршрут плеера.",
                ]
            )
        if self.route_changed:
            lines.append("Маршрут или резерв изменился. Замер исключён из сравнения.")
        if self.series_note:
            lines.extend(["", self.series_note])
        if "udp" in self.tasks:
            lines.extend(["", *self.udp.describe()])
        for key in CONTINUOUS:
            if key not in self.tasks:
                continue
            evidence = self.tasks[key]
            times = ", ".join(f"{v:.1f} с" for v in evidence.recovery_seconds) or "нет замера"
            lines.append(
                f"{TASKS[key]} · отметки обрывов {evidence.failures} · восстановление {times}"
            )
        if self.protected_restart:
            lines.append(
                "Беречь Discord · проверка не пройдена из-за повторного подбора стратегии."
            )
        lines.extend(["", "Хронология · от начала проверки"])
        for at, task, note in sorted(self.events, key=lambda e: e[0]):
            label = TASKS.get(task, "Сеанс")
            origin = source(task) if task in TASKS else "FLURUX"
            lines.append(f"{clock(at)}  [{origin}]  {label} · {note}")
        if any(key in self.tasks for key in SITES):
            lines.append(
                "HTTPS проверяет основной маршрут. Данные плеера, подтверждения звонка и имитация учитываются отдельно."
            )
        return "\n".join(lines) + "\n"


def write_report(path: Path, content: str) -> None:
    """Keep the preceding checkpoint intact if a write cannot be completed."""
    temp = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8-sig", delete=False, dir=path.parent
        ) as handle:
            temp = Path(handle.name)
            handle.write(content)
        temp.replace(path)
    finally:
        if temp:
            temp.unlink(missing_ok=True)
