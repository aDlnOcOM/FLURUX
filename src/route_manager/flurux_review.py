"""Compare recorded HTTPS trials offline, without a handle to the route controller."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from time import strftime

from route_manager.flurux_memory import HistoryDecision
from route_manager.flurux_policy import method_label
from route_manager.flurux_selection import Reply, Trial, site_name
from route_manager.flurux_service_report import ServiceRun
from route_manager.flurux_tasks import OPTIONAL, UNKNOWN, TaskProfile, task_lines
from route_manager.flurux_timeline import EngineUsage, Probe, Recorder, RouteChanged, Timeline

PRIORITIES = ("Все сайты", "YouTube", "Discord")
TIMEOUTS = {
    "Подключение TCP": "подключение TCP",
    "Согласование TLS": "согласование TLS",
    "Ожидание первого байта": "ожидание первого байта",
    "Загрузка ответа": "загрузка ответа",
}
FAILURES = {
    "curl 7": "нет подключения",
    "curl 35": "ошибка TLS",
    "curl 60": "ошибка сертификата",
}


def _failure(reply: Reply) -> str:
    """Use fixed labels only. Raw errors and observations can contain private data."""
    if reply.detail == "curl 28":
        stage = TIMEOUTS.get(reply.timeout_stage)
        return f"тайм-аут ({stage})" if stage else "тайм-аут"
    if 300 <= reply.status <= 599:
        return f"HTTP {reply.status}"
    if reply.status:
        return "неполный ответ HTTPS"
    return FAILURES.get(reply.detail, "нет ответа HTTPS")


def probe_result(host: str, address: str, reply: Reply | None = None, skipped: str = "") -> Probe:
    """Strip routing information before recording an observation in the timeline."""
    family = ("IPv6" if ":" in address else "IPv4") if address else ""
    if skipped:
        error = (
            "HTTP 429"
            if skipped == "HTTP 429"
            else "сбой DNS"
            if "DNS" in skipped
            else "цель недоступна"
        )
        return Probe(site_name(host), family, error, None)
    if reply is None:
        return Probe(site_name(host), family, "", None)
    if reply.ok and reply.ms is not None:
        return Probe(site_name(host), family, "", round(reply.ms))
    return Probe(site_name(host), family, _failure(reply), None)


@dataclass(frozen=True, slots=True)
class Observation:
    """Keep counts, timings and a sanitized label for the most recent failed probe."""

    name: str
    passed: int
    total: int
    slowest_ms: int
    last_failure: str

    @property
    def confirmed(self) -> bool:
        """Require a strict majority of the comparable probes."""
        return self.passed * 2 > self.total


@dataclass(frozen=True, slots=True)
class Candidate:
    """A summary of one phase of one method, without URLs or response bodies."""

    method: str
    phase: str
    tasks: tuple[Observation, ...]

    @classmethod
    def summarize(cls, trial: Trial, phase: str, excluded: set[str]) -> "Candidate":
        """Drop unavailable targets for every candidate, including earlier rounds."""
        tasks = []
        for host in trial.rounds[0]:
            if host in excluded:
                continue
            replies = [row[host] for row in trial.rounds if host in row]
            times = [r.ms for r in replies if r.ok and r.ms is not None]
            failure = next((_failure(r) for r in reversed(replies) if not r.ok), "")
            tasks.append(
                Observation(
                    site_name(host), len(times), len(replies), round(max(times, default=0)), failure
                )
            )
        return cls(trial.method, phase, tuple(tasks))

    def line(self) -> str:
        """Describe all counts using the same values as the recommendation."""
        details = " · ".join(
            f"{v.name} {v.passed}/{v.total}"
            + (f" до {v.slowest_ms} мс" if v.passed else "")
            + (f", последний сбой — {v.last_failure}" if v.last_failure else "")
            for v in self.tasks
        )
        return f"{self.phase} · {method_label(self.method)} — {details or 'нет сравнимых проб'}"


@dataclass(frozen=True, slots=True)
class SelectionReport:
    """One local snapshot. An offline priority never changes a live method."""

    timestamp: str
    selected: str
    result: str
    candidates: tuple[Candidate, ...]
    skipped: tuple[str, ...]
    comparable: bool
    services: ServiceRun | None = None
    timeline: Timeline | None = None
    profile: TaskProfile | None = None
    history: HistoryDecision | None = None
    engine: tuple[EngineUsage, ...] | None = None

    def final_check(self) -> Candidate | None:
        """Ignore initial trials and abandoned checks when reporting the chosen method."""
        if not self.selected or self.result == "Прежний метод без подтверждения":
            return None
        return next(
            (
                c
                for c in reversed(self.candidates)
                if c.method == self.selected and c.phase in ("После запуска", "Из памяти")
            ),
            None,
        )

    def guidance(self) -> str:
        """Describe only the final verification, independently of later service tests."""
        final = self.final_check()
        if final is None:
            return ""
        passed = [t.name for t in final.tasks if t.confirmed]
        failed = [t for t in final.tasks if not t.confirmed]
        if not failed:
            return ""
        facts = ["При запуске получен ответ HTTPS от " + ", ".join(passed) + "."] if passed else []
        facts.extend(f"{t.name} · {t.last_failure or 'нет подтверждения'}." for t in failed)
        if any(t.last_failure == "ошибка сертификата" for t in failed):
            facts.append("Проверьте дату и время Windows и сертификат сайта.")
        elif not self.services and "Discord" in passed and any(t.name == "YouTube" for t in failed):
            facts.append("Для YouTube проверьте сайт и видеосегменты отдельно.")
            if not self.profile or self.profile.voice in (OPTIONAL, UNKNOWN):
                facts.append("Статус звонка неизвестен.")
        return " ".join(facts)

    def recommendation(self, priority: str) -> str:
        """Compare equally tested finalists without sacrificing confirmed tasks."""
        if priority not in PRIORITIES:
            raise ValueError("Неизвестный приоритет.")
        if (
            self.selected
            and self.candidates
            and all(c.phase == "Из памяти" for c in self.candidates)
        ):
            return "Проверен только сохранённый метод. Других замеров нет."
        if not self.comparable or self.skipped:
            return "Сравнение недоступно для неполной серии."
        options = [
            c
            for c in self.candidates
            if c.phase == "Подбор" and c.tasks and all(t.total == 3 for t in c.tasks)
        ]
        active = next((c for c in options if c.method == self.selected), None)
        if active is None or len(options) < 2:
            return "Для сравнения нужны два финалиста с тремя пробами."
        required = {t.name for t in active.tasks if t.confirmed}
        if priority != PRIORITIES[0] and not any(t.name == priority for t in active.tasks):
            return f"{priority} не проверялся."
        eligible: list[Candidate] = []
        rejected = []
        for candidate in options:
            if {t.name for t in candidate.tasks} != {t.name for t in active.tasks}:
                rejected.append("Разные наборы сайтов.")
                continue
            lost = required - {t.name for t in candidate.tasks if t.confirmed}
            if lost:
                rejected.append(
                    f"{method_label(candidate.method)} — нет большинства успешных проб для "
                    + ", ".join(sorted(lost))
                    + "."
                )
                continue
            eligible.append(candidate)
        if len(eligible) < 2:
            return "Остался один подходящий метод. " + " ".join(rejected)

        def score(c: Candidate) -> tuple[int, int, int, int, bool]:
            focus = [t for t in c.tasks if priority == PRIORITIES[0] or t.name == priority]
            return (
                min(t.passed for t in focus),
                sum(t.passed for t in c.tasks),
                -max(t.slowest_ms for t in focus),
                -max(t.slowest_ms for t in c.tasks),
                c.method == self.selected,
            )

        ranked = sorted(eligible, key=score, reverse=True)
        winner = ranked[0]
        other = ranked[1] if winner.method == self.selected else active
        first, second = score(winner), score(other)
        reasons = (
            f"Минимум успешных проб по приоритету — {first[0]}/3 против {second[0]}/3.",
            f"Всего успешных проб — {first[1]} против {second[1]}.",
            f"По приоритету первый байт получен максимум за {-first[2]} мс против {-second[2]} мс.",
            f"По всем сайтам первый байт получен максимум за {-first[3]} мс против {-second[3]} мс.",
        )
        reason = next(
            (why for i, why in enumerate(reasons) if first[i] != second[i]),
            "При равных результатах сохраняется выбор из отчёта.",
        )
        decision = (
            "Сравнение — оставить выбор из отчёта."
            if winner.method == self.selected
            else f"Для следующей проверки — {method_label(winner.method)}. Маршрут не изменён."
        )
        return "\n".join((decision, reason, *rejected))

    def text(self, priority: str) -> str:
        """Render the same local review for the editor and the clipboard."""
        label = method_label(self.selected) if self.selected else "не выбран"
        return "\n".join(
            filter(
                None,
                (
                    f"{self.timestamp} · {self.result} · {label}",
                    *(task_lines(self) if self.profile else ()),
                    self.guidance(),
                    self.history.summary() if self.history else "",
                    self.timeline.summary() if self.timeline else "",
                    self.services.summary() if self.services else "",
                    f"{priority} · {self.recommendation(priority)}",
                    "Выбор метода учитывает только HTTPS."
                    if self.services or self.profile
                    else "Только HTTPS. Видео и голос проверяются отдельно.",
                    *self.skipped,
                    *(c.line() for c in self.candidates),
                    *(self.services.lines() if self.services else ()),
                    *(self.timeline.cost_lines(self.engine or ()) if self.timeline else ()),
                    *(self.timeline.lines(self.engine or ()) if self.timeline else ()),
                ),
            )
        )


@dataclass(slots=True)
class SelectionAttempt:
    """Collect references only until completion, then discard all private probe data."""

    publish: Callable[[SelectionReport], None] | None
    trials: list[Trial] = field(default_factory=list)
    checks: list[tuple[str, Trial]] = field(default_factory=list)
    unavailable: dict[str, str] = field(default_factory=dict)
    pending: bool = False
    recorder: Recorder | None = None
    history: HistoryDecision | None = None

    def begin(self, origin: str) -> None:
        """Exclude idle monitoring and earlier connections from a new measurement."""
        self.pending = True
        self.history = None
        self.recorder = Recorder(origin) if self.publish is not None else None

    def check(self, method: str, phase: str) -> list[dict[str, Reply]]:
        """Keep saved and post-activation results separate from screening scores."""
        trial = Trial(method)
        self.checks.append((phase, trial))
        return trial.rounds

    def finish(self, result: str, method: str = "", *, comparable: bool = False) -> None:
        """Publish once even if startup failed, without carrying the candidate list into monitoring."""
        if not self.pending:
            return
        self.pending = False
        timeline = self.recorder.finish() if self.recorder else None
        engine = tuple(self.recorder.engine) if self.recorder and self.recorder.engine else None
        self.recorder = None
        excluded = set(self.unavailable)
        if self.publish:
            phases = [("Подбор", trial) for trial in self.trials] + self.checks
            rows = tuple(Candidate.summarize(t, phase, excluded) for phase, t in phases if t.rounds)
            skipped = tuple(
                f"{site_name(host)} · "
                + (
                    "HTTP 429"
                    if reason == "HTTP 429"
                    else "сбой DNS"
                    if "DNS" in reason
                    else "цель недоступна"
                )
                for host, reason in self.unavailable.items()
            )
            self.publish(
                SelectionReport(
                    strftime("%Y-%m-%d %H:%M:%S"),
                    method,
                    result,
                    rows,
                    skipped,
                    comparable,
                    timeline=timeline,
                    history=self.history,
                    engine=engine,
                )
            )
        self.trials.clear()
        self.checks.clear()
        self.unavailable = {}

    @contextmanager
    def monitor(self) -> Iterator[None]:
        """Report interrupted selections without copying exception messages."""
        try:
            yield
        except InterruptedError:
            self.finish("Подбор отменён")
            raise
        except TimeoutError:
            self.finish("Истекло время подбора")
            raise
        except RouteChanged:
            self.finish("Сеть изменилась. Замеры недействительны")
            raise
        finally:
            self.finish("Подбор не завершён")
