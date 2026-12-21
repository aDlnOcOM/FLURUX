"""Versioned, bounded replay of anonymized HTTPS observations. No access to a session."""

import json
import re
import stat
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

from route_manager import VERSION, flowseal
from route_manager.flurux_memory import HistoryDecision
from route_manager.flurux_policy import SELECTIONS
from route_manager.flurux_review import (
    FAILURES,
    PRIORITIES,
    TIMEOUTS,
    Candidate,
    Observation,
    SelectionReport,
)
from route_manager.flurux_service_report import ServiceRun, ServiceSample
from route_manager.flurux_tasks import SITES, VIDEO, VOICE, TaskProfile
from route_manager.flurux_timeline import (
    INTERRUPTIONS,
    LAUNCH_PHASES,
    MAX_MS,
    MAX_STEPS,
    ORIGINS,
    PHASES,
    EngineUsage,
    Probe,
    Step,
    Timeline,
)

MAX_BYTES = 65536
_FORMAT = "flurux.https-review/1"
_WITH_SERVICES = "flurux.https-review/2"
_WITH_TIMELINE = "flurux.https-review/3"
_WITH_PROFILE = "flurux.https-review/4"
_WITH_HISTORY = "flurux.https-review/5"
_WITH_ENGINE = "flurux.https-review/6"
# Each version requires its newest section. Earlier sections may be null.
_SECTIONS = {
    _FORMAT: (),
    _WITH_SERVICES: ("services",),
    _WITH_TIMELINE: ("services", "timeline"),
    _WITH_PROFILE: ("services", "timeline", "profile"),
    _WITH_HISTORY: ("services", "timeline", "profile", "history"),
    _WITH_ENGINE: ("services", "timeline", "profile", "history", "engine"),
}
_SKIPS = {
    f"{site} · {reason}" for site in SITES for reason in ("HTTP 429", "сбой DNS", "цель недоступна")
}
_ERRORS = {
    "",
    "тайм-аут",
    "неполный ответ HTTPS",
    "нет ответа HTTPS",
    *FAILURES.values(),
    *(f"тайм-аут ({stage})" for stage in TIMEOUTS.values()),
}
_RESULTS = (
    "Сохранённый метод подтверждён",
    "Все сайты ответили",
    "Частичный результат",
    "Прежний метод без подтверждения",
    "YouTube не ответил",
    "Сеть изменилась. Замеры недействительны",
    "Подбор отменён",
    "Истекло время подбора",
    "Подбор не завершён",
)


def _unique(fields: list[tuple[str, object]]) -> dict[str, object]:
    data = dict(fields)
    if len(data) != len(fields):
        raise ValueError
    return data


def _fields(value: object, names: str) -> dict[str, object]:
    if not isinstance(value, dict) or value.keys() != set(names.split()):
        raise ValueError
    return value


def _items(value: object, limit: int) -> list[object]:
    if not isinstance(value, list) or len(value) > limit:
        raise ValueError
    return value


def _choice(value: object, choices: tuple[str, ...] | set[str]) -> str:
    if not isinstance(value, str) or value not in choices:
        raise ValueError
    return value


def _number(value: object, low: int, high: int) -> int:
    if type(value) is not int or not low <= value <= high:
        raise ValueError
    return value


def _task(value: object) -> Observation:
    item = _fields(value, "name passed total slowest_ms last_failure")
    name = _choice(item["name"], SITES)
    total = _number(item["total"], 1, 3)
    passed = _number(item["passed"], 0, total)
    ms = _number(item["slowest_ms"], 0, 60000 if passed else 0)
    failure = item["last_failure"]
    if not isinstance(failure, str) or bool(failure) != (passed < total):
        raise ValueError
    if failure not in _ERRORS and not re.fullmatch(r"HTTP [3-5][0-9]{2}", failure):
        raise ValueError
    if failure == "HTTP 429":
        raise ValueError  # A rate-limited site must be excluded from all comparisons.
    return Observation(name, passed, total, ms, failure)


def _candidate(value: object) -> Candidate:
    item = _fields(value, "method phase tasks")
    method = _choice(item["method"], SELECTIONS)
    phase = _choice(item["phase"], ("Подбор", "После запуска", "Из памяти"))
    tasks = tuple(_task(t) for t in _items(item["tasks"], len(SITES)))
    if len({t.name for t in tasks}) != len(tasks) or len({t.total for t in tasks}) > 1:
        raise ValueError
    return Candidate(method, phase, tasks)


def _stamp(value: object) -> str:
    date_format = "%Y-%m-%d %H:%M:%S"
    if not isinstance(value, str) or len(value) != 19 or not value.isascii():
        raise ValueError
    if datetime.strptime(value, date_format).strftime(date_format) != value:
        raise ValueError
    return value


def _profile(value: object) -> TaskProfile:
    fields = _fields(value, "sites video voice updated")
    return TaskProfile(
        tuple(_choice(s, SITES) for s in _items(fields["sites"], len(SITES))),
        _choice(fields["video"], VIDEO),
        _choice(fields["voice"], VOICE),
        _stamp(fields["updated"]),
    )


def _services(value: object) -> ServiceRun:
    run = _fields(value, "timestamp rows")
    rows = []
    for item in _items(run["rows"], 28):
        row = _fields(item, "task family status stage ms mbps10 loss10 jitter_ms")
        task, family, status, stage = row["task"], row["family"], row["status"], row["stage"]
        if not (
            isinstance(task, str)
            and isinstance(family, str)
            and isinstance(status, str)
            and isinstance(stage, str)
        ):
            raise ValueError
        metrics = [
            None if row[k] is None else _number(row[k], 0, 10_000_000)
            for k in ("ms", "mbps10", "loss10", "jitter_ms")
        ]
        rows.append(ServiceSample(task, family, status, stage, *metrics))
    return ServiceRun(_stamp(run["timestamp"]), tuple(rows))


def _probe(value: object, lookup: bool) -> Probe:
    record = _fields(value, "name family failure ms")
    name = _choice(record["name"], SITES)
    family = _choice(record["family"], ("", "IPv4", "IPv6"))
    failure = record["failure"]
    if not isinstance(failure, str):
        raise ValueError
    ms = None if record["ms"] is None else _number(record["ms"], 0, 60000)
    if lookup:
        if ms is not None or failure not in ("", "сбой DNS", "цель недоступна"):
            raise ValueError
    elif (ms is None) != bool(failure) or (
        failure not in _ERRORS and not re.fullmatch(r"HTTP [3-5][0-9]{2}", failure)
    ):
        raise ValueError
    return Probe(name, family, failure, ms)


def _timeline(value: object) -> Timeline:
    record = _fields(value, "origin duration_ms steps truncated")
    origin = _choice(record["origin"], ORIGINS)
    duration = _number(record["duration_ms"], 0, MAX_MS)
    truncated = record["truncated"]
    if not isinstance(truncated, bool):
        raise ValueError
    steps = []
    previous_end = 0
    for raw in _items(record["steps"], MAX_STEPS):
        data = _fields(raw, "start_ms duration_ms phase method interruption probes")
        start = _number(data["start_ms"], previous_end, duration)
        length = _number(data["duration_ms"], 0, duration - start)
        previous_end = start + length
        phase = _choice(data["phase"], PHASES)
        lookup = phase == "Поиск адресов"
        method = _choice(data["method"], ("",) if lookup else SELECTIONS)
        interruption = _choice(data["interruption"], INTERRUPTIONS)
        probes = tuple(_probe(p, lookup) for p in _items(data["probes"], len(SITES)))
        if len({p.name for p in probes}) != len(probes):
            raise ValueError
        if probes and phase in LAUNCH_PHASES:
            raise ValueError
        if phase == "Другой адрес" and any(p.name != "YouTube" for p in probes):
            raise ValueError
        steps.append(Step(start, length, phase, method, interruption, probes))
    return Timeline(origin, duration, tuple(steps), truncated)


def _engine(value: object, timeline: Timeline | None) -> tuple[EngineUsage, ...]:
    if timeline is None:
        raise ValueError
    samples: list[EngineUsage] = []
    previous = 0
    for raw in _items(value, len(timeline.steps)):
        item = _fields(raw, "step start_us work_us peak_kib reads")
        number = _number(item["step"], previous + 1, len(timeline.steps))
        step = timeline.steps[number - 1]
        if step.phase not in LAUNCH_PHASES or step.interruption:
            raise ValueError
        previous = number
        work = item["work_us"]
        samples.append(
            EngineUsage(
                number,
                _number(item["start_us"], 0, 2**63 - 1),
                None if work is None else _number(work, 0, 2**63 - 1),
                _number(item["peak_kib"], 1, 2**32 - 1),
                _number(item["reads"], 0, 2**64 - 1),
            )
        )
    if not samples:
        raise ValueError
    return tuple(samples)


def _history(value: object, timeline: Timeline | None, result: str) -> HistoryDecision:
    item = _fields(value, "reason check write")
    if not all(isinstance(v, str) for v in item.values()):
        raise ValueError
    decision = HistoryDecision(str(item["reason"]), str(item["check"]), str(item["write"]))
    if (
        timeline is None
        or (decision.reason == "recovery") != (timeline.origin == "Восстановление")
        or (decision.check == "verified") != (result == "Сохранённый метод подтверждён")
        or (decision.check == "offline" and result != "Подбор не завершён")
        or (decision.write in ("saved", "failed") and result != "Все сайты ответили")
        or (decision.write == "partial" and result != "Частичный результат")
    ):
        raise ValueError
    return decision


def decode(raw: bytes) -> tuple[SelectionReport, str]:
    """Rebuild only typed measurements, ignoring no fields and trusting no recommendation."""
    if not raw or len(raw) > MAX_BYTES:
        raise ValueError
    try:
        data = _fields(
            json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique),
            "format version base priority report",
        )
    except RecursionError as exc:
        raise ValueError from exc
    version = _choice(data["format"], set(_SECTIONS))
    if data["version"] != f"{VERSION}-dev" or data["base"] != flowseal.BASELINE:
        raise ValueError
    priority = _choice(data["priority"], PRIORITIES)
    sections = _SECTIONS[version]
    item = _fields(
        data["report"],
        "timestamp selected result candidates skipped comparable " + " ".join(sections),
    )
    if sections and item[sections[-1]] is None:
        raise ValueError
    stamp = _stamp(item["timestamp"])
    services = _services(item["services"]) if item.get("services") is not None else None
    timeline = _timeline(item["timeline"]) if item.get("timeline") is not None else None
    profile = _profile(item["profile"]) if item.get("profile") is not None else None
    selected = _choice(item["selected"], ("", *SELECTIONS))
    result = _choice(item["result"], _RESULTS)
    history = (
        _history(item["history"], timeline, result) if item.get("history") is not None else None
    )
    engine = _engine(item["engine"], timeline) if "engine" in item else None
    rows = tuple(_candidate(v) for v in _items(item["candidates"], 24))
    skipped = tuple(_choice(v, _SKIPS) for v in _items(item["skipped"], len(SITES)))
    excluded = {reason.split(" · ")[0] for reason in skipped}
    if len(excluded) != len(skipped) or any(t.name in excluded for c in rows for t in c.tasks):
        raise ValueError
    comparable = result == "Все сайты ответили"
    if item["comparable"] is not comparable or bool(selected) != (result in _RESULTS[:4]):
        raise ValueError
    if (services or profile) and (not selected or result == "Прежний метод без подтверждения"):
        raise ValueError
    if comparable:
        if not rows or skipped or rows[-1].phase != "После запуска" or rows[-1].method != selected:
            raise ValueError
        verified = {task.name for task in rows[-1].tasks if task.passed == task.total}
        if (
            not verified
            or len(verified) != len(rows[-1].tasks)
            or not any(
                c.phase == "Подбор"
                and c.method == selected
                and {task.name for task in c.tasks if task.confirmed} == verified
                for c in rows
            )
        ):
            raise ValueError
    return SelectionReport(
        stamp,
        selected,
        result,
        rows,
        skipped,
        comparable,
        services,
        timeline,
        profile,
        history,
        engine,
    ), priority


def encode(report: SelectionReport, priority: str) -> bytes:
    """Validate the outgoing data with the same allowlist as the reader."""
    snapshot = asdict(report)
    version = _FORMAT
    for code, sections in reversed(_SECTIONS.items()):
        if not sections or snapshot[sections[-1]] is not None:
            version = code
            break
        del snapshot[sections[-1]]
    raw = json.dumps(
        {
            "format": version,
            "version": f"{VERSION}-dev",
            "base": flowseal.BASELINE,
            "priority": priority,
            "report": snapshot,
        },
        ensure_ascii=False,
        indent=None if report.timeline or report.profile else 2,
    ).encode("utf-8")
    if decode(raw) != (report, priority):
        raise ValueError
    return raw


def read_report(path: Path) -> tuple[SelectionReport, str]:
    """Limit both the selected file and the bytes read, even if the size changes."""
    info = path.lstat()
    if path.suffix.lower() != ".json" or not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
        raise ValueError
    with path.open("rb") as stream:
        return decode(stream.read(MAX_BYTES + 1))


def save_report(path: Path, report: SelectionReport, priority: str) -> None:
    """Replace the chosen JSON file only after the complete snapshot has been validated."""
    if path.suffix.lower() != ".json":
        raise ValueError
    raw = encode(report, priority)
    tmp = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as stream:
            tmp = Path(stream.name)
            stream.write(raw)
        tmp.replace(path)
    finally:
        if tmp is not None:
            tmp.unlink(missing_ok=True)
