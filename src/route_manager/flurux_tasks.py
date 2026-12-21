"""Offline task assessment for a single attempt, independent of method ranking."""

from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from route_manager.flurux_review import SelectionReport

SITES = ("YouTube", "Discord", "Свой сайт")
OPTIONAL = "Не требуется"
UNKNOWN = "Нет оценки"
SMOOTH = "Без остановок"
TWO_WAY = "Слышно обоих"
VIDEO = (OPTIONAL, UNKNOWN, SMOOTH, "Есть остановки", "Не запустилось")
VOICE = (OPTIONAL, UNKNOWN, TWO_WAY, "Слышно одного", "Нет звука", "Звонок прервался")
type Outcome = Literal["ok", "problem", "unknown"]


@dataclass(frozen=True, slots=True)
class TaskProfile:
    """Required websites and the user's explicit observations for this attempt."""

    sites: tuple[str, ...]
    video: str
    voice: str
    updated: str

    def __post_init__(self) -> None:
        if self.sites != tuple(name for name in SITES if name in self.sites):
            raise ValueError("Проверьте список сайтов.")
        if self.video not in VIDEO or self.voice not in VOICE:
            raise ValueError("Проверьте оценки видео и звонка.")


def defaults(report: "SelectionReport") -> TaskProfile:
    """Select observed websites, never infer playback or two-way audio."""
    names = {task.name for candidate in report.candidates for task in candidate.tasks}
    names.update(item.partition(" · ")[0] for item in report.skipped)
    if report.services:
        names.update(
            row.task.removeprefix("Сайт · ")
            for row in report.services.rows
            if row.task.startswith("Сайт · ")
        )
    return TaskProfile(tuple(site for site in SITES if site in names), OPTIONAL, OPTIONAL, "")


def _website(report: "SelectionReport", name: str) -> tuple[Outcome, str]:
    """Prefer a later site test, keeping unmeasured families and HTTP 429 inconclusive."""
    if report.services:
        rows = [row for row in report.services.rows if row.task == f"Сайт · {name}"]
        if rows:
            details = ", ".join(
                f"{row.family} {row.status.lower()}" + (f" ({row.stage})" if row.stage else "")
                for row in rows
            )
            status: Outcome = "unknown"
            if any(row.status == "Сбой" and row.stage != "HTTP 429" for row in rows):
                status = "problem"
            elif all(row.status == "Успешно" for row in rows):
                status = "ok"
            if status == "unknown":
                details += " · нет оценки сайта"
            return status, f"{name} · диагностика {report.services.timestamp[11:]} · {details}"
    reason = next((s for s in report.skipped if s.startswith(name + " · ")), "")
    if reason:
        return "unknown", f"{reason} · нет оценки сайта"
    final = report.final_check()
    if final:
        for task in final.tasks:
            if task.name == name:
                detail = f"{name} · при запуске HTTPS {task.passed}/{task.total}"
                if task.passed < task.total:
                    return "problem", detail + " · " + task.last_failure
                return "ok", detail
    return "unknown", f"{name} · нет итоговой проверки сайта"


def task_lines(report: "SelectionReport") -> list[str]:
    """Score exactly the requested tasks and label the source of each result."""
    profile = report.profile or defaults(report)
    scores = [_website(report, name) for name in profile.sites]
    for label, value, success in (
        ("Видео", profile.video, SMOOTH),
        ("Звонок", profile.voice, TWO_WAY),
    ):
        if value == OPTIONAL:
            continue
        if value == UNKNOWN:
            scores.append(("unknown", f"{label} · нет оценки пользователя"))
        else:
            scores.append(
                ("ok" if value == success else "problem", f"{label} · пользователь · {value}")
            )
    if not scores:
        return ["Задачи не выбраны."]
    passed = sum(status == "ok" for status, _ in scores)
    failed = sum(status == "problem" for status, _ in scores)
    summary = (
        f"Задачи · выполнено {passed} из {len(scores)} · со сбоями {failed}"
        f" · нет данных {len(scores) - passed - failed}"
    )
    lines = [summary, *(line for _, line in scores)]
    if profile.updated:
        lines.append(f"Профиль изменён пользователем · {profile.updated}")
    if profile.video == UNKNOWN:
        lines.append(
            "Оцените просмотр в плеере. Загрузка превью или сегментов не подтверждает воспроизведение."
        )
    if profile.voice == UNKNOWN:
        lines.append("Проверьте звук в обе стороны. STUN измеряет только доступность UDP.")
    return lines
