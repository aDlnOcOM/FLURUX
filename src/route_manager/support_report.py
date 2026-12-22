"""Offline comparison and self-contained export of a single validated attempt."""

import io
import json
import os
import tempfile
import zipfile
from dataclasses import asdict
from pathlib import Path

from route_manager.component_incident import ACTIONS, ERRORS, INTEGRITY, RESULTS, Incident
from route_manager.component_status import LABELS, Stage
from route_manager.event_checks import PHASES
from route_manager.route_facts import PURPOSES
from route_manager.system_snapshot import Snapshot

OPTIONAL = ("environment.json", "events.jsonl", "windows.json")
HARDWARE = "hardware.json"


def references(item: Incident, entries: tuple[Incident, ...]) -> tuple[Incident, ...]:
    """Prefer a previous success of the same kind and offer explicit test/live comparison."""
    matches = [
        other
        for other in entries
        if other.operation != item.operation
        and other.result == "success"
        and other.action == item.action
        and other.started <= item.started
    ]
    if item.route:
        purpose = item.route.purpose
        compatible = {"live", "temporary", "active", "check"}
        matches = [
            other
            for other in matches
            if other.route
            and (
                item.route.purpose == other.route.purpose
                or (item.route.purpose in compatible and other.route.purpose in compatible)
            )
        ]
        matches.sort(
            key=lambda old: (
                bool(old.route and old.route.purpose == purpose),
                old.started,
            ),
            reverse=True,
        )
    return tuple(matches)


def compare(previous: Incident, current: Incident) -> str:
    """Explain observed differences locally without inferring that a change caused the failure."""
    if previous not in references(current, (previous,)):
        raise ValueError("Выберите успешную попытку того же типа.")

    def fields(item: Incident) -> dict[str, str]:
        env = item.environment
        values = {
            "FLURUX": item.version,
            "Сборка": item.detail.build_id
            if item.detail and item.detail.build_id
            else "неизвестна",
            "Интерфейс": "простой" if item.simple else "полный",
            "Windows": str(env.build) + (f".{env.revision}" if env.revision >= 0 else ""),
            "Процесс": f"{env.bits} бит",
            "Признак повышения клиента": {-1: "неизвестно", 0: "нет", 1: "да"}[env.elevated],
            "Группа администраторов активна у клиента": {-1: "неизвестно", 0: "нет", 1: "да"}[
                env.admin_group
            ],
            "Уровень целостности клиента": INTEGRITY[env.integrity],
            "Итог": RESULTS[item.result],
            "Последний подтверждённый шаг": item.last_completed(),
            "Время операции": f"{item.elapsed} мс",
        }
        if item.route:
            values.update(item.route.fields())
        return values

    left, right = fields(previous), fields(current)
    lines = [
        "Слева успешная попытка. Справа выбранная попытка.",
        "Различия условий не устанавливают причину сбоя.",
        "",
    ]
    for name in dict.fromkeys((*left, *right)):
        old, new = left.get(name, "—"), right.get(name, "—")
        if old != new:
            lines.append(f"{name} · {old} → {new}")
    if len(lines) == 3:
        lines.append("Различий в записанных полях нет.")
    if current.route:
        lines.extend(
            [
                "",
                "Профиль и адрес назначения не сохраняются. Проверьте их совпадение вручную.",
                "Готовность движка и успешный ответ сайта — разные результаты.",
            ]
        )
    return "\n".join(lines)


def _json(data: object) -> bytes:
    return (
        json.dumps(data, ensure_ascii=False, allow_nan=False, sort_keys=True, indent=2) + "\n"
    ).encode("utf-8")


def prepare(
    item: Incident, sections: frozenset[str], snapshot: Snapshot | None = None
) -> dict[str, bytes]:
    """Build the exact files shown in the preview, with no reads from disk or the network."""
    if not sections.issubset((*OPTIONAL, HARDWARE)):
        raise ValueError("Неизвестный раздел.")
    item.__post_init__()
    if item.route:
        item.route.__post_init__()
    for row in item.evidence:
        row.__post_init__()
    stage = Stage(item.route.failure) if item.route and item.route.failure else item.stage
    title = ACTIONS[item.action] + (" · " + PURPOSES[item.route.purpose] if item.route else "")
    status = "Зафиксирован результат операции."
    if item.action == "environment":
        status = "Снимок отражает состояние среды на момент проверки."
    elif item.result in ("failed", "partial"):
        status = "Подтверждён этап сбоя. Причина на уровне системы не установлена."
    elif item.result in ("incomplete", "running", "skipped"):
        status = "Данных для окончательного вывода недостаточно."
    summary = [
        f"FLURUX {item.version} · {title}",
        f"Попытка {item.operation[:8].upper()} · {RESULTS[item.result]}",
        f"Последний подтверждённый шаг · {item.last_completed()}",
        f"Этап · {LABELS[stage]}",
        f"Время от начала · {item.elapsed} мс",
        status,
    ]
    summary.extend(item.detail.lines() if item.detail else ["Сборка неизвестна"])
    if item.domain != "none":
        summary.append(ERRORS[item.domain] + (f" · {item.code}" if item.code else ""))
    if item.raw_exit:
        summary.append(f"Код завершения · 0x{item.raw_exit:08X}")
    if item.route:
        summary.extend(
            f"{key} · {value}"
            for key, value in item.route.fields().items()
            if key not in ("Сценарий", "Транспорт", "Сеть", "Ожидание")
        )
    summary.extend(["", item.advice()])
    if "windows.json" in sections:
        summary.extend(
            ["", PHASES[item.phase] or "Дополнительная проверка журналов Windows не запускалась."]
        )
        for row in item.evidence:
            summary.extend(row.lines())
    files = {"summary.txt": ("\n".join(summary) + "\n").encode("utf-8")}
    if "environment.json" in sections:
        files["environment.json"] = _json(
            {
                "windows": asdict(item.environment),
                "simple": item.simple,
                "route": asdict(item.route) if item.route else None,
            }
        )
    if "events.jsonl" in sections:
        files["events.jsonl"] = "".join(
            json.dumps({"ms": ms, "step": step, "stage": LABELS[Stage(step)]}, ensure_ascii=False)
            + "\n"
            for step, ms in item.steps
        ).encode("utf-8")
    if "windows.json" in sections:
        files["windows.json"] = _json(
            {"phase": item.phase, "sources": [asdict(row) for row in item.evidence]}
        )
    if HARDWARE in sections:
        if (
            snapshot is None
            or snapshot.snapshot_id != item.snapshot_id
            or snapshot.session_id != item.session
        ):
            raise ValueError("Нет снимка для этой операции.")
        files[HARDWARE] = snapshot.encode()
    files["manifest.json"] = _json(
        {
            "schema": 1,
            "version": item.version,
            "attempt": item.operation[:8],
            "action": item.action,
            "result": item.result,
            "omitted_events": item.skipped,
            "files": [*files, "manifest.json"],
            "privacy": "validated-allowlist",
        }
    )
    return files


def archive(item: Incident, preview: dict[str, bytes], snapshot: Snapshot | None = None) -> bytes:
    """Fail closed if any section differs from the reviewed, allowlisted bytes."""
    if preview != prepare(item, frozenset(preview).intersection((*OPTIONAL, HARDWARE)), snapshot):
        raise ValueError("Состав отчёта изменился. Подготовьте его снова.")
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as target:
        for name, data in preview.items():
            target.writestr(zipfile.ZipInfo(name), data, compress_type=zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def save_bundle(
    path: Path, item: Incident, preview: dict[str, bytes], snapshot: Snapshot | None = None
) -> None:
    """Replace the user-selected ZIP only after writing the entire validated report."""
    data = archive(item, preview, snapshot)
    if path.suffix.lower() != ".zip":
        raise ValueError("Выберите файл ZIP.")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        temp = Path(tmp.name)
    try:
        temp.write_bytes(data)
        os.replace(temp, path)
    finally:
        temp.unlink(missing_ok=True)
