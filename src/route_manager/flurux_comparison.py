"""Pair completed service checks without storing private targets or starting probes."""

from dataclasses import dataclass

from route_manager.flurux_checks import Measurement, Reading


@dataclass(frozen=True, slots=True)
class Comparison:
    """One table row and its accessible, copyable explanation."""

    name: str
    family: str
    baseline: str
    latest: str
    change: str
    detail: str
    successes: tuple[bool, bool] | None = None

    @property
    def columns(self) -> tuple[str, ...]:
        """Use the same values in the on-screen table and clipboard report."""
        return self.name, self.family, self.baseline, self.latest, self.change


def _value(row: Reading | None) -> str:
    if row is None:
        return "—"
    if row.limited:
        return "HTTP 429"
    if row.status in ("Не измерено", "Пропущено"):
        return row.status
    if row.status == "Сбой" and not row.value.startswith("HTTP "):
        return "Сбой"
    if row.measurement and row.measurement.loss is not None:
        return f"{row.value} · {row.measurement.loss:.0f}%"
    return row.value if row.value != "—" else row.status


def _delta(a: float, b: float, unit: str, digits: int = 0) -> str:
    # Show the difference at the precision used in both visible columns.
    value = round(b, digits) - round(a, digits)
    if value == 0:
        return f"{value:.{digits}f} {unit}"
    return f"{value:+.{digits}f} {unit}".replace("-", "−")


def _difference(a: Measurement, b: Measurement) -> tuple[str, str]:
    if a.mbps is not None and b.mbps is not None:
        return _delta(a.mbps, b.mbps, "Мбит/с", 1), "Скорость сегмента."
    if a.ms is not None and b.ms is not None:
        return _delta(a.ms, b.ms, "мс"), (
            "Задержка STUN." if a.loss is not None else "Время до первого байта."
        )
    return "Нет данных", "Для расчёта разницы не хватает измерений."


def _compare(name: str, family: str, a: Reading | None, b: Reading | None) -> Comparison:
    def row(change: str, detail: str, *, paired: bool = False) -> Comparison:
        successes = (a.status == "Успешно", b.status == "Успешно") if paired and a and b else None
        return Comparison(name, family, _value(a), _value(b), change, detail, successes)

    if not a or not b:
        return row(
            "Нет пары", "Для этой проверки и версии IP есть результат только в одном замере."
        )
    if a.limited or b.limited:
        return row("Лимит запросов", "Сервер ответил HTTP 429. Повторите проверку позже.")
    if not a.comparable or not b.comparable:
        reason = a.detail if not a.comparable else b.detail
        return row("Нет замера", reason)
    left, right = a.measurement, b.measurement
    assert left and right
    if left.target != right.target:
        return row(
            "Разные цели", "Для сравнения нужен тот же сайт, сервер STUN или ссылка на сегмент."
        )

    notes = []
    if not left.network or not right.network:
        notes.append("Windows не определила сеть.")
    elif left.network == right.network:
        notes.append("Сеть и адаптер Windows совпадают.")
    else:
        notes.append("Изменилась сеть или адаптер Windows.")
    if "Сбой" in (a.status, b.status):
        if a.status == b.status:
            change = "Два сбоя"
        else:
            change = "Есть ответ" if a.status == "Сбой" else "Сбой в B"
        notes.append(f"A — {a.status}. B — {b.status}.")
    else:
        change, kind = _difference(left, right)
        notes.append(kind)
    if left.loss is not None and right.loss is not None:
        notes.append(f"Потери {left.loss:.0f}% → {right.loss:.0f}%.")
        if left.jitter is not None and right.jitter is not None:
            notes.append(f"Джиттер {left.jitter:.0f} → {right.jitter:.0f} мс.")
        if left.loss != right.loss:
            notes.append("Разница потерь " + _delta(left.loss, right.loss, "п. п."))
    return row(change, " ".join(notes), paired=True)


def comparison_summary(rows: list[Comparison]) -> str:
    """Count full successes over the same set of comparable probes on each side."""
    pairs = [r.successes for r in rows if r.successes is not None]
    total = len(pairs)
    if not total:
        return "Нет сопоставимых измерений"
    left = sum(a for a, _ in pairs)
    right = sum(b for _, b in pairs)
    omitted = len(rows) - total
    suffix = f" · Пропущено {omitted}" if omitted else ""
    return f"Успешно A {left}/{total} → B {right}/{total}{suffix}"


def compare(baseline: tuple[Reading, ...], latest: list[Reading]) -> list[Comparison]:
    """Join both snapshots by task and actual IP family, keeping unmatched checks visible."""
    left = {(r.name, r.family): r for r in baseline}
    right = {(r.name, r.family): r for r in latest}
    return [
        _compare(name, family, left.get((name, family)), right.get((name, family)))
        for name, family in left | right
    ]
