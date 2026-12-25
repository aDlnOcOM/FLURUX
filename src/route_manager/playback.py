"""Player observations. Never infer a video format from a transport speed sample."""

from dataclasses import dataclass

LEVELS = (144, 240, 360, 480, 720, 1080, 1440, 2160, 4320)
QUALITY = {"0": "Авто · выбор YouTube", **{str(level): f"{level}p" for level in LEVELS}}
QUALITY["2160"] += " · 4K"
QUALITY["4320"] += " · 8K"
ACTIONS = {
    "none": "Нет данных плеера",
    "auto": "Выбирает YouTube",
    "request": "Запрошено в плеере",
    "readonly": "Только измерение",
    "limited": "Такого пункта в меню нет",
    "user": "Выбор в плеере сохранён",
    "legacy": "Обновите расширение",
}


def _number(text: str, maximum: int) -> int:
    if not text.isascii() or not text.isdecimal() or len(text) > 9 or int(text) > maximum:
        raise ValueError("Недопустимое значение измерения.")
    return int(text)


def _duration(ms: int | None) -> str:
    if ms is None:
        return "—"
    return f"{ms} мс" if ms < 1000 else f"{ms / 1000:.1f} с"


@dataclass(frozen=True, slots=True)
class Playback:
    """One anonymous observation, scoped to a single video in one browser tab."""

    height: int = 0
    width: int = 0
    first_ms: int | None = None
    waits: int = 0
    waiting_ms: int = 0
    seeks: int = 0
    seek_ms: int | None = None
    dropped: int | None = None
    frames: int | None = None
    action: str = "none"
    formats: tuple[int, ...] = ()
    stream: str = ""
    buffer_ms: int | None = None
    state: str = ""

    @classmethod
    def parse(cls, wire: str) -> "Playback":
        """Accept fixed numeric fields and known states only, never arbitrary page content."""
        parts = wire.split(":")
        buffer_ms = None
        state = ""
        if parts[0] == "v3":
            if len(parts) not in (14, 15) or parts[2] not in (
                "playing",
                "paused",
                "waiting",
                "seeking",
                "hidden",
                "starting",
            ):
                raise ValueError("Неверное состояние плеера.")
            buffer_ms = None if parts[1] == "-" else _number(parts[1], 999999999)
            state = parts[2]
            parts = parts[3:]
        stream = parts.pop() if len(parts) == 12 else ""
        if stream and (
            stream[0] not in ("s", "d")
            or len(stream) != 9
            or not stream[1:].isascii()
            or not stream[1:].isdecimal()
        ):
            raise ValueError("Неверный идентификатор серии измерений.")
        if len(parts) != 11 or parts[9] not in ACTIONS:
            raise ValueError("Неверный формат отчёта плеера.")
        height, width, first, waits, waiting, seeks, seek, drops, frames, action, levels = parts
        available = (
            () if levels == "-" else tuple(_number(item, 4320) for item in levels.split(","))
        )
        if not set(available) <= set(LEVELS) or len(set(available)) != len(available):
            raise ValueError("Неверные варианты качества.")
        if (drops == "-") != (frames == "-") or (
            drops != "-" and _number(drops, 999999999) > _number(frames, 999999999)
        ):
            raise ValueError("Проверьте счётчик кадров.")
        return cls(
            _number(height, 16384),
            _number(width, 16384),
            None if first == "-" else _number(first, 999999999),
            _number(waits, 999999),
            _number(waiting, 999999999),
            _number(seeks, 999999),
            None if seek == "-" else _number(seek, 999999999),
            None if drops == "-" else int(drops),
            None if frames == "-" else int(frames),
            action,
            tuple(sorted(available, reverse=True)),
            stream,
            buffer_ms,
            state,
        )

    def reserve(self) -> str:
        """Report only the playable portion of the current range."""
        return "Не измерено" if self.buffer_ms is None else f"{self.buffer_ms / 1000:.1f} с"

    def verdict(self, target: int) -> str:
        """Compare the short side with the requested format, including vertical videos."""
        if not self.height:
            return "Не измерено"
        if not target:
            return "Авто"
        if not self.width:
            return "Не измерено"
        if min(self.width, self.height) >= target:
            return "Цель достигнута"
        if self.action == "limited" and self.formats and target not in self.formats:
            return "Формат недоступен"
        return "Качество снизилось"

    def summary(self, target: int) -> tuple[str, str, str, str]:
        """Format a short report that keeps the request and playback evidence separate."""
        size = (
            f"{self.width} × {self.height}"
            if self.width and self.height
            else (f"высота {self.height} px" if self.height else "не измерено")
        )
        levels = " · ".join(f"{n}p" for n in self.formats) or "нет данных меню"
        lost = "—" if self.frames is None else f"{self.dropped} из {self.frames}"
        events = (
            f"Остановки  {self.waits} · всего {_duration(self.waiting_ms)}     Перемотки  {self.seeks}     Последняя  {_duration(self.seek_ms)}"
            if self.width and self.height
            else "Остановки  —     Перемотки  —"
        )
        return (
            f"Кадр {size}  /  {self.verdict(target)}  /  {ACTIONS[self.action]}",
            f"Доступно  {levels}",
            f"Первый кадр  {_duration(self.first_ms)}     Пропуски  {lost}",
            events + ("     Запас  " + self.reserve() if self.state else ""),
        )
