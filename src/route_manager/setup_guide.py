"""Version-aware setup drafts. Only confirmed, applicable answers update the profile."""

import json
from dataclasses import dataclass, replace
from pathlib import Path
from tempfile import NamedTemporaryFile

from route_manager.browser_bridge import OPENINGS
from route_manager.config import (
    MODES,
    TRANSPORTS,
    Settings,
    read_settings_file,
    save_settings,
    socks_port,
)
from route_manager.countries import REGIONS
from route_manager.desktop_layout import DesktopLayout
from route_manager.flurux_policy import MODE, Policy
from route_manager.playback import QUALITY
from route_manager.recovery import MODES as RECOVERY
from route_manager.simple_mode import BRIDGES, PROFILES, ROUTES, SERVICES, SimpleOptions
from route_manager.tor_scope import TorScope
from route_manager.tor_video import TorVideo
from route_manager.youtube_backup import MODES as BACKUP

SWITCH = {"on": "Включено", "off": "Выключено"}


@dataclass(frozen=True, slots=True)
class Question:
    """A stable identifier and semantic revision independent of the displayed wording."""

    key: str
    title: str
    help: str
    choices: dict[str, str]
    revision: int = 1
    optional: bool = False
    new: bool = False

    def label(self, value: str) -> str:
        """Keep unfamiliar previous choices without offering a guessed replacement."""
        return self.choices.get(value, "Сохранённый вариант")


def questions(profiles: dict[str, str]) -> tuple[Question, ...]:
    """Reuse application choices and keep explanatory text searchable."""
    return (
        Question(
            "dumb_mode",
            "Интерфейс",
            "Простой режим оставляет подключение и параметры. В полном доступны каскады, Mesh и отдельные правила. Режим можно сменить в заголовке.",
            {"on": "Простой · Dumb-mode", "off": "Полный"},
        ),
        Question(
            "simple.route",
            "Задача",
            "Для YouTube и Discord в обычных приложениях выберите Zapret-FLURUX. Для смены IP в отдельном браузере подойдёт Tor. Можно использовать оба варианта.",
            ROUTES,
        ),
        Question(
            "mode",
            "Подключение",
            "Выберите основной маршрут полного режима. Сохранённые серверы и профили не изменятся.",
            MODES,
        ),
        Question(
            "flow_profile",
            "Профиль Zapret",
            "Zapret-FLURUX поддерживает раздельные методы для YouTube и Discord. Настройка правил доступна на его вкладке.",
            profiles,
        ),
        Question(
            "simple.services",
            "Сервисы",
            "Оставьте только нужные сервисы. Для одновременной проверки сайта и чата выберите оба.",
            SERVICES,
        ),
        Question(
            "simple.profile",
            "Метод",
            "Автоподбор сравнивает доступность выбранных сайтов. Готовый профиль использует фиксированный метод.",
            {name: name for name in PROFILES},
            optional=True,
        ),
        Question(
            "simple.voice",
            "Голос Discord",
            "Используйте при голосовых звонках. Если нужен только текстовый чат, можно отключить.",
            SWITCH,
            optional=True,
        ),
        Question(
            "simple.quic",
            "QUIC / HTTP/3",
            "Обработка UDP для приложений, использующих HTTP/3. Отключение не меняет настройки самого браузера.",
            SWITCH,
            optional=True,
        ),
        Question(
            "simple.bridge",
            "Подключение Tor",
            "Оставьте мост из полного режима или выберите обычное подключение либо Snowflake.",
            BRIDGES,
            optional=True,
        ),
        Question(
            "exit_country",
            "Страна выхода",
            "Для Tor можно выбрать страну или оставить автоматический подбор по задержке. Страна зависит от доступных узлов.",
            REGIONS,
        ),
        *(
            Question(
                prefix + ".watch",
                "Автоповтор",
                "Фоновая проверка доступности сайтов. Два сетевых сбоя подряд могут привести к повторному подбору. Правило перезапуска выбирается отдельно.",
                SWITCH,
            )
            for prefix in ("simple", "full")
        ),
        *(
            Question(
                prefix + ".remember",
                "Память метода",
                "Сохранить проверенный метод для той же сети на сутки. При новом подключении доступность проверяется заново.",
                SWITCH,
                optional=True,
            )
            for prefix in ("simple", "full")
        ),
        Question(
            "recovery_mode",
            "Восстановление",
            "При сбое можно спросить разрешение, запретить перезапуск или разрешить его автоматически. Перезапуск может прервать разговор в Discord.",
            RECOVERY,
            new=True,
        ),
        Question(
            "youtube_backup",
            "Резерв YouTube",
            "Когда основной маршрут не помог, FLURUX может предложить или запустить резерв. Укажите Tor или сохранённый SOCKS5 в разделе «Резерв YouTube».",
            BACKUP,
            new=True,
        ),
        Question(
            "youtube_opening",
            "Браузер YouTube",
            "Через отдельное окно Edge пойдёт весь трафик этого окна. Для привычного браузера установите расширение в разделе «Резерв YouTube». Оно также работает для замеров без резерва.",
            OPENINGS,
            new=True,
        ),
        Question(
            "youtube_quality",
            "Качество видео",
            "В режиме «Авто» качество выбирает YouTube. Для ручной цели расширение попробует выбрать формат плеера. Выбор в самом YouTube имеет приоритет.",
            QUALITY,
            new=True,
        ),
        Question(
            "youtube_feedback",
            "Замеры видео",
            "Учитывать стабильное качество плеера при следующем подборе в этой сети. Оценки хранятся в памяти до часа. Отключение удаляет их.",
            SWITCH,
            new=True,
        ),
        Question(
            "motion",
            "Анимация",
            "Вращение колец на главном экране можно остановить. По умолчанию используется настройка анимации Windows.",
            {"system": "Как в Windows", **SWITCH},
            optional=True,
        ),
    )


def _history(raw: str) -> tuple[str, dict[str, list[object]]]:
    try:
        data = json.loads(raw)
        if (
            isinstance(data, dict)
            and isinstance(data.get("app"), str)
            and isinstance(data.get("answers"), dict)
        ):
            answers = {
                key: pair
                for key, pair in data["answers"].items()
                if isinstance(pair, list)
                and len(pair) == 2
                and type(pair[0]) is int
                and isinstance(pair[1], str)
            }
            return data["app"], answers
    except (ValueError, RecursionError):
        pass
    return "", {}


def _values(settings: Settings, items: tuple[Question, ...]) -> dict[str, str]:
    simple = SimpleOptions.read(settings.simple_options)
    full = Policy.read(settings.flurux_options)
    values: dict[str, str] = {}
    for item in items:
        section, _, name = item.key.rpartition(".")
        source = simple if section == "simple" else full if section == "full" else settings
        value = getattr(source, name)
        values[item.key] = ("on" if value else "off") if isinstance(value, bool) else value
    return values


class Guide:
    """Model the first run, an upgrade or a manual visit without writing during navigation."""

    def __init__(
        self,
        saved: Settings,
        version: str,
        profiles: dict[str, str],
        *,
        existing: bool,
        live: Settings | None = None,
    ) -> None:
        self.saved = saved
        self.version = version
        self.items = questions(profiles)
        self.previous, self.answers = _history(saved.setup_history)
        self.first = not existing
        self.persisted = _values(saved, self.items)
        self.original = _values(live, self.items) if live else self.persisted
        self.values = self.original.copy()
        self.full = Policy.read((live or saved).flurux_options)

    def relevant(self) -> list[Question]:
        """Recompute dependencies from the draft, excluding edits on hidden branches."""
        v = self.values
        simple = v["dumb_mode"] == "on"
        route = v["simple.route"] if simple else v["mode"]
        tor = route != "zapret"
        zapret = route in ("zapret", "both")
        active = zapret and (simple or v["flow_profile"] == MODE)
        youtube = active and (v["simple.services"] != "discord" if simple else self.full.youtube)
        discord = active and (v["simple.services"] != "youtube" if simple else self.full.discord)
        auto = active and (
            v["simple.profile"] == PROFILES[0] if simple else self.full.method == "auto"
        )
        prefix = "simple" if simple else "full"
        keys = {"dumb_mode", "motion", "simple.route" if simple else "mode"}
        if tor:
            keys.add("exit_country")
            if simple:
                keys.add("simple.bridge")
        if zapret:
            if simple:
                keys.update(("simple.services", "simple.profile", "simple.quic"))
                if discord:
                    keys.add("simple.voice")
            else:
                keys.add("flow_profile")
        if active:
            keys.add(prefix + ".watch")
            if auto:
                keys.add(prefix + ".remember")
            if v[prefix + ".watch"] == "on":
                keys.add("recovery_mode")
        if youtube:
            keys.update(("youtube_backup", "youtube_opening"))
            if v["youtube_opening"] == "profile":
                keys.add("youtube_quality")
                if auto and v[prefix + ".remember"] == "on":
                    keys.add("youtube_feedback")
        return [q for q in self.items if q.key in keys]

    def pending(self, q: Question) -> bool:
        """Show new semantics, including questions skipped across multiple releases."""
        if self.first:
            return not q.optional
        if not self.previous:
            return q.new
        return self.answers.get(q.key, [0])[0] != q.revision

    def visible(self, *, all_items: bool, search: str = "") -> list[Question]:
        """Search all applicable questions, including prior answers and advanced options."""
        query = search.casefold().strip()
        return [
            q
            for q in self.relevant()
            if (all_items or query or self.pending(q) or self.values[q.key] != self.original[q.key])
            and query in " ".join((q.title, q.help, *q.choices.values())).casefold()
        ]

    def summary(self) -> str:
        """Show exactly what changes, including edits made since the last review."""
        changes, kept = [], []
        for q in self.relevant():
            old, new = self.original[q.key], self.values[q.key]
            before = self.answers.get(q.key)
            if new != old:
                changes.append(f"{q.title}\t{q.label(old)} → {q.label(new)}")
            elif old != self.persisted[q.key]:
                kept.append(f"{q.title}\t{q.label(old)} · несохранённая правка")
            elif before and before[1] != old:
                kept.append(f"{q.title}\t{q.label(old)} · изменено в параметрах")
            else:
                kept.append(f"{q.title}\t{q.label(old)}")
        return "\n".join([f"Изменения · {len(changes)}", *changes, "", "Без изменений", *kept])

    def changes(self) -> dict[str, str]:
        """Only explicit choices on the final branch may change stored values."""
        return {
            q.key: self.values[q.key]
            for q in self.relevant()
            if self.values[q.key] != self.original[q.key]
        }

    def confirmed(self) -> Settings:
        """Merge answers into the original protected settings, leaving other drafts alone."""
        updates: dict[str, str] = {}
        nested: dict[str, dict[str, str | bool]] = {"simple": {}, "full": {}}
        history = dict(self.answers)
        for q in self.relevant():
            value = self.values[q.key]
            if value in q.choices and (
                value != self.original[q.key] or value == self.persisted[q.key]
            ):
                history[q.key] = [q.revision, value]
        for key, value in self.changes().items():
            if value not in next(q.choices for q in self.items if q.key == key):
                raise ValueError("Выберите вариант из списка.")
            section, _, name = key.rpartition(".")
            if section:
                nested[section][name] = value == "on" if value in SWITCH else value
            else:
                updates[key] = value
        for section, field in (("simple", "simple_options"), ("full", "flurux_options")):
            if nested[section]:
                raw = json.loads(getattr(self.saved, field))
                raw.update(nested[section])
                updates[field] = json.dumps(raw, ensure_ascii=False, separators=(",", ":"))
        if "youtube_quality" in updates:
            video = TorVideo.read(self.saved.tor_video)
            if video.maximum:
                updates["tor_video"] = replace(video, maximum=False).encode()
        updates["setup_history"] = json.dumps(
            {"app": self.version, "answers": history}, ensure_ascii=False, separators=(",", ":")
        )
        return replace(self.saved, **updates)

    def save(self, path: Path) -> Settings:
        """Refuse to replace settings modified while the user was reviewing the summary."""
        if path.exists() == self.first or (
            not self.first and read_settings_file(path)[0] != self.saved
        ):
            raise ValueError("Настройки изменились. Закройте помощник и откройте его заново.")
        result = self.confirmed()
        save_settings(path, result)
        return result


def validate_preferences(settings: Settings) -> None:
    """Reject broken nested settings before the desktop can substitute default answers."""
    for value, choices in (
        (settings.dumb_mode, SWITCH),
        (settings.tor_recheck, SWITCH),
        (settings.recovery_mode, RECOVERY),
        (settings.youtube_opening, OPENINGS),
        (settings.youtube_backup, BACKUP),
        (settings.youtube_feedback, SWITCH),
        (settings.youtube_quality, QUALITY),
    ):
        if value not in choices:
            raise ValueError("Не удалось прочитать параметры интерфейса или резерва.")
    TorScope.read(settings.tor_scope)
    TorVideo.validate_saved(settings.tor_video)
    DesktopLayout.read(settings.desktop_layout)
    socks_port(settings.socks_port)
    if settings.transport not in TRANSPORTS or settings.exit_country not in REGIONS:
        raise ValueError("Проверьте транспорт и страну выхода Tor.")
    raw = json.loads(settings.simple_options)
    options = SimpleOptions.read(settings.simple_options)
    if not isinstance(raw, dict) or any(
        key not in SimpleOptions.__dataclass_fields__
        or getattr(options, key) != value
        or type(getattr(options, key)) is not type(value)
        for key, value in raw.items()
    ):
        raise ValueError("Не удалось прочитать параметры простого режима.")
    Policy.read(settings.flurux_options)


def restore_copy(path: Path, source: Path) -> Path | None:
    """Validate a chosen copy before archiving the unreadable file and restoring settings."""
    if source.resolve() == path.resolve():
        raise ValueError("Выберите другую копию настроек.")
    settings, _ = read_settings_file(source)
    validate_preferences(settings)
    archive = None
    if path.exists():
        original = path.read_bytes()
        with NamedTemporaryFile(
            dir=path.parent, prefix="settings-unreadable-", suffix=".bak", delete=False
        ) as stream:
            archive = Path(stream.name)
            stream.write(original)
    save_settings(path, settings)
    return archive
