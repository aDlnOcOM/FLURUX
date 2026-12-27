"""Performance panel shared by the native and WPF-hosted Tor settings."""

import threading
import tkinter as tk
from dataclasses import replace
from queue import Empty, SimpleQueue
from time import monotonic
from tkinter import ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import load_settings, save_settings
from route_manager.editor_view import EditorDialog
from route_manager.playback import QUALITY, Playback
from route_manager.theme import BG
from route_manager.tor_channels import Channels
from route_manager.tor_exits import video_speed
from route_manager.tor_video import CONFLUX, PRIORITIES, PROFILES, TorVideo, recommended

if TYPE_CHECKING:
    from route_manager.gui import App
    from route_manager.runtime import Session
    from route_manager.youtube_backup import BackupRun

GOALS = {"max": "Максимальное", **QUALITY}
STATES = {
    "playing": "Воспроизведение",
    "waiting": "Ожидание данных",
    "seeking": "Перемотка",
    "paused": "Пауза",
    "hidden": "Вкладка скрыта",
    "starting": "Запуск",
}


def _speed(value: float | None) -> str:
    return "Не измерено" if value is None else f"{value:.2f} Мбит/с"


class PerformanceDialog(EditorDialog):
    """Present independent Tor and player measurements without changing the active route."""

    def __init__(self, app: "App") -> None:
        super().__init__(app.root, background=BG)
        self.app = app
        self.title("FLURUX · Производительность Tor")
        self.transient(app.root)
        self.bind("<Escape>", lambda _: self.destroy())
        self.timer = ""
        self.stop = threading.Event()
        self.results: SimpleQueue[tuple[object, float | None]] = SimpleQueue()
        self.probing = False
        self.probe_owner: object | None = None
        self.speed: float | None = None
        self.observer: BackupRun | None = None
        self.bind("<Destroy>", self._closed)
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure((0, 1), weight=1, uniform="panels")
        body.rowconfigure(2, weight=1)
        controls = app._card(body, "Tor   /   Производительность", row=2, padding=(0, 0, 5, 0))
        status = app._card(body, "Наблюдение", row=2, column=1, padding=(5, 0, 0, 0))
        prefs = app.video

        def choice(title: str, values: dict[str, str], key: str) -> ttk.Combobox:
            row = ttk.Frame(controls, style="Card.TFrame")
            row.pack(fill="x", pady=(8, 0))
            ttk.Label(row, text=title, style="Card.TLabel", width=11).pack(side="left")
            box = named(
                ttk.Combobox(row, state="readonly", width=25, values=tuple(values.values())), title
            )
            box.set(values[key])
            box.pack(side="left", fill="x", expand=True)
            return box

        self.profile = choice("Профиль", PROFILES, prefs.profile)
        self.conflux = choice("Conflux", CONFLUX, prefs.conflux)
        self.priority = choice("Приоритет", PRIORITIES, prefs.priority)
        self.quality = choice("Качество", GOALS, "max" if prefs.maximum else app.backup.quality)
        self.profile.bind("<<ComboboxSelected>>", self._profile)
        self.conflux.bind("<<ComboboxSelected>>", self._controls)
        self.hint = ttk.Label(controls, style="CardMuted.TLabel", wraplength=330)
        self.hint.pack(anchor="w", pady=(10, 3))
        self.adaptive = tk.BooleanVar(self, prefs.adaptive)
        self.stable = tk.BooleanVar(self, prefs.stable)
        self.allow = tk.BooleanVar(self, prefs.allow_change)
        for text, option in (
            ("Адаптивное качество", self.adaptive),
            ("Сохранять стабильный маршрут", self.stable),
            ("Разрешить смену IP с подтверждением", self.allow),
        ):
            button = ttk.Checkbutton(
                controls,
                text=text,
                variable=option,
                style="Simple.TCheckbutton",
                command=self._controls,
            )
            button.pack(anchor="w", pady=3)
            if option is self.allow:
                self.change = button
        self._controls()
        ttk.Label(
            controls,
            text="Профиль и Conflux применятся при следующем подключении. Качество можно менять сразу.",
            style="CardMuted.TLabel",
            wraplength=325,
        ).pack(anchor="w", pady=(8, 0))

        def line(title: str, *, muted: bool = False) -> ttk.Label:
            label = named(
                ttk.Label(
                    status, style="CardMuted.TLabel" if muted else "Card.TLabel", wraplength=334
                ),
                title,
            )
            label.pack(anchor="w", pady=(6, 0))
            return label

        self.channels = line("Состояние цепочек")
        self.lanes = []
        for i in range(2):
            lane = line(f"Входящий трафик цепочки {i + 1}")
            bar = ttk.Progressbar(
                status, style="Checks.Horizontal.TProgressbar", maximum=100, length=290
            )
            bar.pack(fill="x", pady=(3, 0))
            self.lanes.append((lane, bar))
        self.total = line("Общий входящий трафик")
        self.source = line("Источник измерения", muted=True)
        self.rate = line("Скорость загрузки тестового файла")
        self.goal = line("Оценка качества")
        ttk.Separator(status).pack(fill="x", pady=(9, 0))
        self.player = line("Состояние плеера")
        self.buffer = line("Доступный запас видео")
        self.frames = line("Пропущенные кадры", muted=True)
        self.stalls = line("Остановки и первый кадр", muted=True)
        self.note = ttk.Label(
            body,
            style="Meta.TLabel",
            wraplength=715,
            text="Замер плеера требует расширение FLURUX 1.3. Маршрут вкладки при замере не меняется.",
        )
        self.note.grid(row=1, column=0, columnspan=2, sticky="w", pady=(8, 5))
        actions = ttk.Frame(body)
        actions.grid(row=0, column=0, columnspan=2, sticky="ew")
        ttk.Button(actions, text="Сохранить", style="Primary.TButton", command=self.save).pack(
            side="left"
        )
        self.test = ttk.Button(actions, text="Проверить воспроизведение", command=self._playback)
        self.test.pack(side="left", padx=5)
        self.check = ttk.Button(actions, text="Замер скорости", command=self._measure)
        self.check.pack(side="left")
        ttk.Button(actions, text="Длительный тест TOR", command=self._trial).pack(
            side="left", padx=5
        )
        ttk.Button(actions, text="Резерв YouTube…", command=self._backup).pack(side="left", padx=5)
        ttk.Button(actions, text="Закрыть", command=self.destroy).pack(side="right")
        self.saved = self._selection()
        self._poll()
        self.grab_set()
        self.profile.focus_set()

    def _closed(self, event: "tk.Event[tk.Misc]") -> None:
        if event.widget is not self:
            return
        self.stop.set()
        if self.timer:
            self.after_cancel(self.timer)
        if self.observer and self.app.backup.run is self.observer:
            self.observer.stop.set()

    def _profile(self, event: object) -> None:
        if self.profile.current() == 1:
            self.priority.set(PRIORITIES["throughput"])
        self._controls()

    def _controls(self, event: object = None) -> None:
        self.change.configure(state="normal" if self.stable.get() else "disabled")
        self.priority.configure(
            state="disabled" if self.conflux.get() == CONFLUX["0"] else "readonly"
        )
        self.hint.configure(
            text=(
                "До трёх выходов. Два замера по 1 МиБ с Cloudflare на выход. Выбор по меньшей из двух скоростей."
                if self.profile.current() == 1
                else "Выбор по времени ответа. Для ручного замера скорости FLURUX загрузит до 2 МиБ с Cloudflare."
            )
        )

    def _selection(self) -> tuple[TorVideo, str]:
        target = tuple(GOALS)[self.quality.current()]
        prefs = TorVideo(
            tuple(PROFILES)[self.profile.current()],
            tuple(CONFLUX)[self.conflux.current()],
            tuple(PRIORITIES)[self.priority.current()],
            self.adaptive.get(),
            target == "max",
            self.stable.get(),
            self.stable.get() and self.allow.get(),
        )
        return prefs, "0" if prefs.maximum else target

    def save(self) -> bool:
        """Persist settings together and keep the existing route alive."""
        prefs, quality = self._selection()
        try:
            path = self.app.settings_path
            saved = load_settings(path)
            save_settings(path, replace(saved, tor_video=prefs.encode(), youtube_quality=quality))
        except (OSError, ValueError):
            self.note.configure(text="Не удалось сохранить настройки. Проверьте доступ к профилю.")
            return False
        self.saved = (prefs, quality)
        self.app.video = prefs
        self.app._mode_changed()
        self.app.backup.set_target(quality)
        self.note.configure(
            text="Сохранено. Для изменения параметров Tor переподключитесь после просмотра."
        )
        return True

    def _trial(self) -> None:
        if self._selection() != self.saved:
            self.note.configure(
                text="Сначала сохраните изменения. Тест использует параметры активного подключения."
            )
            return
        if self.probing or (self.observer and self.app.backup.run is self.observer):
            self.note.configure(text="Завершите текущий замер перед длительным тестом.")
            return
        if self.app.diagnostics.busy or self.app.services.busy or self.app.check_running:
            self.note.configure(text="Дождитесь завершения другой проверки.")
            return
        self.destroy()
        self.app.services.long.open_tor()

    def _backup(self) -> None:
        self.destroy()
        self.app.backup.open()

    def _playback(self) -> None:
        panel = self.app.backup
        if self.observer and panel.run is self.observer:
            self.observer.stop.set()
            self.note.configure(text="Измерение остановлено.")
        elif panel.run:
            self.note.configure(
                text="Замер уже идёт. Для данных плеера используйте связанный профиль с расширением."
            )
        elif not panel.pair:
            self.note.configure(
                text="Откройте «Резерв YouTube…», выберите привычный браузер и свяжите расширение."
            )
        else:
            self.observer = panel.observe_player()
            self.note.configure(
                text="Откройте видео в связанном профиле. Закрытие панели остановит этот замер."
                if self.observer
                else "Замер пока недоступен. Проверьте состояние резерва."
            )

    def _session(self) -> tuple["Session | None", int]:
        run = self.app.backup.run
        if run and run.tor_session and run.windows and not run.stop.is_set():
            return run.tor_session, int(run.settings.socks_port)
        if self.app.session and self.app.tor_ready and not self.app.session.stop.is_set():
            return self.app.session, self.app.tor_port or 0
        return None, 0

    def _measure(self) -> None:
        session, port = self._session()
        if not session or not port or self.probing:
            return
        owner = (session, session.exits.identity if session.exits else "")
        self.probing = True
        self.check.configure(state="disabled")
        self.note.configure(text="Два замера Cloudflare через Tor. Закройте панель для отмены.")

        def work() -> None:
            value = None
            try:
                value = video_speed(port, self.stop)
            except InterruptedError:
                pass
            finally:
                self.results.put((owner, value))

        threading.Thread(target=work, daemon=True, name="tor-video-probe").start()

    def _poll(self) -> None:
        session, port = self._session()
        exits = session.exits if session else None
        owner = (session, exits.identity if exits else "")
        if self.probe_owner != owner:
            self.probe_owner = owner
            self.speed = exits.mbps if exits else None
        try:
            prior, speed = self.results.get_nowait()
        except Empty:
            pass
        else:
            self.probing = False
            if prior == owner:
                self.speed = speed
                self.note.configure(
                    text="Скорость тестового файла может отличаться от скорости YouTube."
                    if speed
                    else "Не удалось измерить скорость через Tor."
                )
            else:
                self.note.configure(text="Маршрут изменился. Результат замера отброшен.")
        self.check.configure(state="normal" if port and not self.probing else "disabled")
        sample = session.channels.snapshot() if session and session.channels else Channels()
        self.channels.configure(text=sample.label if session else "Tor не подключён")
        for i, (label, bar) in enumerate(self.lanes):
            value = sample.rates[i] if len(sample.rates) > i else None
            label.configure(text=f"Канал {i + 1}     {_speed(value)}")
            bar.configure(value=100 * (value or 0) / (sample.total or 1))
        self.total.configure(text="Общая скорость   ·   " + _speed(sample.total))
        self.source.configure(
            text="Доли трафика группы Tor за 4 секунды. Учитываются и другие приложения."
        )
        self.rate.configure(text="Файл Cloudflare   ·   " + _speed(self.speed))
        self.goal.configure(text="Ориентир по скорости   ·   " + recommended(self.speed))
        run = self.app.backup.run
        self.test.configure(
            text="Остановить замер" if run and run is self.observer else "Проверить воспроизведение"
        )
        reading = run.last_player if run and not run.stop.is_set() else None
        p = reading.playback if reading and monotonic() - reading.seen <= 6 else Playback()
        title = STATES.get(p.state, "Обновите расширение" if p.height else "Нет данных плеера")
        if p.height and p.width:
            title += f"   ·   {p.width} × {p.height}"
        self.player.configure(text=title)
        warning = (
            "   ·   Риск остановки"
            if p.state == "playing" and p.buffer_ms is not None and p.buffer_ms < 3000
            else ""
        )
        self.buffer.configure(text="Запас видео   ·   " + p.reserve() + warning)
        lost = (
            f"{p.dropped} из {p.frames} ({100 * (p.dropped or 0) / p.frames:.1f} %)"
            if p.frames
            else "Не измерено"
        )
        self.frames.configure(text="Пропущено кадров   ·   " + lost)
        self.stalls.configure(
            text=f"Остановок   ·   {p.waits}    /    Ожидание   ·   {p.waiting_ms / 1000:.1f} с"
            if p.state or p.height
            else "Остановки   ·   Не измерено"
        )
        self.timer = self.after(1000, self._poll)
