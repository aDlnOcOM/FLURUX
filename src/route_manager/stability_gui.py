"""An in-window stability checklist and a local, exportable incident timeline."""

import tkinter as tk
from pathlib import Path
from time import monotonic
from tkinter import filedialog, ttk
from typing import TYPE_CHECKING
from uuid import uuid4

from route_manager.accessibility import named
from route_manager.diagnostics import DEFAULT_UDP, Targets
from route_manager.flurux_policy import Policy
from route_manager.playback import LEVELS
from route_manager.private_files import private_directory
from route_manager.recovery import MODES
from route_manager.stability import (
    BROWSERS,
    CONTINUOUS,
    HUMAN,
    INTERVALS,
    NETWORKS,
    PLAYER,
    PRESETS,
    TASKS,
    Plan,
    Stability,
    clock,
    write_report,
)
from route_manager.stability_metrics import VideoSeries
from route_manager.stability_run import Monitor
from route_manager.theme import ACCENT, DANGER, EDGE, PANEL, TEXT, NeonFrame, text_navigation
from route_manager.tor_video import TorVideo

if TYPE_CHECKING:
    from route_manager.flurux_checks_gui import ServicePanel
    from route_manager.youtube_backup import BackupRun


TITLES = {
    "10": "10 мин · Базовый",
    "30": "30 мин · Видео и показ",
    "60": "60 мин · Восстановление",
    "custom": "Свой сценарий",
}
HINTS = {
    "udp": "Четыре запроса STUN за интервал. Ответы не подтверждают работу игры.",
    "game": "Отмечайте разрывы игровой сессии. После таймера подтвердите весь период.",
    "chat": "Проверьте игровой чат. После таймера подтвердите весь период.",
    "youtube": "Автоматическая проверка главной страницы YouTube по основному маршруту.",
    "discord": "Ответ сайта Discord не подтверждает звонок. Состояние голоса отметьте отдельно.",
    "video": "Начните воспроизведение в связанном профиле. Оставьте вкладку с роликом открытой.",
    "stable": "Выберите максимально доступное качество. Для оценки нужны 20 секунд без остановок.",
    "quality": "Измените качество в самом плеере. Учитывается фактическая смена размера кадра.",
    "seek": "Перемотайте ролик. Расширение измерит время до кадра после перемотки.",
    "listen": "Отметьте обрыв, если не слышно собеседника. После таймера подтвердите весь период.",
    "speak": "Спросите, слышит ли вас собеседник. После таймера подтвердите весь период.",
    "messages": "Отправьте сообщение в Discord и дождитесь ответа. Подтвердите обмен вручную.",
    "screen": "Покажите экран в Discord. Попросите собеседника подтвердить изображение.",
    "reconnect": "Отметьте начало, вручную перезайдите в тот же звонок и отметьте возврат связи.",
    "simulation": "Запустите условный сбой на 5 секунд. Это проверка таймера и записи восстановления без вмешательства в сеть.",
}


class StabilityPanel(ttk.Frame):
    """Keep a running checklist independent from the short diagnostic and A/B results."""

    def __init__(self, parent: "ServicePanel") -> None:
        super().__init__(parent)
        self.panel = parent
        self.app = parent.app
        self.monitor: Monitor | None = None
        self.run: Stability | None = None
        self.owned: BackupRun | None = None
        self.path: Path | None = None
        self.write_error = False
        self.last_save = 0.0
        self.last_draw = -1
        self.last_player = 0.0
        self.stopping: float | None = None
        self.hidden: list[tk.Widget] = []
        self.tor_only = False
        self.series = VideoSeries()
        self.comparing = False
        self.conditions: tuple[object, ...] = ()
        self.preference = ""
        self.last_circuit = -1
        self.initial_exit: object = None
        self.minutes = tk.StringVar(value="10")
        self.notice = tk.StringVar()
        self.caption = tk.StringVar()
        self.detail = tk.StringVar()
        self.flags = {key: tk.BooleanVar() for key in TASKS}
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        self.back = ttk.Button(header, text="← Назад", command=self.go_back)
        self.back.pack(side="left")
        self.heading = ttk.Label(header, text="Стабильность", style="Section.TLabel")
        self.heading.pack(side="left", padx=10)
        self.begin = ttk.Button(header, text="Начать", style="Primary.TButton", command=self.start)
        self.abort = ttk.Button(header, text="Остановить", command=self.cancel)
        self.export = ttk.Button(header, text="Сохранить…", command=self.save_as)
        self.view = ttk.Button(header, text="Отчёт", command=self.toggle_report)
        self.reset = ttk.Button(header, text="Новый тест", command=self.configure_plan)
        self.form = NeonFrame(self, surface=PANEL, cut=12)
        body = self.form.body
        body.columnconfigure(0, weight=1)
        options = ttk.Frame(body, style="Card.TFrame")
        options.grid(row=0, column=0, sticky="ew")
        options.columnconfigure(0, weight=2)
        options.columnconfigure(2, weight=1)
        self.preset = self._choice(options, 0, "Сценарий", tuple(TITLES.values()))
        self.duration = self._entry(options, 1, "Минуты", self.minutes, 6)
        self.interval = self._choice(
            options, 2, "Интервал проб", tuple(f"{n} с" for n in INTERVALS)
        )
        self.interval.current(1)
        self.preset.bind("<<ComboboxSelected>>", self._preset)
        params = ttk.Frame(body, style="Card.TFrame")
        params.grid(row=1, column=0, sticky="ew", pady=(5, 0))
        params.columnconfigure((0, 1, 2), weight=1, uniform="env")
        self.network = self._choice(params, 0, "Подключение", NETWORKS)
        self.browser = self._choice(params, 1, "Браузер", BROWSERS)
        self.build = tk.StringVar()
        self._entry(params, 2, "Версия браузера", self.build, 9)
        checks = ttk.Frame(body, style="Card.TFrame")
        checks.grid(row=2, column=0, sticky="ew", pady=8)
        checks.columnconfigure((0, 1, 2), weight=1, uniform="tasks")
        self.boxes = {}
        for i, (key, name) in enumerate(TASKS.items()):
            title = {
                "speak": "Меня слышат",
                "listen": "Слышу собеседника",
                "stable": "Макс. качество",
            }.get(key, name)
            btn = ttk.Checkbutton(
                checks,
                text=title,
                variable=self.flags[key],
                command=self.custom,
                style="Simple.TCheckbutton",
            )
            btn.grid(row=i // 3, column=i % 3, sticky="w", pady=1)
            self.boxes[key] = btn
        self.checks = checks
        self.extra = ttk.Frame(body, style="Card.TFrame")
        self.extra.grid(row=3, column=0, sticky="ew")
        self.extra.columnconfigure((0, 1), weight=1)
        self.target = self._choice(
            self.extra, 0, "Цель замера", ("Без цели", *(f"{n}p" for n in LEVELS))
        )
        self.server = tk.StringVar(value=DEFAULT_UDP)
        self.server_box = self._entry(self.extra, 1, "Сервер UDP · STUN", self.server, 24)
        self.tor_tools = ttk.Frame(body, style="Card.TFrame")
        self.tor_tools.columnconfigure(0, weight=1)
        self.compare = self._choice(
            self.tor_tools, 0, "Сравнение Conflux", ("Один замер", "Серия A/B и B/A")
        )
        self.compare.bind("<<ComboboxSelected>>", lambda _: self._explain())
        self.clear = ttk.Button(self.tor_tools, text="Сбросить серию", command=self._reset_series)
        self.clear.grid(row=1, column=1, sticky="w")
        self.series_label = ttk.Label(self.tor_tools, style="CardMuted.TLabel", wraplength=645)
        self.series_label.grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 2))
        self.instructions = ttk.Label(self.tor_tools, style="CardMuted.TLabel", wraplength=645)
        self.instructions.grid(row=3, column=0, columnspan=2, sticky="w")
        self.live = ttk.Frame(self)
        self.live.columnconfigure(0, weight=1)
        self.live.rowconfigure(2, weight=1)
        self.progress = named(
            ttk.Progressbar(self.live, style="Checks.Horizontal.TProgressbar"), "Время испытания"
        )
        self.progress.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        self.next_action = tk.StringVar()
        next_label = named(
            ttk.Label(
                self.live, textvariable=self.next_action, style="Meta.TLabel", wraplength=630
            ),
            "Следующий шаг",
        )
        next_label.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(0, 5))
        next_label.bind(
            "<Configure>", lambda e: next_label.configure(wraplength=max(175, e.width - 4))
        )
        self.table = named(
            ttk.Treeview(
                self.live,
                show="headings",
                selectmode="browse",
                height=3,
                columns=("task", "source", "status", "time"),
            ),
            "Задачи длительной проверки",
        )
        for key, label, width in (
            ("task", "Задача", 210),
            ("source", "Источник", 95),
            ("status", "Итог", 108),
            ("time", "Факт / план", 164),
        ):
            self.table.heading(key, text=label, anchor="w")
            self.table.column(key, width=width, minwidth=55)
        self.table.tag_configure("error", foreground=DANGER)
        self.table.tag_configure("ok", foreground=ACCENT)
        self.table.grid(row=2, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(self.live, command=self.table.yview)
        scroll.grid(row=2, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scroll.set)
        self.table.bind("<<TreeviewSelect>>", self._selected)
        actions = ttk.Frame(self.live)
        actions.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(6, 0))
        self.confirm = ttk.Button(actions, text="Подтвердить", command=self._confirm)
        self.table.bind("<Return>", lambda e: self.confirm.focus_set())
        self.confirm.pack(side="left")
        self.incident = ttk.Button(actions, text="Сбой", command=self._incident)
        self.incident.pack(side="left", padx=6)
        named(
            ttk.Label(
                actions, textvariable=self.detail, style="Muted.TLabel", width=1, wraplength=430
            ),
            "Действие и результат",
        ).pack(side="left", fill="x", expand=True)
        self.reader = ttk.Frame(self)
        tools = ttk.Frame(self.reader)
        tools.pack(fill="x", pady=(0, 5))
        self.snapshot = tk.StringVar()
        self.refresh = ttk.Button(tools, text="Обновить · F5", command=self._refresh_report)
        self.refresh.pack(side="left")
        self.copy = ttk.Button(tools, text="Копировать отчёт", command=self._copy_report)
        self.copy.pack(side="left", padx=6)
        named(
            ttk.Label(tools, textvariable=self.snapshot, width=1, style="Muted.TLabel"),
            "Время снимка и результат копирования",
        ).pack(side="left", fill="x", expand=True)
        self.report = named(
            tk.Text(
                self.reader,
                height=3,
                width=1,
                wrap="word",
                font=("Segoe UI", 10),
                bg=PANEL,
                fg=TEXT,
                highlightbackground=EDGE,
                highlightcolor=ACCENT,
                padx=8,
                pady=6,
                takefocus=True,
                state="disabled",
            ),
            "Длительная проверка. Подробный отчёт",
        )
        text_navigation(self.report)
        for control in (
            self.report,
            self.refresh,
            self.copy,
            self.view,
            self.export,
            self.abort,
            self.back,
        ):
            control.bind("<F5>", self._refresh_report)
        scroll = ttk.Scrollbar(self.reader, command=self.report.yview)
        scroll.pack(side="right", fill="y")
        self.report.configure(yscrollcommand=scroll.set)
        self.report.pack(fill="both", expand=True)
        named(
            ttk.Label(self, textvariable=self.caption, style="Meta.TLabel", width=1),
            "Время и результат",
        ).grid(row=2, column=0, sticky="ew", pady=(7, 3))
        note = named(
            ttk.Label(
                self, textvariable=self.notice, style="Muted.TLabel", width=1, wraplength=680
            ),
            "Состояние и сохранение отчёта",
        )
        note.grid(row=3, column=0, sticky="ew")
        note.bind("<Configure>", lambda e: note.configure(wraplength=max(175, e.width - 4)))

    @staticmethod
    def _choice(parent: ttk.Frame, col: int, title: str, values: tuple[str, ...]) -> ttk.Combobox:
        ttk.Label(parent, text=title, style="CardMuted.TLabel").grid(row=0, column=col, sticky="w")
        box = named(ttk.Combobox(parent, values=values, state="readonly", width=12), title)
        box.grid(row=1, column=col, sticky="ew", padx=(0, 8))
        box.current(0)
        return box

    @staticmethod
    def _entry(
        parent: ttk.Frame, col: int, title: str, value: tk.StringVar, width: int
    ) -> ttk.Entry:
        ttk.Label(parent, text=title, style="CardMuted.TLabel").grid(row=0, column=col, sticky="w")
        box = named(ttk.Entry(parent, textvariable=value, width=width), title)
        box.grid(row=1, column=col, sticky="ew", padx=(0, 8))
        return box

    def _preset(self, event: object = None) -> None:
        key = tuple(TITLES)[self.preset.current()]
        if key == "custom":
            self.custom()
            return
        self.minutes.set(key)
        self.duration.configure(state="readonly")
        for name, flag in self.flags.items():
            flag.set(name == "video" if self.tor_only else name in PRESETS[key])
        self._explain()

    def custom(self) -> None:
        """Keep the selected actions when the user customizes a preset."""
        self.preset.current(3)
        self.duration.configure(state="normal")
        self._explain()

    def _reset_series(self) -> None:
        if not self.monitor:
            self.series = VideoSeries()
            self._explain()

    def _explain(self) -> None:
        self.server_box.configure(state="normal" if self.flags["udp"].get() else "disabled")
        if self.compare.current() == 1:
            self.clear.grid()
            self.series_label.grid()
            self.instructions.configure(
                text="Используйте один ролик и одинаковые условия. Откройте видео заново после старта каждого замера. Проверьте маршрут вкладки отдельно."
            )
        else:
            self.clear.grid_remove()
            self.series_label.grid_remove()
            self.instructions.configure(
                text="После старта таймера откройте видео в связанном браузере. Проверьте маршрут вкладки отдельно."
            )
        self.series_label.configure(text=self.series.hint)
        self.clear.configure(state="normal" if self.series.results else "disabled")
        player = any(self.flags[k].get() for k in PLAYER)
        paired = self.app.backup.pair and self.app.backup.opening == "profile"
        self.notice.set(
            (
                "Откройте видео в связанном профиле браузера и оставьте вкладку открытой."
                if paired
                else "Для замеров видео свяжите расширение в разделе «Резерв YouTube → Привычный браузер». Иначе отчёт будет неполным."
            )
            if player
            else "Отметьте нужные действия. Длительность своего сценария от 1 до 240 минут."
        )
        if self.tor_only:
            self.caption.set("Только плеер и группа Tor · без запросов HTTPS и UDP")
            if not self._ready():
                self.notice.set("Для старта подключите TOR. Режим Conflux выберите до подключения.")
        else:
            self.caption.set("Звонок и игра проверяются вручную · Отчёт сохранится на компьютере")
            if self.flags["udp"].get():
                self.notice.set(
                    "STUN отправит 4 запроса за интервал на указанный сервер. Для теста нужен включённый голос в профиле."
                )

    def _ready(self) -> bool:
        if not self.tor_only:
            return self.panel.available()
        app = self.app
        return bool(
            app.session
            and not app.session.stop.is_set()
            and app.tor_ready
            and "tor" in app.pending
            and app.running_settings
            and app.running_settings.mode == "tor"
            and not app.admin
            and not app.closing
        )

    def open_tor(self) -> None:
        """Show player-only trials without direct site probes."""
        app = self.app
        if self.panel.busy or app.diagnostics.busy or app.closing or app.admin:
            return
        self.panel.cfg = app.running_settings
        app.simple.pack_forget()
        app.help.tabs.pack_forget()
        self.panel.pack(fill="both", expand=True)
        self.open(tor=True)

    def open(self, *, tor: bool = False) -> None:
        """Reuse the diagnostic workspace, keeping short-test results in memory."""
        if self.panel.busy or self.winfo_manager() or self.app.diagnostics.busy:
            return
        if self.tor_only != tor:
            self.run = None
            self.tor_only = tor
            self.preset.configure(
                values=("10 мин · Видео", "30 мин · Видео", "60 мин · Видео", "Свой сценарий")
                if tor
                else tuple(TITLES.values())
            )
            self.preset.current(0)
        self.heading.configure(text="Видео через TOR" if tor else "Стабильность")
        if tor:
            self.checks.grid_remove()
            self.tor_tools.grid(row=4, column=0, sticky="ew", pady=6)
            for control in self.extra.grid_slaves(column=1):
                control.grid_remove()
        else:
            self.checks.grid()
            self.tor_tools.grid_remove()
            for child in self.extra.winfo_children():
                child.grid()
        self.hidden = [
            widget for widget in self.panel.grid_slaves() if isinstance(widget, tk.Widget)
        ]
        for widget in self.hidden:
            widget.grid_remove()
        self.grid(row=0, column=0, rowspan=5, sticky="nsew")
        if self.run:
            self._page(self.live)
            self._draw()
        else:
            self._preset()
            self.configure_plan()

    def go_back(self) -> None:
        """Return from a live report before leaving the monitor."""
        if self.monitor and self.reader.winfo_manager():
            self.toggle_report()
            return
        self.leave()

    def leave(self) -> None:
        """Cancel safely on navigation and keep the last report accessible."""
        if self.monitor:
            self.cancel()
            self.poll()
        self.grid_remove()
        for widget in self.hidden:
            widget.grid()
        self.hidden = []
        if self.tor_only:
            self.panel.cfg = None
            self.panel.pack_forget()
            self.app._show_mode()
        else:
            self.panel.long_button.focus_set()

    def _page(self, page: tk.Misc) -> None:
        for view in (self.form, self.live, self.reader):
            if view is page:
                view.grid(row=1, column=0, sticky="nsew")
            else:
                view.grid_remove()
        for button in (self.begin, self.abort, self.export, self.view, self.reset):
            button.pack_forget()
        if page is self.form:
            self.begin.pack(side="right")
            self.preset.focus_set()
        else:
            (self.abort if self.monitor else self.reset).pack(side="right")
            self.export.pack(side="right", padx=5)
            self.view.configure(text="Задачи" if page is self.reader else "Отчёт")
            self.view.pack(side="right")
            (self.report if page is self.reader else self.table).focus_set()

    def configure_plan(self) -> None:
        """Prepare a fresh plan only after a preceding run is safely stopped."""
        if self.monitor:
            return
        self._page(self.form)
        self._explain()

    def start(self) -> None:
        """Capture the live profile and start no browser or tunnel without a selected task."""
        app = self.app
        cfg = self.panel.cfg
        if (
            self.monitor
            or app.diagnostics.busy
            or app.check_running
            or not self._ready()
            or cfg is not app.running_settings
            or cfg is None
        ):
            self.notice.set(
                "Подключите TOR и завершите другие проверки."
                if self.tor_only
                else "Дождитесь активного подключения Zapret-FLURUX и завершения других проверок."
            )
            return
        try:
            if (
                not self.minutes.get().isascii()
                or not self.minutes.get().isdecimal()
                or len(self.minutes.get()) > 3
            ):
                raise ValueError("Укажите от 1 до 240 минут.")
            plan = Plan(
                "custom" if self.tor_only else tuple(TITLES)[self.preset.current()],
                int(self.minutes.get()),
                ("video",) if self.tor_only else tuple(k for k, v in self.flags.items() if v.get()),
                INTERVALS[self.interval.current()],
                self.network.get(),
                self.browser.get(),
                self.build.get().strip(),
                (0, *LEVELS)[self.target.current()],
            )
            server = self.server.get().strip() if "udp" in plan.tasks else ""
            if "udp" in plan.tasks:
                if not Policy.read(cfg.flurux_options).voice:
                    raise ValueError("Для проверки STUN включите голос в профиле Zapret-FLURUX.")
                if not Targets.parse("example.org", "", server).udp_host:
                    raise ValueError("Укажите сервер STUN в виде имя:порт.")
            prefs = TorVideo.read(cfg.tor_video)
            self.comparing = self.tor_only and self.compare.current() == 1
            self.conditions = ()
            self.preference = prefs.conflux
            if self.comparing:
                if not plan.target or plan.minutes not in (10, 30, 60):
                    raise ValueError("Выберите цель замера и длительность 10, 30 или 60 минут.")
                if not app.backup.pair or app.backup.opening != "profile":
                    raise ValueError("Для серии свяжите расширение с профилем браузера.")
                if app.backup.run and app.backup.run.windows:
                    raise ValueError("Закройте резерв YouTube перед сравнением.")
                self.conditions = (
                    plan,
                    cfg.exit_country,
                    cfg.transport,
                    prefs.priority,
                    prefs.profile,
                    prefs.maximum,
                    prefs.adaptive,
                    prefs.stable,
                    prefs.allow_change,
                    app.backup.quality,
                    app.video.adaptive,
                    app.video.maximum,
                    app.session.scope if app.session else None,
                )
                self.series.check(self.preference, self.conditions)
        except ValueError as error:
            self.notice.set(str(error))
            return
        backup = app.backup
        self.run = Stability(
            plan,
            backup_off=backup.mode == "off",
            protect=app.recovery_mode.get() == MODES["protect"],
        )
        if self.tor_only:
            self.run.paths = prefs.paths_label
            self.run.monitor_paths = prefs.conflux != "0"
            self.initial_exit = (
                app.session.exits.current if app.session and app.session.exits else None
            )
            if self.comparing:
                self.run.series_note = self.series.summary()
        self.last_circuit = -1
        self.monitor = Monitor(plan, cfg, self.run, monotonic(), server=server)
        self.last_player = self.last_save = 0
        self.last_draw = -1
        self.stopping = None
        app.diagnostics.cancel.clear()
        app.diagnostics.busy = app.diagnostics.uses_active = app.advanced.diagnosing = True
        app.diagnostics.active_advanced = False
        self.path = None
        self.write_error = False
        self.table.delete(*self.table.get_children())
        for key in plan.tasks:
            self.table.insert("", "end", iid=key, values=self.run.row(key))
        first = next((k for k in plan.tasks if k in HUMAN), plan.tasks[0])
        self.table.selection_set(first)
        self.table.focus(first)
        self.progress.configure(maximum=plan.seconds, value=0)
        if any(k in plan.tasks for k in PLAYER) and backup.opening == "profile" and not backup.run:
            self.owned = backup.observe_player()
        self._page(self.live)
        app._refresh_controls()
        self._save()
        self.poll()

    def _save(self) -> None:
        if not self.run:
            return
        try:
            if not self.path:
                folder = private_directory(self.app.data / "stability")
                self.path = folder / f"{self.run.started:%Y%m%d-%H%M%S}-{uuid4().hex[:8]}.txt"
            write_report(self.path, self.run.report())
            self.write_error = False
        except OSError:
            self.write_error = True
        self.last_save = self.run.elapsed

    def save_as(self) -> None:
        """Export the visible snapshot, or the latest state from the task list."""
        if not self.run:
            return
        visible = bool(self.reader.winfo_manager())
        content = self.report.get("1.0", "end-1c") if visible else self.run.report()
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Сохранить отчёт",
            defaultextension=".txt",
            filetypes=[("Текст", "*.txt")],
            initialfile=f"FLURUX-{self.run.started:%Y%m%d-%H%M%S}.txt",
        )
        if path:
            try:
                if self.path and Path(path).resolve() == self.path.resolve():
                    self._save()
                    self._draw()
                    return
                write_report(Path(path), content)
                if visible:
                    self.snapshot.set("Копия сохранена")
            except OSError:
                self.notice.set("Не удалось сохранить файл. Выберите другую папку.")

    def toggle_report(self) -> None:
        """Show a fresh copy without resetting or resuming the test."""
        if not self.run:
            return
        if self.reader.winfo_manager():
            self._page(self.live)
            self._draw()
        else:
            self._page(self.reader)
            self._render_report()
            self._draw()

    def _refresh_report(self, event: object = None) -> str:
        if self.reader.winfo_manager() and self.monitor:
            self._render_report(preserve=True)
        return "break"

    def _copy_report(self) -> None:
        try:
            self.app._copy(self.report.get("1.0", "end-1c"))
            self.snapshot.set("Отчёт скопирован")
        except tk.TclError:
            self.snapshot.set("Буфер обмена недоступен")

    def _render_report(self, *, preserve: bool = False) -> None:
        if self.run:
            first = self.report.index("@0,0") if preserve else "1.0"
            follow = preserve and self.report.yview()[0] > 0 and self.report.yview()[1] >= 1
            self.report.configure(state="normal")
            self.report.delete("1.0", "end")
            self.report.insert("1.0", self.run.report())
            self.report.configure(state="disabled")
            self.report.yview("end" if follow else first)
            self.refresh.configure(state="normal" if self.monitor else "disabled")
            self.snapshot.set(f"Снимок · {clock(self.run.elapsed)} от начала")

    def _selected(self, event: object = None) -> None:
        selection = self.table.selection()
        if not selection or not self.run:
            return
        key = selection[0]
        current = self.run.tasks[key]
        self.detail.set(
            HINTS[key] if not self.run.ended and current.note == "Нет данных" else current.note
        )
        active = not self.run.ended and self.stopping is None
        confirm = (
            key in HUMAN
            and not current.done
            and current.outage is None
            and (active or (self.run.ended and not self.run.cancelled and key in CONTINUOUS))
        )
        label = "Подтвердить"
        if key == "simulation":
            label = "Имитировать"
            confirm = active and self.run.sim_start is None and not current.done
        elif key == "reconnect":
            label = "Я вернулся" if self.run.rejoin is not None else "Начать возврат"
        elif key in CONTINUOUS and self.run.ended:
            label = "Весь период"
        self.confirm.configure(text=label, state="normal" if confirm else "disabled")
        self.incident.configure(
            text="Восстановлено" if current.outage is not None else "Сбой",
            state="normal" if active and key in HUMAN else "disabled",
        )

    def _confirm(self) -> None:
        self._record("simulate" if self.table.selection() == ("simulation",) else "confirm")

    def _incident(self) -> None:
        if self.run and self.table.selection():
            key = self.table.selection()[0]
            self._record("restore" if self.run.tasks[key].outage is not None else "fail")

    def _record(self, action: str) -> None:
        if self.run and self.table.selection() and self.stopping is None:
            self.poll()
            if self.stopping is not None:
                return
            self.run.manual(self.table.selection()[0], action)
            self._save()
            self._draw()

    def cancel(self) -> None:
        """Request cancellation without touching a borrowed player, browser or connection."""
        if self.monitor and self.stopping is None:
            self.stopping = max(0.0, monotonic() - self.monitor.start)
            self.monitor.stop.set()
            self.abort.configure(state="disabled")
            self.notice.set("Завершаем запросы и сохраняем частичный отчёт…")

    def poll(self) -> None:
        """Process only fresh playback samples. Keep automatic work off the Tk thread."""
        job = self.monitor
        run = self.run
        if not job or not run:
            return
        app = self.app
        if (
            app.closing
            or app.diagnostics.cancel.is_set()
            or app.running_settings is not job.cfg
            or not app.session
            or app.session.stop.is_set()
            or (not self.tor_only and app.session.zapret_finished.is_set())
            or (self.tor_only and "tor" not in app.pending)
        ):
            self.cancel()
        now = monotonic()
        at = now - job.start if self.stopping is None else self.stopping
        run.tick(at)
        backup = app.backup.run
        active = bool(backup and backup.windows)
        ready = self._ready()
        if self.tor_only and app.session and self.stopping is None and self.last_circuit != int(at):
            self.last_circuit = int(at)
            if app.session.exits and app.session.exits.current != self.initial_exit:
                run.route_changed = True
            if ready and app.session.channels and self.preference != "0":
                run.circuits.add(app.session.channels.snapshot())
        if self.stopping is None:
            run.engine(ready)
            run.route(active)
        if backup and self.stopping is None:
            player = backup.last_player
            if player and player.seen > self.last_player and player.seen >= job.start:
                self.last_player = player.seen
                run.player(
                    player.seen - job.start, player.playback, backup=player.state == "active"
                )
        if job.poll(at, ready=ready):
            run.finish(at, cancelled=self.stopping is not None)
            self.monitor = None
            self.initial_exit = None
            if self.comparing:
                result = run.video_result()
                prefix = ""
                if result is None:
                    prefix = (
                        "Замер не включён в серию. Проверьте полноту наблюдения, поток и маршрут.\n"
                    )
                else:
                    self.series.add(self.preference, self.conditions, result)
                run.series_note = prefix + self.series.summary()
            self.conditions = ()
            if self.owned:
                self.owned.stop.set()
                self.owned = None
            app.diagnostics.busy = app.diagnostics.uses_active = app.advanced.diagnosing = False
            self._save()
            self.abort.configure(state="normal")
            if self.winfo_manager():
                if self.reader.winfo_manager():
                    self._page(self.reader)
                    self._render_report(preserve=True)
                else:
                    self._page(self.live)
            app._refresh_controls()
            self._draw()
            return
        if at - self.last_save >= 30:
            self._save()
        if int(at) != self.last_draw:
            self.last_draw = int(at)
            self._draw()

    def _draw(self) -> None:
        run = self.run
        if not run:
            return
        self.progress.configure(value=run.elapsed)
        self.next_action.set("Следующий шаг · " + run.next_step(run.findings()))
        self.caption.set(f"{run.verdict}  ·  {clock(run.elapsed)} / {clock(run.plan.seconds)}")
        for key, entry in run.tasks.items():
            tag = "error" if entry.failures else "ok" if run.complete(key) else ""
            self.table.item(key, values=run.row(key), tags=(tag,))
        self._selected()
        if self.stopping is not None and not run.ended:
            note = "Завершаем запросы и сохраняем частичный отчёт…"
        elif self.write_error:
            note = "Автосохранение недоступно. Сохраните отчёт вручную."
        elif not run.ended and self.tor_only:
            note = (
                "Откройте ролик в связанном профиле браузера. Ожидаем данные плеера."
                if not run.video.last
                else "Оставьте видео открытым. Нажмите «Отчёт» для просмотра замеров."
            )
        elif not run.ended and not run.engine_ready:
            note = "Основной профиль не готов. До восстановления подключения запросы к сайтам приостановлены."
        elif (
            run.ended
            and not run.cancelled
            and any(
                k in run.tasks and not run.complete(k) and run.tasks[k].outage is None
                for k in CONTINUOUS
            )
        ):
            note = "Для звонка, игры и чата выберите каждую проверенную задачу и нажмите «Весь период»."
        elif run.ended:
            note = (
                self.series.hint
                if self.comparing
                else "Отчёт сохранён в папке stability текущего профиля. Для копии нажмите «Сохранить…»."
            )
        elif self.reader.winfo_manager():
            note = "Тест продолжается. F5 обновит отчёт. Копирование и сохранение используют показанный снимок."
        else:
            note = "Выберите строку для действий. Отмечайте сбои сразу. Запись сохраняется каждые 30 с."
        self.notice.set(note)
