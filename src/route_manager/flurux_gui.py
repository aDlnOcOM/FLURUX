"""Dedicated Windows controls for the pinned Zapret-FLURUX engine."""

import tkinter as tk
from collections.abc import Callable
from dataclasses import replace
from functools import partial
from pathlib import Path
from time import localtime, strftime
from tkinter import filedialog, ttk
from typing import TYPE_CHECKING

from route_manager import flowseal_install as packages
from route_manager.accessibility import named
from route_manager.config import Settings, parse_domains, port_list
from route_manager.engine_metrics import EngineReading
from route_manager.flurux_archive import read_report, save_report
from route_manager.flurux_memory import FILENAME, LIFETIME, SavedChoice, SelectionMemory
from route_manager.flurux_policy import (
    CHOICES,
    INTERVALS,
    LABEL,
    METHODS,
    PRESETS,
    VOICE_PORTS,
    WORKERS,
    Policy,
    method_label,
)
from route_manager.flurux_review import PRIORITIES, SelectionReport
from route_manager.flurux_service_report import ReviewScope, ServiceRun
from route_manager.flurux_tasks import SITES, VIDEO, VOICE, TaskProfile, defaults, task_lines
from route_manager.recovery import MODES as RECOVERY_MODES
from route_manager.theme import HERO, NeonFrame
from route_manager.zapret_presets import FAMILIES

YOUTUBE_METHODS = {"": "Как основной", **METHODS}

if TYPE_CHECKING:
    from route_manager.zapret_gui import ZapretPanel


class EnginePanel(ttk.Frame):
    """Display the latest phase measurements without polling the engine or writing files."""

    def __init__(self, parent: ttk.Notebook, copy: Callable[[str], None]) -> None:
        super().__init__(parent, padding=(5, 6))
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        self.reports: list[str] = []
        bar = ttk.Frame(self)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        ttk.Label(bar, text="WINWS2  /  РЕСУРСЫ", style="Kicker.TLabel").pack(side="left")
        self.copy = ttk.Button(
            bar, text="Копировать", state="disabled", command=lambda: copy("\n".join(self.reports))
        )
        self.copy.pack(side="right")
        cols = ("Метод", "Этап", "Время, с", "CPU, мс", "Пик, МиБ")
        self.table = named(
            ttk.Treeview(self, columns=cols, show="headings", selectmode="browse", height=4),
            "Нагрузка движка Zapret-FLURUX",
        )
        for col, width in zip(cols, (105, 60, 69, 71, 74), strict=True):
            self.table.column(col, width=width, minwidth=50)
            self.table.heading(col, text=col, anchor="w")
        self.table.grid(row=1, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(self, orient="vertical", command=self.table.yview)
        scroll.grid(row=1, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scroll.set)
        self.detail = tk.StringVar()
        label = named(
            ttk.Label(self, textvariable=self.detail, style="Muted.TLabel", wraplength=380),
            "Показатели процесса",
        )
        label.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(6, 2))
        label.bind("<Configure>", lambda e: label.configure(wraplength=max(120, e.width - 5)))
        self.table.bind("<<TreeviewSelect>>", self._selected)
        self.reset()

    def reset(self) -> None:
        """Clear the preceding session, including any partial data."""
        self.table.delete(*self.table.get_children())
        self.reports.clear()
        self.copy.state(["disabled"])
        self.detail.set(
            "Запустите Zapret-FLURUX. Пуск включает проверку базы и ожидание готовности. Показатели работы появятся после остановки или смены метода."
        )

    def record(self, sample: EngineReading) -> None:
        """Append one phase, bounding both the widget and its clipboard history."""
        if len(self.reports) == 32:
            self.table.delete(self.table.get_children()[0])
            self.reports.pop(0)
        self.reports.append(sample.summary())
        item = self.table.insert(
            "",
            "end",
            values=(
                "Раздельно" if sample.method.startswith("YouTube · ") else sample.method,
                sample.phase,
                f"{sample.elapsed_ms / 1000:.2f}",
                f"{sample.cpu_ms:.1f}",
                f"{sample.peak_kib / 1024:.1f}",
            ),
        )
        self.table.selection_set(item)
        self.table.see(item)
        self.copy.state(["!disabled"])
        self._selected()

    def _selected(self, event: object = None) -> None:
        selection = self.table.selection()
        if selection:
            self.detail.set(self.reports[self.table.index(selection[0])])


class TaskEditor(ttk.Frame):
    """Collect only fixed choices for the displayed local attempt."""

    def __init__(self, parent: "HistoryPanel") -> None:
        super().__init__(parent)
        self.sites = {name: tk.BooleanVar(self) for name in SITES}
        sites = ttk.Frame(self)
        sites.pack(fill="x")
        ttk.Label(sites, text="Сайты").pack(side="left")
        for name, value in self.sites.items():
            ttk.Checkbutton(sites, text=name, variable=value, command=parent.edit_tasks).pack(
                side="left", padx=(8, 0)
            )
        ttk.Button(sites, text="Сбросить оценки", command=parent.reset_tasks).pack(side="right")
        feedback = ttk.Frame(self)
        feedback.pack(fill="x", pady=(4, 0))

        def choice(label: str, values: tuple[str, ...]) -> ttk.Combobox:
            ttk.Label(feedback, text=label).pack(side="left", padx=(0, 5))
            field = named(
                ttk.Combobox(feedback, values=values, state="readonly", width=17),
                label + " · оценка пользователя за выбранную попытку",
            )
            field.pack(side="left", padx=(0, 8))
            field.bind("<<ComboboxSelected>>", parent.edit_tasks)
            return field

        self.video = choice("Видео", VIDEO)
        self.voice = choice("Звонок", VOICE)

    def display(self, report: SelectionReport) -> None:
        """Never carry an observation across attempts."""
        profile = report.profile or defaults(report)
        for name, value in self.sites.items():
            value.set(name in profile.sites)
        self.video.set(profile.video)
        self.voice.set(profile.voice)

    def snapshot(self) -> TaskProfile:
        """Capture the latest explicit edit, separately from measurement timestamps."""
        return TaskProfile(
            tuple(name for name, value in self.sites.items() if value.get()),
            self.video.get(),
            self.voice.get(),
            strftime("%Y-%m-%d %H:%M:%S"),
        )


class HistoryPanel(ttk.Frame):
    """Keep session attempts, an external preview and reusable network choices separate."""

    def __init__(self, parent: ttk.Notebook, panel: "FluruxPanel") -> None:
        super().__init__(parent, padding=(6, 7))
        self.panel = panel
        self.report: SelectionReport | None = None
        self.recent: list[SelectionReport] = []
        self.active_scope: ReviewScope | None = None
        self.preview: SelectionReport | None = None
        self.local_priority = PRIORITIES[0]
        self.records: list[SavedChoice] = []
        self.memory = SelectionMemory(panel.app.data, panel.panel.notice.set)
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)
        files = ttk.Frame(self)
        files.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        self.attempts = named(
            ttk.Combobox(files, width=17, state="disabled"), "Попытки за этот запуск FLURUX"
        )
        self.attempts.pack(side="left", expand=True, fill="x")
        self.attempts.bind("<<ComboboxSelected>>", self._select)
        self.open_file = ttk.Button(files, text="Открыть JSON…", command=self._open_file)
        self.open_file.pack(side="left", padx=(5, 0))
        self.save_file = ttk.Button(files, text="Сохранить JSON…", command=self._save_file)
        self.save_file.pack(side="left", padx=(5, 0))
        self.tasks = ttk.Button(
            files, text="Задачи", command=partial(self._toggle_section, "tasks")
        )
        self.tasks.pack(side="left", padx=(5, 0))
        bar = ttk.Frame(self)
        bar.grid(row=1, column=0, sticky="ew", pady=(0, 6))
        ttk.Label(bar, text="Приоритет").pack(side="left", padx=(0, 6))
        self.priority = named(
            ttk.Combobox(bar, values=PRIORITIES, state="readonly", width=12),
            "Приоритет сравнения без смены маршрута",
        )
        self.priority.current(0)
        self.priority.pack(side="left")
        self.priority.bind("<<ComboboxSelected>>", self._render)
        self.copy = ttk.Button(bar, text="Копировать", command=self._copy)
        self.copy.pack(side="right")
        self.section = ""
        self.measures = ttk.Button(
            bar, text="Замеры", command=partial(self._toggle_section, "services")
        )
        self.measures.pack(side="right", padx=(5, 5))
        self.steps = ttk.Button(
            bar, text="Этапы", command=partial(self._toggle_section, "timeline")
        )
        self.steps.pack(side="right", padx=(5, 0))
        self.task_editor = TaskEditor(self)
        body = ttk.Frame(self)
        body.grid(row=3, column=0, sticky="nsew")
        self.text = named(panel.app._text(body, 7, expand=True), "Итог подбора HTTPS")
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.text.yview)
        scroll.pack(side="right", fill="y", before=self.text)
        self.text.configure(yscrollcommand=scroll.set)
        self.expiry = ttk.Label(self, text="Сохранённые методы · 24 часа", style="Muted.TLabel")
        self.expiry.grid(row=4, column=0, sticky="w", pady=(6, 3))
        actions = ttk.Frame(self)
        actions.grid(row=5, column=0, sticky="ew")
        self.drop = ttk.Button(actions, text="Забыть сеть", command=self._forget, state="disabled")
        self.drop.pack(side="right", padx=(5, 0))
        self.saved = named(
            ttk.Combobox(actions, state="readonly", width=12), "Сеть и время подтверждения метода"
        )
        self.saved.pack(side="left", fill="x", expand=True)
        self.saved.bind("<<ComboboxSelected>>", self._controls)
        parent.bind("<<NotebookTabChanged>>", self.refresh, add="+")
        self._update_list()

    def _toggle_section(self, section: str) -> None:
        self.section = "" if self.section == section else section
        self._render()

    def _local_index(self) -> int | None:
        return next((i for i, item in enumerate(self.recent) if item is self.report), None)

    def _can_edit_tasks(self) -> bool:
        return bool(
            self.section == "tasks"
            and self.report
            and not self.preview
            and self.report.selected
            and self.report.result != "Прежний метод без подтверждения"
            and self._local_index() is not None
        )

    def edit_tasks(self, event: object = None) -> None:
        """Change only the selected snapshot, never the connection or its policy."""
        if self._can_edit_tasks():
            self._set_tasks(self.task_editor.snapshot())

    def reset_tasks(self) -> None:
        """Remove the profile without removing any measurements."""
        if self._can_edit_tasks():
            self._set_tasks(None)

    def _set_tasks(self, profile: TaskProfile | None) -> None:
        index = self._local_index()
        if index is None or not self.report:
            return
        self.report = self.recent[index] = replace(self.report, profile=profile)
        self._update_list()

    def _render(self, event: object = None) -> None:
        admin = self.panel.app.admin
        self.attempts.configure(
            state="readonly" if self.recent and not self.preview else "disabled"
        )
        self.open_file.configure(
            text="Закрыть файл" if self.preview else "Открыть JSON…",
            state="disabled" if admin else "normal",
        )
        self.save_file.configure(
            state="normal" if self.report and not self.preview and not admin else "disabled"
        )
        self.copy.configure(state="normal" if self.report else "disabled")
        if (
            not self.report
            or (self.section == "services" and not self.report.services)
            or (self.section == "timeline" and not self.report.timeline)
        ):
            self.section = ""
        self.tasks.configure(
            text="Весь итог" if self.section == "tasks" else "Задачи",
            state="normal" if self.report else "disabled",
        )
        if self._can_edit_tasks() and self.report:
            self.task_editor.display(self.report)
            self.task_editor.grid(row=2, column=0, sticky="ew", pady=(0, 6))
        else:
            self.task_editor.grid_remove()
        self.measures.configure(
            text="Весь итог" if self.section == "services" else "Замеры",
            state="normal" if self.report and self.report.services else "disabled",
        )
        self.steps.configure(
            text="Весь итог" if self.section == "timeline" else "Этапы",
            state="normal" if self.report and self.report.timeline else "disabled",
        )
        self.priority.configure(
            state="readonly" if self.report and not self.section else "disabled"
        )
        if self.section:
            self.save_file.configure(state="disabled")
        content = (
            self._summary()
            if self.report
            else (
                "После автоподбора здесь появятся результаты HTTPS. "
                "Выберите приоритет, чтобы сравнить методы по тем же замерам без переподключения."
            )
        )
        self.text.configure(state="normal")
        self.text.replace("1.0", "end", content)
        self.text.yview_moveto(0)
        self.text.configure(state="disabled")

    def _summary(self) -> str:
        if not self.report:
            return ""
        prefix = "Из файла · данные не проверялись на этом устройстве.\n" if self.preview else ""
        if self.section == "tasks":
            lines = task_lines(self.report)
            if self._can_edit_tasks():
                lines.append("Оценка действует только для этой попытки.")
                if not self.panel.app.admin:
                    lines.append("Чтобы сохранить отчёт, нажмите «Весь итог» и «Сохранить JSON…».")
            elif not self.preview:
                lines.append("Нет подтверждённого маршрута для оценки видео и звонка.")
            return prefix + "\n".join(lines)
        if self.section == "timeline" and self.report.timeline:
            timeline = self.report.timeline
            engine = self.report.engine or ()
            lines = [timeline.heading(), *timeline.cost_lines(engine)]
            if deviation := timeline.first_deviation():
                lines.append(deviation)
            if self.report.history:
                lines.append(self.report.history.summary())
            return prefix + "\n".join([*lines, *timeline.lines(engine), self.report.result])
        if self.section == "services" and self.report.services:
            return prefix + "\n".join(
                [self.report.services.summary(), *self.report.services.lines()]
            )
        return prefix + self.report.text(self.priority.get())

    def _copy(self) -> None:
        if self.report:
            self.panel.app._copy(self._summary())

    def _select(self, event: object = None) -> None:
        index = self.attempts.current()
        if not self.preview and 0 <= index < len(self.recent):
            self.report = self.recent[index]
            self.section = ""
            self._render()

    def _save_file(self) -> None:
        if self.panel.app.admin or self.preview or self.section or not self.report:
            return
        report, priority = self.report, self.priority.get()
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Сохранить показанную попытку",
            initialfile="FLURUX-HTTPS-" + report.timestamp.replace(":", "-") + ".json",
            defaultextension=".json",
            filetypes=[("Отчёт FLURUX", "*.json")],
        )
        if target:
            try:
                save_report(Path(target), report, priority)
            except (OSError, ValueError):
                self.panel.panel.notice.set(
                    "Не удалось сохранить JSON. Проверьте папку и имя файла."
                )
            else:
                self.panel.panel.notice.set("Обезличенный отчёт сохранён.")

    def _open_file(self) -> None:
        if self.panel.app.admin:
            return
        if self.preview:
            self.preview = None
            self.priority.set(self.local_priority)
            self.report = self.recent[0] if self.recent else None
            self.panel.panel.notice.set("Показаны результаты текущего запуска.")
        else:
            target = filedialog.askopenfilename(
                parent=self,
                title="Открыть попытку для сравнения без подключения",
                filetypes=[("Отчёт FLURUX", "*.json")],
            )
            if not target:
                return
            try:
                self.preview, priority = read_report(Path(target))
            except (OSError, ValueError):
                self.panel.panel.notice.set(
                    "Не удалось открыть отчёт. Нужен JSON этой версии до 64 КБ."
                )
                return
            self.local_priority = self.priority.get()
            self.priority.set(priority)
            self.report = self.preview
            self.panel.panel.notice.set("Просмотр файла. Подключение и настройки не изменены.")
        self.section = ""
        self._update_list()
        self._controls()

    def _update_list(self) -> None:
        options = [
            f"{i}. {record.timestamp[11:]} · {record.result}"
            + (" · Диагностика" if record.services else "")
            + (" · Задачи" if record.profile else "")
            for i, record in enumerate(self.recent, 1)
        ]
        self.attempts.configure(values=options)
        if self.preview:
            self.attempts.set("Отчёт из файла")
        elif (index := self._local_index()) is not None:
            self.attempts.current(index)
        else:
            self.attempts.set("Выберите попытку" if options else "Нет попыток")
        self._render()

    def clear_reports(self) -> None:
        """Clear session summaries without touching saved methods or exported files."""
        self.recent.clear()
        self.active_scope = None
        self.preview = self.report = None
        self.priority.current(0)
        self._update_list()
        self._controls()

    def show_report(self, report: SelectionReport | None, scope: ReviewScope | None = None) -> None:
        """New measurements cannot replace an open file or erase previous attempts."""
        self.active_scope = scope if report and report.selected else None
        if report:
            self.recent.insert(0, report)
            del self.recent[8:]
        # Do not reassign an in-progress rating to a background recovery.
        pinned = self.section == "tasks" and self._local_index() is not None
        if not self.preview and not pinned:
            self.section = ""
            self.report = report
        self._update_list()
        self.refresh()

    def attach_services(self, scope: ReviewScope, services: ServiceRun) -> bool:
        """Update only the latest local attempt, preserving a file or older selection."""
        if scope is not self.active_scope or not self.recent:
            return False
        previous = self.recent[0]
        self.recent[0] = replace(previous, services=services)
        if self.report is previous and self.preview is None:
            self.report = self.recent[0]
        self._update_list()
        return True

    def refresh(self, event: object = None) -> None:
        """Read protected choices only on opening the page or when the result changes."""
        selected = self.panel.pages.select()  # type: ignore[no-untyped-call]
        if str(selected) != str(self) or self.panel.app.admin:
            return
        current = self.saved.current()
        previous = self.records[current] if 0 <= current < len(self.records) else None
        initial = not self.records
        self.records = self.memory.entries()
        groups: dict[str, int] = {}
        options = []
        for index, record in enumerate(self.records, 1):
            group = groups.setdefault(record.network or record.key, len(groups) + 1)
            label = f"Сеть {group}" if record.network else "Прежняя запись"
            stamp = strftime("%d.%m %H:%M", localtime(record.time))
            options.append(f"{index}. {label} · {stamp} · {method_label(record.method)}")
        self.saved.configure(values=options, state="readonly" if options else "disabled")
        if not options:
            self.saved.set("Нет сохранённых методов")
        elif previous and previous in self.records:
            self.saved.current(self.records.index(previous))
        elif initial:
            self.saved.current(0)
        else:
            self.saved.set("Выберите запись")
        self._controls()

    def _controls(self, event: object = None) -> None:
        index = self.saved.current()
        valid = 0 <= index < len(self.records)
        title = "Сохранённые методы · 24 часа"
        if valid:
            until = strftime("%d.%m %H:%M:%S", localtime(self.records[index].time + LIFETIME))
            title = f"Сохранённые методы · локальная запись до {until}"
        elif self.records:
            title = "Список обновлён. Выберите запись."
        self.expiry.configure(text=title)
        locked = self.preview is not None or self.panel.forget_button.instate(["disabled"])
        self.drop.configure(
            state="normal" if valid and not locked else "disabled",
            text="Забыть запись" if valid and not self.records[index].network else "Забыть сеть",
        )

    def _forget(self) -> None:
        index = self.saved.current()
        if (
            self.preview
            or self.panel.forget_button.instate(["disabled"])
            or not 0 <= index < len(self.records)
        ):
            return
        if self.memory.forget(self.records[index].key, whole_network=True, shown=self.records):
            self.panel.app.backup.feedback.clear()
            self.panel.panel.notice.set("Выбранные методы удалены из памяти.")
        self.refresh()
        self.panel.controls()


class FluruxPanel(ttk.Frame):
    """Keep editing independent from the running connection."""

    def __init__(self, parent: ttk.Frame, panel: "ZapretPanel", saved: Settings) -> None:
        super().__init__(parent, padding=6)
        self.panel = panel
        self.app = panel.app
        try:
            p = Policy.read(saved.flurux_options)
        except ValueError as exc:
            panel.notice.set(str(exc))
            p = Policy()
        self.method = tk.StringVar(value=CHOICES[p.method])
        self.youtube_method = tk.StringVar(value=YOUTUBE_METHODS[p.youtube_method])
        self.youtube = tk.BooleanVar(value=p.youtube)
        self.discord = tk.BooleanVar(value=p.discord)
        self.voice = tk.BooleanVar(value=p.voice)
        self.quic = tk.BooleanVar(value=p.quic)
        self.custom = tk.BooleanVar(value=p.custom)
        self.watch = tk.BooleanVar(value=p.watch)
        self.remember = tk.BooleanVar(value=p.remember)
        self.target = tk.StringVar(value=p.target)
        self.interval = tk.StringVar(value=p.interval)
        self.include_services = tk.BooleanVar(value=p.include_services)
        self.workers = tk.StringVar(value=WORKERS[p.workers])
        self.tcp = tk.StringVar(value=p.tcp)
        self.udp = tk.StringVar(value=p.udp)
        self.tcp_limit = tk.StringVar(value=p.tcp_limit)
        self.udp_limit = tk.StringVar(value=p.udp_limit)
        self.driver = tk.StringVar()
        self.lua = tk.StringVar()
        self.health = tk.StringVar()
        self.base_status = tk.StringVar()
        self.columnconfigure(0, weight=3, uniform="panel")
        self.columnconfigure(1, weight=2, uniform="panel")
        self.rowconfigure(1, weight=1)
        top = ttk.Frame(self)
        top.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 9))
        ttk.Label(top, text=LABEL, style="Section.TLabel").pack(side="left")
        ttk.Label(top, textvariable=panel.session_state, style="Meta.TLabel").pack(
            side="left", padx=14
        )
        self.base = panel.base_menu(top)
        self.base.pack(side="right")
        ttk.Label(top, textvariable=self.base_status, style="Muted.TLabel").pack(
            side="right", padx=8
        )
        self.pages = named(ttk.Notebook(self), "Параметры Zapret-FLURUX")
        self.pages.grid(row=1, column=0, sticky="nsew", padx=(0, 10))
        rules, limits, health = (ttk.Frame(self.pages, padding=(6, 7)) for _ in range(3))
        for page, title in ((rules, "Правила"), (limits, "Порты и лимиты"), (health, "Автоподбор")):
            self.pages.add(page, text=title)
            page.columnconfigure(1, weight=1)
        self.engine = EnginePanel(self.pages, lambda text: self.app._copy(text))
        self.pages.add(self.engine, text="Нагрузка")
        self.history = HistoryPanel(self.pages, self)
        self.pages.add(self.history, text="Итог")

        def field(
            page: ttk.Frame, row: int, label: str, var: tk.StringVar, choices: tuple[str, ...] = ()
        ) -> ttk.Entry:
            ttk.Label(page, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8), pady=5)
            w = (
                ttk.Combobox(page, textvariable=var, values=choices, state="readonly", width=14)
                if choices
                else ttk.Entry(page, textvariable=var, width=14)
            )
            named(w, label).grid(row=row, column=1, sticky="ew", pady=5)
            return w

        def note(page: ttk.Frame, row: int, text: str) -> None:
            widget = ttk.Label(
                page, text=text, style="Muted.TLabel", wraplength=380, justify="left"
            )
            widget.grid(row=row, column=0, columnspan=2, sticky="ew", pady=6)
            widget.bind("<Configure>", lambda e: widget.configure(wraplength=max(120, e.width - 5)))

        preset = ttk.Frame(rules)
        preset.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 6))
        for name in PRESETS:
            ttk.Button(preset, text=name, command=partial(self.preset, name)).pack(
                side="left", padx=(0, 4)
            )
        self.method_box = field(rules, 1, "Основной TLS", self.method, tuple(CHOICES.values()))
        self.youtube_method_box = field(
            rules, 2, "TLS для YouTube", self.youtube_method, tuple(YOUTUBE_METHODS.values())
        )
        for i, (name, switch) in enumerate(
            (
                ("YouTube · сайт, видео и превью", self.youtube),
                ("Discord · сайт и медиа", self.discord),
                ("Discord · голос и STUN", self.voice),
                ("Мои списки доменов и IP", self.custom),
                ("QUIC / HTTP/3 для выбранных сайтов", self.quic),
            ),
            3,
        ):
            box = ttk.Checkbutton(rules, text=name, variable=switch)
            box.grid(row=i, column=0, columnspan=2, sticky="w", pady=2)
            if switch is self.quic:
                self.quic_box = box
        links = ttk.Frame(rules)
        links.grid(row=8, column=0, columnspan=2, sticky="w", pady=5)
        ttk.Button(links, text="Списки и исключения", command=self.lists).pack(side="left")
        ttk.Button(links, text="Игровой чат ↗", command=self.chat).pack(side="left", padx=6)
        ttk.Button(
            links, textvariable=self.app.backup_label, command=lambda: self.app.backup.open()
        ).pack(side="left")
        field(limits, 0, "Семейство IP", panel.family, tuple(FAMILIES.values()))
        self.tcp_box = field(limits, 1, "Порты TLS", self.tcp)
        self.udp_box = field(limits, 2, "Порты QUIC", self.udp)
        self.tcp_budget = field(
            limits, 3, "Пакеты TCP", self.tcp_limit, tuple(map(str, range(1, 21)))
        )
        self.udp_budget = field(
            limits, 4, "Пакеты UDP", self.udp_limit, tuple(map(str, range(1, 11)))
        )
        note(
            limits,
            5,
            "До 16 портов через запятую. Лимит задаёт число первых исходящих пакетов с данными на соединение. Семейство IP общее с вкладкой Zapret.",
        )
        field(health, 0, "Домен HTTPS", self.target)
        self.services_box = ttk.Checkbutton(
            health,
            text="Добавить сайты YouTube и Discord из правил",
            variable=self.include_services,
        )
        self.services_box.grid(row=1, column=0, columnspan=2, sticky="w", pady=4)
        self.workers_box = field(health, 2, "Проверять", self.workers, tuple(WORKERS.values()))
        watch = ttk.Frame(health)
        watch.grid(row=3, column=0, columnspan=2, sticky="ew", pady=3)
        self.watch_box = ttk.Checkbutton(
            watch, text="Повторять подбор после двух сбоев", variable=self.watch
        )
        self.watch_box.pack(side="left")
        self.retry_button = ttk.Button(watch, text="Проверить сейчас", command=self.retry)
        self.retry_button.pack(side="right")
        self.interval_box = field(health, 4, "Интервал, с", self.interval, INTERVALS)
        memory = ttk.Frame(health)
        memory.grid(row=5, column=0, columnspan=2, sticky="ew", pady=3)
        self.remember_box = ttk.Checkbutton(
            memory, text="Запоминать метод на сутки", variable=self.remember
        )
        self.remember_box.pack(side="left")
        self.forget_button = ttk.Button(memory, text="Забыть все", command=self.forget)
        self.forget_button.pack(side="right")
        self.recovery_box = field(
            health, 6, "Восстановление", self.app.recovery_mode, tuple(RECOVERY_MODES.values())
        )

        preview = NeonFrame(self, surface=HERO)
        preview.grid(row=1, column=1, sticky="nsew")
        body = preview.body
        body.columnconfigure(0, weight=1)
        for i, (label, value) in enumerate(
            (
                ("01   WINDIVERT", self.driver),
                ("02   ZAPRET2  /  LUA", self.lua),
                ("03   КОНТРОЛЬ HTTPS", self.health),
            )
        ):
            ttk.Label(body, text=label, style="Kicker.TLabel").grid(
                row=2 * i, column=0, sticky="w", pady=(6, 3), padx=6
            )
            status = ttk.Label(
                body, textvariable=value, style="Hero.TLabel", justify="left", wraplength=235
            )
            status.grid(row=2 * i + 1, column=0, sticky="new", padx=6)
            status.bind(
                "<Configure>", lambda e: e.widget.configure(wraplength=max(120, e.width - 5))
            )
            body.rowconfigure(2 * i + 1, weight=1)
        footer = ttk.Frame(self)
        footer.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(9, 0))
        self.run = ttk.Button(footer, style="Primary.TButton", command=self.start)
        self.run.pack(side="left")
        self.stop = ttk.Button(footer, text="Остановить", command=self.app.stop)
        self.stop.pack(side="left", padx=5)
        ttk.Button(footer, text="Сохранить", command=self.save).pack(side="left")
        self.compare_button = ttk.Button(footer, text="Сравнить методы", command=self.compare)
        self.compare_button.pack(side="left", padx=5)
        self.service_button = ttk.Button(
            footer, text="Диагностика", command=lambda: self.app.services.open()
        )
        self.service_button.pack(side="left")
        ttk.Button(
            footer,
            text="Журнал ↗",
            command=lambda: self.app.help.tabs.select(self.app.journal_page),  # type: ignore[no-untyped-call]
        ).pack(side="right")
        feedback = ttk.Label(self, textvariable=panel.notice, style="Muted.TLabel", wraplength=710)
        feedback.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(5, 0))
        feedback.bind("<Configure>", lambda e: feedback.configure(wraplength=max(180, e.width - 4)))
        for var in (
            self.youtube,
            self.discord,
            self.voice,
            self.custom,
            self.quic,
            self.watch,
            self.remember,
            self.method,
            self.youtube_method,
            self.interval,
            self.include_services,
            self.workers,
            self.tcp,
            self.udp,
            self.tcp_limit,
            self.udp_limit,
            panel.family,
        ):
            var.trace_add("write", self._preview)
        self._preview()

    def policy(self) -> Policy:
        """Snapshot the controls belonging to this tab."""
        method = next(k for k, v in CHOICES.items() if v == self.method.get())
        return Policy(
            method=method,
            youtube_method=next(
                k for k, v in YOUTUBE_METHODS.items() if v == self.youtube_method.get()
            ),
            youtube=self.youtube.get(),
            discord=self.discord.get(),
            voice=self.voice.get(),
            custom=self.custom.get(),
            quic=self.quic.get(),
            tcp_limit=self.tcp_limit.get(),
            udp_limit=self.udp_limit.get(),
            tcp=self.tcp.get(),
            udp=self.udp.get(),
            watch=self.watch.get(),
            remember=self.remember.get(),
            target=self.target.get().strip(),
            interval=self.interval.get(),
            include_services=self.include_services.get(),
            workers=next(key for key, label in WORKERS.items() if label == self.workers.get()),
        )

    def preset(self, name: str) -> None:
        """Change method and budgets while retaining user-selected scopes."""
        method, tcp, udp = PRESETS[name]
        self.method.set(CHOICES[method])
        self.tcp_limit.set(tcp)
        self.udp_limit.set(udp)

    def _preview(self, *args: str) -> None:
        p = self.policy()
        if not p.web and (p.watch or p.method == "auto"):
            self.watch.set(False)
            if p.method == "auto":
                self.method.set(CHOICES["disorder"])
            return
        udp = p.web and p.quic
        for widget, enabled in (
            (self.tcp_box, p.web),
            (self.udp_box, udp),
            (self.quic_box, p.web),
            (self.tcp_budget, p.web),
            (self.udp_budget, p.voice or udp),
            (self.method_box, p.web),
            (self.youtube_method_box, p.youtube and p.discord and p.method != "auto"),
            (self.watch_box, p.web),
            (self.remember_box, p.web and p.method == "auto"),
            (self.services_box, p.youtube or p.discord),
            (self.workers_box, p.include_services and (p.youtube or p.discord)),
            (self.interval_box, p.watch),
        ):
            widget.state(["!disabled" if enabled else "disabled"])
        try:
            tcp = port_list(p.tcp) if p.web else "выкл."
            ports = ([port_list(p.udp)] if udp else []) + ([VOICE_PORTS] if p.voice else [])
            self.driver.set(
                f"{self.panel.family.get()} · исходящие\nTCP   {tcp}\nUDP   {', '.join(ports) or 'выкл.'}"
            )
        except ValueError as exc:
            self.driver.set(str(exc))
        actions = []
        if p.web:
            actions.append(f"TLS ClientHello · до {p.tcp_limit}")
        if udp:
            actions.append(f"QUIC Initial · до {p.udp_limit}")
        if p.voice:
            actions.append(f"Discord / STUN · до {p.udp_limit}")
        self.lua.set("\n".join(actions) or "Выберите хотя бы одно правило")
        startup = (
            ("Автоподбор · память 24 ч" if p.remember else "Полный подбор при запуске")
            if p.method == "auto"
            else "Ручной выбор метода"
        )
        self.health.set(
            startup
            + (f"\nПроверка от {p.interval} с" if p.watch else "\nФоновые запросы выключены")
        )

    def forget(self) -> None:
        """Clear all saved choices while the application is idle."""
        if self.app.pending or self.app.admin:
            return
        if SelectionMemory(self.app.data, self.panel.notice.set).forget():
            self.app.backup.feedback.clear()
            self.panel.notice.set(
                "Методы всех сетей забыты. При следующем запуске пройдёт полный подбор."
            )
            self.history.refresh()
            self.controls()

    def retry(self) -> None:
        """Ask the monitoring worker to check the active profile ahead of schedule."""
        session = self.app.session
        if session and not self.retry_button.instate(["disabled"]):
            session.check_now.set()
            self.panel.notice.set("Контроль HTTPS · запрошена внеочередная проверка.")

    def activate(self) -> None:
        """Select this profile for the shared connection panel."""
        if self.panel.pages.select() in (str(self.panel.tasks), str(self.panel.chat)):  # type: ignore[no-untyped-call]
            self.panel.pages.select(self.panel.route)  # type: ignore[no-untyped-call]
        self.panel.profile.set(LABEL)
        self.panel._sync_present()
        self.app._refresh_controls()

    def start(self) -> None:
        """Use the shared installation or restart workflow."""
        self.activate()
        self.panel.primary()

    def save(self) -> None:
        """Store the selected profile with the shared address lists."""
        self.activate()
        self.app.save_zapret()

    def lists(self) -> None:
        """Open the common list editor without changing enabled scopes."""
        self.activate()
        self.app.show_zapret()
        self.panel.pages.select(self.panel.route)  # type: ignore[no-untyped-call]

    def chat(self) -> None:
        """Open the separate per-server game chat profile."""
        self.app.show_zapret()
        self.panel.pages.select(self.panel.chat)  # type: ignore[no-untyped-call]

    def compare(self) -> None:
        """Compare the baseline and three methods only on the selected website."""
        p = self.policy()
        try:
            host = p.check_target(
                parse_domains(self.panel.domains.get("1.0", "end")) if p.custom else (),
                parse_domains(self.panel.excluded.get("1.0", "end")),
                port_list(p.tcp),
            )
        except ValueError as exc:
            self.pages.select(2)  # type: ignore[no-untyped-call]
            self.panel.notice.set(str(exc))
            return
        self.activate()
        diag = self.app.diagnostics
        diag.web.set("https://" + host + "/")
        diag.open("flurux")

    def controls(self) -> None:
        """Reflect component availability and lock out concurrent operations."""
        installed = packages.chat_ready(packages.chat_base(packages.folder().parent))
        self.base_status.set("winws2 · готов" if installed else "Нужна установка")
        active = bool(self.app.pending)
        locked = (
            self.app.admin
            or self.app.closing
            or self.app.diagnostics.busy
            or self.panel.busy
            or self.app.downloading
        )
        self.run.configure(
            text=("Перезапустить" if active else "Запустить")
            if installed
            else "Установить базу 2.0.0",
            state="disabled"
            if locked
            or (active and (not installed or self.panel.stop.instate(["disabled"])))
            or (not installed and self.panel.checking)
            else "normal",
        )
        self.stop.configure(state=self.panel.stop.cget("state"))
        self.forget_button.configure(
            state="disabled"
            if locked or active or not (self.app.data / FILENAME).is_file()
            else "normal"
        )
        self.history._controls()
        running = self.app.running_settings
        watching = (
            not locked
            and not self.app.check_running
            and self.app.services.available()
            and running is not None
            and Policy.read(running.flurux_options).watch
        )
        self.retry_button.configure(state="normal" if watching else "disabled")
        self.base.configure(state=self.panel.chat.base_menu.cget("state"))
        self.compare_button.configure(
            state="disabled" if active or locked or not installed else "normal"
        )
        self.service_button.configure(
            state="normal"
            if not locked and not self.app.check_running and self.app.services.available()
            else "disabled"
        )
