"""Read-only preview and explicit export of a single component attempt."""

import os
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager import startup, support_report
from route_manager.accessibility import named
from route_manager.component_incident import Incident
from route_manager.component_status import Stage
from route_manager.config import load_settings, save_settings
from route_manager.editor_view import EditorDialog
from route_manager.security import installed_desktop, protected_path
from route_manager.theme import BG

if TYPE_CHECKING:
    from route_manager.gui import App


class IncidentDialog(EditorDialog):
    """Show exactly the text the user can copy or save."""

    def __init__(self, app: "App") -> None:
        super().__init__(app.root, background=BG)
        self.app = app
        self.history = app.incidents
        self.entries: tuple[Incident, ...] = ()
        self.report = ""
        self._selected = ""
        self._requested = ""
        self._future_only = False
        self._timer = ""
        self.bind("<Destroy>", self._cancel_timer)
        self.title("FLURUX · Диагностика")
        self.transient(app.root)
        self.bind("<Escape>", lambda _: self.destroy())
        self.columnconfigure(0, weight=1)
        self.rowconfigure(2, weight=1)
        heading = ttk.Frame(self)
        heading.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 6))
        ttk.Label(heading, text="Маршруты и компоненты", style="Section.TLabel").pack(side="left")
        self.capture = ttk.Button(heading, text="Снимок среды", command=self._capture)
        self.capture.pack(side="left", padx=8)
        self.helper = ttk.Button(
            heading, text="Открыть папку помощника", command=self._open_helper_folder
        )
        self.picker = named(ttk.Combobox(self, state="readonly", width=68), "Попытка")
        self.picker.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 8))
        self.picker.bind("<<ComboboxSelected>>", self._pick)
        frame = ttk.Frame(self)
        frame.grid(row=2, column=0, padx=16, sticky="nsew")
        scroll = ttk.Scrollbar(frame)
        scroll.pack(side="right", fill="y")
        self.body = named(app._text(frame, 11, expand=True), "Предпросмотр отчёта")
        self.body.configure(yscrollcommand=scroll.set, undo=False)
        scroll.configure(command=self.body.yview)
        tools = ttk.Frame(self)
        tools.grid(row=3, column=0, sticky="ew", padx=16, pady=8)
        self.copy = ttk.Button(tools, text="Копировать", command=self._copy)
        self.copy.pack(side="left")
        self.save = ttk.Button(
            tools, text="Сохранить отчёт…", command=self._save, style="Primary.TButton"
        )
        self.save.pack(side="left", padx=8)
        self.bundle = ttk.Button(tools, text="Подготовить ZIP…", command=self._bundle)
        self.bundle.pack(side="left", padx=(0, 8))
        self.timeline = tk.BooleanVar(self, True)
        ttk.Checkbutton(
            tools, text="Ход операции", variable=self.timeline, command=self._preview
        ).pack(side="left")
        options = ttk.Frame(self)
        options.grid(row=4, column=0, sticky="ew", padx=16)
        self.memory = tk.BooleanVar(self, not self.history.persistent)
        self.toggle = ttk.Checkbutton(
            options, text="Только в памяти", variable=self.memory, command=self._set_mode
        )
        self.toggle.pack(side="left")
        self.clear = ttk.Button(options, text="Очистить историю…", command=self._clear)
        self.clear.pack(side="left", padx=8)
        self.compare = ttk.Button(options, text="Сравнить с успешной…", command=self._compare)
        self.compare.pack(side="left")
        ttk.Button(options, text="Закрыть", command=self.destroy).pack(side="right")
        extra = ttk.Frame(self)
        extra.grid(row=5, column=0, sticky="ew", padx=16, pady=(8, 0))
        self.extended = ttk.Button(extra, command=self._windows)
        self.extended.pack(side="left")
        self.models = tk.BooleanVar(self, False)
        self.show_models = ttk.Checkbutton(
            extra, text="Показать модели локально", variable=self.models, command=self._preview
        )
        self.show_models.pack(side="left", padx=8)
        self.hint = tk.StringVar(self)
        ttk.Label(self, textvariable=self.hint, wraplength=540).grid(
            row=6, column=0, sticky="w", padx=16, pady=(6, 0)
        )
        self.status = tk.StringVar(self)
        ttk.Label(self, textvariable=self.status, wraplength=540).grid(
            row=7, column=0, sticky="w", padx=16, pady=(6, 12)
        )
        self._preview()
        self._refresh()

    def _cancel_timer(self, event: "tk.Event[tk.Misc]") -> None:
        if event.widget is self and self._timer:
            self.app.root.after_cancel(self._timer)
            self._timer = ""

    def _pick(self, event: "tk.Event[tk.Misc]") -> None:
        index = self.picker.current()
        if 0 <= index < len(self.entries):
            self.models.set(False)
            self._selected = self.entries[index].operation
            self._preview()

    def select_attempt(self, operation: str) -> None:
        """Pin the requested attempt, including after a later retry."""
        self._selected = operation
        self.models.set(False)
        self._sync(force=True)

    def _capture(self) -> None:
        if self.app.admin or self.app.closing:
            return
        self._requested = self.history.request_snapshot(
            self.app.entry.parent,
            hosted=self.app.hosted,
            simple=self.app.dashboard_simple if self.app.hosted else self.app.dumb_mode.get(),
        )
        if self._requested:
            self.select_attempt(self._requested)

    def _refresh(self) -> None:
        self._sync()
        # Keep timer ownership with the root, which also drains callbacks on shutdown.
        self._timer = self.app.root.after(400, self._refresh)

    def _windows(self) -> None:
        if self.history.remaining():
            self.history.stop_extended()
        else:
            index = self.picker.current()
            selected = self.entries[index].operation if 0 <= index < len(self.entries) else ""
            self._future_only = not self.history.start_extended(selected)
        self._sync()

    def _sync(self, *, force: bool = False) -> None:
        capturing = self.history.capturing
        self.capture.configure(
            state="disabled" if capturing or self.app.closing or self.app.admin else "normal",
            text="Проверяем среду…" if capturing else "Снимок среды",
        )
        if self._requested and not capturing:
            if self._selected == self._requested:
                force = True
            self._requested = ""
        entries = self.history.items()
        if entries != self.entries or force:
            self.entries = entries
            self.picker.configure(values=tuple(entry.title() for entry in entries))
            index = next(
                (i for i, e in enumerate(entries) if e.operation == self._selected),
                -1 if self._selected else 0,
            )
            if entries and index >= 0:
                self.picker.current(index)
            else:
                self.picker.set("")
            self._preview()
        busy = bool(self.app.zapret.busy or self.app.closing)
        seconds = self.history.remaining()
        self.extended.configure(
            text=f"Остановить · {seconds // 60:02d}:{seconds % 60:02d}"
            if seconds
            else "Журналы Windows · 15 мин",
            state="disabled" if self.app.closing or self.app.admin else "normal",
        )
        if not seconds:
            hint = "Сверить выбранную ошибку за последние 15 минут и новые сбои. Только чтение."
        elif self._future_only and not any(
            item.phase != "off" and item.session == self.history.session for item in entries
        ):
            hint = "Повторите операцию. Для этой записи проверка недоступна."
        else:
            hint = "При сбое FLURUX сверит события Windows. Окно можно закрыть."
        self.hint.set("Системное окно хранит попытки только в памяти." if self.app.admin else hint)
        for control in (self.clear, self.toggle):
            control.configure(state="disabled" if busy else "normal")
        if self.app.admin:
            self.toggle.configure(state="disabled")
        self.status.set(
            self.history.warning
            or self.app.session_log.warning
            or (
                "Новые попытки и журнал остаются в памяти. «Очистить историю» удалит прежние записи."
                if self.memory.get()
                else "За 7 дней на устройстве сохраняются до 64 попыток и до 300 событий журнала."
            )
        )

    def _preview(self) -> None:
        index = self.picker.current()
        item = self.entries[index] if 0 <= index < len(self.entries) else None
        snap = self.history.snapshot_for(item) if item and item.snapshot_id else None
        self.show_models.configure(state="normal" if snap else "disabled")
        if not snap:
            self.models.set(False)
        self.report = item.summary(timeline=self.timeline.get()) if item else ""
        display = self.report
        if item and item.snapshot_id:
            detail = snap.describe() if snap else "Снимок недоступен. Запись операции сохранена."
            if item.action == "environment":
                self.report = detail + "\n\n" + self.report
            else:
                self.report += "\n\n" + detail
            display = snap.describe(local=True) if snap and self.models.get() else self.report
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        empty = (
            "Этой попытки больше нет в истории. Выберите другую запись."
            if self._selected
            else "Пока нет записей. Здесь появятся результаты подключений, тестов и обслуживания компонентов."
        )
        if self._requested and self._selected == self._requested:
            empty = "Читаем данные Windows. Можно продолжать работу. Результат появится в истории."
        self.body.insert("1.0", display or empty)
        self.body.configure(state="disabled")
        self.bundle.configure(state="normal" if self.report else "disabled")
        for control in (self.copy, self.save):
            control.configure(
                state="normal" if self.report and not self.models.get() else "disabled"
            )
        self.compare.configure(
            state="normal"
            if self.report and support_report.references(self.entries[index], self.entries)
            else "disabled"
        )

        if (
            item
            and item.action in ("install", "install-chat")
            and item.code == 740
            and item.stage in (Stage.LAUNCH, Stage.RIGHTS, Stage.HELPER_INTEGRITY)
            and not self.app.admin
        ):
            self.helper.pack(side="left")
        else:
            self.helper.pack_forget()

    def _open_helper_folder(self) -> None:
        if self.app.admin:
            return
        try:
            folder = installed_desktop()
            helper = folder / "FLURUX-Components.exe"
            protected_path(helper)
            if not helper.is_file():
                raise FileNotFoundError
            os.startfile(folder, "explore")
        except (ValueError, OSError):
            messagebox.showerror(
                "FLURUX",
                "Не удалось открыть папку проверенного помощника. Восстановите FLURUX через установщик.",
                parent=self,
            )

    def _compare(self) -> None:
        index = self.picker.current()
        if 0 <= index < len(self.entries):
            ReportPreview(self, self.entries[index], compare=True)

    def _bundle(self) -> None:
        index = self.picker.current()
        if 0 <= index < len(self.entries):
            ReportPreview(self, self.entries[index], compare=False)

    def _copy(self) -> None:
        try:
            self.app._copy(self.report)
        except tk.TclError:
            messagebox.showerror("FLURUX", "Буфер обмена недоступен.", parent=self)

    def _save(self) -> None:
        report = self.report
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Сохранить показанный отчёт",
            initialfile="FLURUX-report.txt",
            defaultextension=".txt",
            filetypes=[("Текст", "*.txt")],
        )
        if target:
            try:
                Path(target).write_text(report, encoding="utf-8")
            except OSError:
                messagebox.showerror(
                    "FLURUX", "Не удалось записать отчёт. Выберите другую папку.", parent=self
                )

    def _set_mode(self) -> None:
        if self.app.admin or self.app.zapret.busy:
            self.memory.set(not self.history.persistent)
            return
        path = self.app.settings_path
        keep = not self.memory.get()
        try:
            saved = load_settings(path)
            save_settings(path, replace(saved, diagnostic_history="on" if keep else "off"))
            try:
                startup.storage(keep)
            except OSError:
                save_settings(path, saved)
                raise
        except (OSError, ValueError, TypeError, RecursionError):
            self.memory.set(not self.history.persistent)
            messagebox.showerror("FLURUX", "Не удалось изменить режим хранения.", parent=self)
            return
        self.history.set_persistent(keep)
        self.app.session_log.set_enabled(keep)
        self.app.refresh_journal()

    def _clear(self) -> None:
        if (
            messagebox.askyesno(
                "FLURUX",
                "Очистить диагностику этого окна в памяти?"
                if self.app.admin
                else "Удалить журнал событий и историю диагностики, запуска и установки для этой учётной записи? Настройки и сохранённые вручную отчёты останутся.",
                parent=self,
                default="no",
            )
            and not self.app.zapret.busy
        ):
            self.history.clear(memory_only=self.app.admin)
            self.app.clear_log()
            self.app.flurux.history.clear_reports()
            try:
                if not self.app.admin:
                    startup.clear()
            except OSError:
                self.history.warning = "Не удалось очистить всю историю запуска и установки."
            self.select_attempt("")


class ReportPreview(EditorDialog):
    """Freeze one selected snapshot while the live history continues to update."""

    def __init__(self, parent: IncidentDialog, item: Incident, *, compare: bool) -> None:
        super().__init__(parent, background=BG)
        self.item = item
        self.snapshot = parent.history.snapshot_for(item)
        self.choices = support_report.references(item, parent.entries) if compare else ()
        self.files: dict[str, bytes] = {}
        self.options: dict[str, tk.BooleanVar] = {}
        self.title("Сравнение попыток" if compare else "Предпросмотр ZIP")
        self.transient(parent)
        self.bind("<Escape>", lambda _: self.destroy())
        ttk.Label(self, text=item.title(), wraplength=575).pack(anchor="w", padx=14, pady=(12, 6))
        ttk.Label(
            self,
            text="Выберите успешную попытку для сравнения."
            if compare
            else "Одна попытка. Выберите разделы и проверьте каждый файл. Отправка вручную.",
            wraplength=565,
        ).pack(anchor="w", padx=14)
        if not compare:
            row = ttk.Frame(self)
            row.pack(fill="x", padx=14, pady=(6, 0))
            for key, label in zip(
                support_report.OPTIONAL, ("Среда", "Ход операции", "Журналы Windows"), strict=True
            ):
                variable = tk.BooleanVar(self, True)
                self.options[key] = variable
                ttk.Checkbutton(row, text=label, variable=variable, command=self.rebuild).pack(
                    side="left", padx=(0, 10)
                )
            if self.snapshot:
                hardware = tk.BooleanVar(self, False)
                self.options[support_report.HARDWARE] = hardware
                ttk.Checkbutton(
                    self,
                    text="Оборудование без названий моделей",
                    variable=hardware,
                    command=self.rebuild,
                ).pack(anchor="w", padx=14, pady=(4, 0))
        self.pick = named(
            ttk.Combobox(self, width=72, state="readonly"),
            "Успешная попытка" if compare else "Файл архива",
        )
        self.pick.pack(fill="x", padx=14, pady=8)
        self.pick.bind("<<ComboboxSelected>>", self.render)
        frame = ttk.Frame(self)
        frame.pack(fill="both", expand=True, padx=14)
        scroll = ttk.Scrollbar(frame)
        scroll.pack(side="right", fill="y")
        self.body = named(
            parent.app._text(frame, 15, expand=True), "Различия" if compare else "Текст файла"
        )
        self.body.configure(yscrollcommand=scroll.set, undo=False)
        scroll.configure(command=self.body.yview)
        footer = ttk.Frame(self)
        footer.pack(fill="x", padx=14, pady=12)
        ttk.Button(footer, text="Закрыть", command=self.destroy).pack(side="right")
        if not compare:
            self.save = ttk.Button(
                footer, text="Сохранить ZIP…", style="Primary.TButton", command=self._save
            )
            self.save.pack(side="left")
        self.rebuild()
        self.pick.focus_set()

    def rebuild(self) -> None:
        """Refresh the preview from the fixed source after any section change."""
        current = self.pick.get()
        if self.choices:
            names = tuple(r.title() for r in self.choices)
        else:
            try:
                self.files = support_report.prepare(
                    self.item,
                    frozenset(k for k, v in self.options.items() if v.get()),
                    self.snapshot,
                )
            except (TypeError, ValueError, KeyError, OverflowError):
                self.files = {}
                self.save.state(["disabled"])
                messagebox.showerror(
                    "FLURUX", "Не удалось проверить состав отчёта. Экспорт остановлен.", parent=self
                )
                return
            names = tuple(self.files)
        self.pick.configure(values=names)
        self.pick.current(names.index(current) if current in names else 0)
        self.render()

    def render(self, event: object = None) -> None:
        """Display only the selected comparison or decoded archive member."""
        text = (
            support_report.compare(self.choices[self.pick.current()], self.item)
            if self.choices
            else self.files[self.pick.get()].decode("utf-8")
        )
        self.body.configure(state="normal")
        self.body.delete("1.0", "end")
        self.body.insert("1.0", text)
        self.body.configure(state="disabled")

    def _save(self) -> None:
        target = filedialog.asksaveasfilename(
            parent=self,
            title="Сохранить ZIP",
            initialfile=f"FLURUX-{self.item.operation[:8]}.zip",
            defaultextension=".zip",
            filetypes=[("ZIP", "*.zip")],
        )
        if target:
            try:
                support_report.save_bundle(Path(target), self.item, self.files, self.snapshot)
            except (OSError, ValueError, TypeError, KeyError, OverflowError):
                messagebox.showerror(
                    "FLURUX",
                    "Запись ZIP не выполнена. Проверьте состав и папку назначения.",
                    parent=self,
                )
                return
            self.destroy()
