"""Keyboard-accessible first-run and upgrade views in the FLURUX workspace."""

import tkinter as tk
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import MODES, Settings, load_settings
from route_manager.countries import REGIONS
from route_manager.playback import QUALITY, Playback
from route_manager.recovery import MODES as RECOVERY
from route_manager.setup_guide import Guide, Question, restore_copy, validate_preferences
from route_manager.simple_mode import BRIDGES, ROUTES, SERVICES
from route_manager.theme import (
    ACCENT,
    EDGE,
    INK,
    INPUT,
    MUTED,
    PANEL,
    TEXT,
    VERSION,
    NeonFrame,
    text_navigation,
)
from route_manager.tor_video import TorVideo

if TYPE_CHECKING:
    from route_manager.gui import App


class SetupPanel(ttk.Frame):
    """Keep all tentative answers isolated from live settings and engine sessions."""

    def __init__(self, parent: ttk.Frame, app: "App") -> None:
        super().__init__(parent, padding=(10, 6))
        self.app = app
        self.draft: Guide | None = None
        self.rows: list[Question] = []
        self.current: Question | None = None
        self.previous: tk.Misc | None = None
        self.reviewing = False
        self.query = tk.StringVar()
        self.expanded = tk.BooleanVar()
        self.notice = tk.StringVar()
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        top = ttk.Frame(self)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.heading = ttk.Label(top, style="Section.TLabel")
        self.heading.pack(side="left")
        self.step = ttk.Label(top, style="Meta.TLabel")
        self.step.pack(side="right")
        self.questions = ttk.Frame(self)
        self.questions.grid(row=1, column=0, sticky="nsew")
        self.questions.columnconfigure(0, weight=2, uniform="columns")
        self.questions.columnconfigure(1, weight=3, uniform="columns")
        self.questions.rowconfigure(0, weight=1)
        left = ttk.Frame(self.questions)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))
        left.columnconfigure(0, weight=1)
        left.rowconfigure(3, weight=1)
        ttk.Label(left, text="Поиск параметров", style="Muted.TLabel").grid(
            row=0, column=0, sticky="w"
        )
        self.search = named(ttk.Entry(left, textvariable=self.query, width=12), "Поиск параметров")
        self.search.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(4, 2))
        self.expand = ttk.Checkbutton(
            left, text="Все вопросы", variable=self.expanded, command=self.refresh
        )
        self.expand.grid(row=2, column=0, sticky="w", pady=(3, 7))
        self.listing = named(
            tk.Listbox(
                left,
                exportselection=False,
                background=INPUT,
                foreground=TEXT,
                selectbackground=ACCENT,
                selectforeground=INK,
                font=("Segoe UI", 11),
                highlightbackground=EDGE,
                highlightcolor=ACCENT,
                highlightthickness=1,
                borderwidth=0,
                width=1,
                height=2,
                activestyle="dotbox",
            ),
            "Вопросы настройки",
        )
        self.listing.grid(row=3, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(left, command=self.listing.yview)
        scroll.grid(row=3, column=1, sticky="ns")
        self.listing.configure(yscrollcommand=scroll.set)
        card = NeonFrame(self.questions, surface=PANEL, gold=True, cut=12)
        card.grid(row=0, column=1, sticky="nsew")
        body = card.body
        body.columnconfigure(0, weight=1)
        body.rowconfigure(2, weight=1)
        self.title = ttk.Label(body, style="CardHeading.TLabel", width=1)
        self.title.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.choice = ttk.Combobox(body, width=10, state="readonly", height=9)
        self.choice.grid(row=1, column=0, sticky="ew", pady=(0, 8))
        self.explanation = self._reader(body, 2, "Пояснение и текущий выбор")
        self.review = ttk.Frame(self)
        self.review.columnconfigure(0, weight=1)
        self.review.rowconfigure(0, weight=1)
        self.report = self._reader(self.review, 0, "Сводка изменений перед сохранением")
        self.report.configure(tabs=("134p",), spacing1=3, padx=14, pady=8)
        self.report.tag_configure(
            "section", font=("Bahnschrift", 14, "bold"), foreground=ACCENT, spacing3=5
        )
        self.report.tag_configure("label", foreground=MUTED)
        self.report.tag_configure("changed", foreground=ACCENT)
        self.explanation.tag_configure("saved", foreground=ACCENT)
        self.hint = named(
            ttk.Label(
                self, textvariable=self.notice, style="Muted.TLabel", width=1, wraplength=700
            ),
            "Статус настройки",
        )
        self.hint.grid(row=2, column=0, sticky="ew", pady=(9, 6))
        self.hint.bind(
            "<Configure>", lambda e: self.hint.configure(wraplength=max(210, e.width - 8))
        )
        actions = ttk.Frame(self)
        actions.grid(row=3, column=0, sticky="ew")
        self.cancel = ttk.Button(actions, text="Позже", command=self.close)
        self.cancel.pack(side="left")
        self.next = ttk.Button(actions, style="Primary.TButton", text="Далее", command=self.advance)
        self.next.pack(side="right")
        self.summary = ttk.Button(actions, text="К сводке", command=self.show_summary)
        self.summary.pack(side="right", padx=6)
        self.back = ttk.Button(actions, text="Назад", command=self.go_back)
        self.back.pack(side="right", padx=(0, 6))
        self.query.trace_add("write", self._filter)
        self.listing.bind("<<ListboxSelect>>", self.show_selection)
        self.listing.bind("<Return>", lambda _: self.choice.focus_set())
        self.search.bind("<Return>", lambda _: self.listing.focus_set())
        self.choice.bind("<<ComboboxSelected>>", self._change)
        self.choice.bind("<Return>", lambda _: self.advance())
        for button in (self.cancel, self.back, self.next, self.summary):
            button.bind("<Return>", lambda e: e.widget.invoke())

    @staticmethod
    def _reader(parent: ttk.Frame, row: int, label: str) -> tk.Text:
        area = named(
            tk.Text(
                parent,
                wrap="word",
                state="disabled",
                height=2,
                width=1,
                takefocus=True,
                font=("Segoe UI", 11),
                padx=8,
                pady=6,
                background=PANEL,
                foreground=TEXT,
                highlightthickness=1,
                highlightcolor=ACCENT,
                highlightbackground=PANEL,
                borderwidth=0,
            ),
            label,
        )
        area.grid(row=row, column=0, sticky="nsew")
        bar = ttk.Scrollbar(parent, command=area.yview)
        bar.grid(row=row, column=1, sticky="ns")
        area.configure(yscrollcommand=bar.set)
        text_navigation(area)

        def scroll(event: "tk.Event[tk.Text]") -> str:
            amount = -1 if event.keysym in ("Up", "Prior") else 1
            area.yview_scroll(amount, "units" if event.keysym in ("Up", "Down") else "pages")
            return "break"

        for key in ("Up", "Down", "Prior", "Next"):
            area.bind("<" + key + ">", scroll)
        return area

    @staticmethod
    def _display(area: tk.Text, text: str) -> None:
        area.configure(state="normal")
        area.delete("1.0", "end")
        area.insert("1.0", text)
        area.configure(state="disabled")
        area.yview_moveto(0)

    def open(self, *, automatic: bool = False) -> None:
        """Show only pending topics at launch, or all relevant preferences on demand."""
        app = self.app
        if app.admin or app.closing or self.winfo_manager():
            return
        if (
            app.pending
            or app.backup.run
            or app.backup.waiting
            or app.downloading
            or app.simple.request
        ):
            messagebox.showinfo(
                "FLURUX",
                "Помощник доступен после завершения текущего подключения или загрузки. Параметры можно менять в обычных разделах.",
                parent=app.root,
            )
            return
        try:
            saved = load_settings(app.settings_path)
            validate_preferences(saved)
            live = None
            if not automatic:
                live = replace(
                    saved,
                    dumb_mode="on" if app.dumb_mode.get() else "off",
                    simple_options=app.simple.options().encode(),
                    flurux_options=app.flurux.policy().encode(),
                    flow_profile=app.zapret.selected_profile(),
                    mode=next(k for k, v in MODES.items() if v == app.mode.get()),
                )
            self.draft = Guide(
                saved,
                VERSION,
                {value: name for name, value in app.zapret.profile_labels.items()},
                existing=app.settings_path.exists(),
                live=live,
            )
        except (OSError, ValueError, TypeError, RecursionError):
            messagebox.showerror(
                "FLURUX",
                "Не удалось прочитать настройки. Перезапустите FLURUX для восстановления.",
                parent=app.root,
            )
            return
        draft = self.draft
        if automatic and draft.previous == VERSION:
            self.draft = None
            return
        self.previous = self.focus_get()
        app.mode_switch.state(["disabled"])
        app.simple.pack_forget()
        app.help.tabs.pack_forget()
        self.pack(fill="both", expand=True)
        self.current = None
        self.reviewing = False
        self.expanded.set(not automatic)
        self.query.set("")
        title = (
            "Настроим FLURUX"
            if draft.first
            else "Что изменилось"
            if automatic
            else "Помощник настройки"
        )
        self.heading.configure(text=title)
        self.cancel.configure(text="Позже" if automatic else "Отмена")
        self.back.configure(text="Назад")
        self.questions.grid()
        self.review.grid_remove()
        self.next.configure(text="Далее")
        if not self.summary.winfo_manager():
            self.summary.pack(side="right", before=self.back, padx=6)
        self.refresh()
        if not self.rows:
            self.show_summary()
        else:
            self.choice.focus_set()

    def _filter(self, *_: str) -> None:
        if self.draft and not self.reviewing:
            self.refresh()

    def refresh(self) -> None:
        """Retain the current question as other applicable questions appear or disappear."""
        draft = self.draft
        if not draft:
            return
        self.rows = draft.visible(all_items=self.expanded.get(), search=self.query.get())
        self.listing.delete(0, "end")
        for q in self.rows:
            mark = "• " if draft.values[q.key] != draft.original[q.key] else ""
            self.listing.insert("end", mark + q.title)
        self._select(self.rows.index(self.current) if self.current in self.rows else 0)

    def show_selection(self, event: object = None) -> None:
        """Display the question selected by Tk or the desktop host."""
        indexes = self.listing.curselection()  # type: ignore[no-untyped-call]
        if indexes:
            self._select(indexes[0])

    def _select(self, index: int) -> None:
        draft = self.draft
        if not draft:
            return
        self.next.configure(state="normal" if self.rows else "disabled")
        self.back.configure(state="normal" if index > 0 else "disabled")
        self.step.configure(
            text=f"{index + 1 if self.rows else 0} / {len(self.rows)}   ·   v{VERSION}"
        )
        if not self.rows:
            self.current = None
            self.title.configure(text="Нет совпадений")
            self.choice.set("")
            self.choice.configure(state="disabled")
            self._display(
                self.explanation,
                "Очистите поиск или измените задачу. Список зависит от выбранных сервисов.",
            )
            return
        self.listing.selection_clear(0, "end")
        self.listing.selection_set(index)
        self.listing.activate(index)
        self.listing.see(index)
        q = self.current = self.rows[index]
        self.title.configure(text=q.title)
        old = q.label(draft.original[q.key])
        self.choice.configure(values=tuple(q.choices.values()), state="readonly")
        self.choice.set(q.label(draft.values[q.key]))
        named(self.choice, f"{q.title}. {q.help} Текущее значение. {old}")
        before = draft.answers.get(q.key)
        context = []
        if draft.values[q.key] != draft.original[q.key]:
            context.append("Сейчас в FLURUX · " + old)
        if before and before[1] != draft.original[q.key]:
            context.append("При прошлом опросе · " + q.label(str(before[1])))
        self._display(self.explanation, "\n".join(context) + ("\n\n" if context else "") + q.help)
        if context:
            self.explanation.tag_add("saved", "1.0", f"{len(context)}.end")
        self.notice.set("Выбор сохранится после подтверждения сводки. Esc отменяет изменения.")

    def _change(self, event: object) -> None:
        index = self.choice.current()
        if self.draft and self.current and index >= 0:
            self.draft.values[self.current.key] = tuple(self.current.choices)[index]
            self.refresh()

    def advance(self) -> None:
        """Advance by one question. Only the summary can commit the draft."""
        if self.reviewing:
            self._commit()
        elif self.current:
            index = self.rows.index(self.current) + 1
            if index >= len(self.rows):
                self.show_summary()
            else:
                self._select(index)
                self.choice.focus_set()

    def show_summary(self) -> None:
        """Display all effective answers even when the question list is filtered."""
        if not self.draft:
            return
        self.reviewing = True
        self.questions.grid_remove()
        self.review.grid(row=1, column=0, sticky="nsew")
        text = self.draft.summary()
        self._display(self.report, text)
        for i, line in enumerate(text.splitlines(), 1):
            if not line:
                continue
            if "\t" not in line:
                self.report.tag_add("section", f"{i}.0", f"{i}.end")
            else:
                label, _, _ = line.partition("\t")
                self.report.tag_add("label", f"{i}.0", f"{i}.{len(label)}")
                if "→" in line:
                    self.report.tag_add("changed", f"{i}.{line.index('→')}", f"{i}.end")
        self.summary.pack_forget()
        self.back.configure(state="normal", text="Изменить")
        self.next.configure(text="Подтвердить", state="normal")
        self.step.configure(text=f"Сводка   ·   v{VERSION}")
        self.notice.set("Сохранится только ваш выбор. Подключение не запускается.")
        self.report.focus_set()

    def go_back(self) -> None:
        """Return from review without losing answers."""
        if self.reviewing:
            self.reviewing = False
            self.expanded.set(True)
            self.query.set("")
            self.review.grid_remove()
            self.questions.grid()
            self.summary.pack(side="right", before=self.back, padx=6)
            self.next.configure(text="Далее")
            self.back.configure(text="Назад")
            self.refresh()
            self.choice.focus_set()
        elif self.current:
            self._select(max(0, self.rows.index(self.current) - 1))
            self.choice.focus_set()

    def _commit(self) -> None:
        draft = self.draft
        if not draft or not self.reviewing:
            return
        try:
            result = draft.save(self.app.settings_path)
        except (OSError, ValueError, RecursionError) as error:
            self.notice.set(f"Не удалось сохранить выбор. {error}")
            return
        self._sync(result, draft.changes())
        self.close()

    def _sync(self, saved: Settings, changes: dict[str, str]) -> None:
        app = self.app
        app.setup_history = saved.setup_history
        simple = app.simple
        labels = {"route": ROUTES, "bridge": BRIDGES, "services": SERVICES}
        for key, value in changes.items():
            section, _, field = key.rpartition(".")
            if section in ("full", "simple"):
                target = app.flurux if section == "full" else simple
                var = getattr(target, field)
                if field in labels:
                    var.set(labels[field][value])
                elif field == "profile":
                    var.set(value)
                else:
                    var.set(value == "on")
        if "dumb_mode" in changes:
            app.dumb_mode.set(saved.dumb_mode == "on")
        if "mode" in changes:
            app.mode.set(MODES[saved.mode])
            app._mode_changed()
        if "flow_profile" in changes:
            app.zapret.profile.set(
                next(
                    name
                    for name, key in app.zapret.profile_labels.items()
                    if key == saved.flow_profile
                )
            )
            app.zapret._sync_present()
        if "exit_country" in changes:
            app.exit_country = saved.exit_country
            simple.region.set(REGIONS[saved.exit_country])
        if "motion" in changes:
            app.motion.apply_preference(saved.motion)
        if "recovery_mode" in changes:
            app.applying_guide = True
            try:
                app.recovery_mode.set(RECOVERY[saved.recovery_mode])
            finally:
                app.applying_guide = False
        if any(key.startswith("youtube_") for key in changes):
            panel = app.backup
            panel.mode = saved.youtube_backup
            panel.opening = saved.youtube_opening
            panel.quality = saved.youtube_quality
            app.video = TorVideo.read(saved.tor_video)
            panel.quality_box.set("Максимальное" if app.video.maximum else QUALITY[panel.quality])
            panel.use_video.set(saved.youtube_feedback == "on")
            panel.feedback.configure(int(panel.quality), panel.use_video.get())
            panel.measurement = Playback()
            panel._render_player()
            panel._controls()
        app._refresh_controls()

    def close(self) -> None:
        """Return to the original workspace without committing an unfinished draft."""
        self.pack_forget()
        self.draft = None
        self.reviewing = False
        self.app.mode_switch.state(["!disabled"])
        self.app._show_mode()
        if self.previous and self.previous.winfo_exists() and self.previous.winfo_manager():
            self.previous.focus_set()


def recover_settings(root: tk.Tk, path: Path) -> bool:
    """Block startup until the user retries, selects a valid backup or exits."""
    root.title("FLURUX · Восстановление")
    scale = max(1.0, float(root.tk.call("tk", "scaling")) * 0.75)
    width = min(round(620 * scale), root.winfo_screenwidth() - 30)
    height = min(round(320 * scale), root.winfo_screenheight() - 70)
    root.geometry(f"{width}x{height}")
    frame = ttk.Frame(root, padding=20)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="Не удалось прочитать настройки", style="Section.TLabel").pack(anchor="w")
    ttk.Label(
        frame,
        text="Файл не перезаписан. Проверьте доступ к нему или выберите сохранённую копию настроек этой учётной записи. Перед восстановлением исходный файл будет сохранён рядом.",
        wraplength=width - 54,
    ).pack(anchor="w", pady=12)
    result = tk.StringVar()
    error = tk.StringVar()
    ttk.Label(frame, textvariable=error, wraplength=width - 54).pack(anchor="w")
    actions = ttk.Frame(frame)
    actions.pack(side="bottom", fill="x")

    def restore() -> None:
        source = filedialog.askopenfilename(
            parent=root,
            title="Выберите копию настроек FLURUX",
            filetypes=[("Настройки", "*.json *.bak"), ("Все файлы", "*.*")],
        )
        if not source:
            return
        try:
            restore_copy(path, Path(source))
        except (ValueError, OSError, TypeError, RecursionError):
            error.set("Копия не подошла. Проверьте файл и учётную запись Windows.")
            return
        result.set("retry")

    retry = ttk.Button(actions, text="Повторить", command=lambda: result.set("retry"))
    retry.pack(side="left")
    ttk.Button(actions, text="Выбрать копию…", command=restore).pack(side="left", padx=8)
    ttk.Button(actions, text="Выйти", command=lambda: result.set("close")).pack(side="right")
    root.protocol("WM_DELETE_WINDOW", lambda: result.set("close"))
    retry.focus_set()
    root.wait_variable(result)
    frame.destroy()
    return result.get() == "retry"
