"""One in-window service report shared by both desktop modes."""

import threading
import tkinter as tk
from dataclasses import replace
from datetime import datetime
from queue import SimpleQueue
from tkinter import ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import Settings
from route_manager.diagnostics import DEFAULT_UDP
from route_manager.flurux_checks import FAMILIES, Checks, Reading, check_labels, service_checks
from route_manager.flurux_comparison import Comparison, compare, comparison_summary
from route_manager.flurux_policy import MODE, Policy
from route_manager.flurux_service_report import ReviewScope
from route_manager.stability_gui import StabilityPanel
from route_manager.theme import ACCENT, DANGER, HERO, PANEL, NeonFrame

if TYPE_CHECKING:
    from route_manager.gui import App


class ServicePanel(ttk.Frame):
    """Inspect the active direct connection without restarting it or touching Tor."""

    def __init__(self, parent: ttk.Frame, app: "App") -> None:
        super().__init__(parent, padding=(6, 4))
        self.app = app
        self.busy = False
        self.cfg: Settings | None = None
        self.queue: SimpleQueue[Reading | bool] = SimpleQueue()
        self.rows: list[Reading] = []
        self.scope: ReviewScope | None = None
        self.reference: tuple[Reading, ...] = ()
        self.reference_options: Checks | None = None
        self.last_options: Checks | None = None
        self.reference_time = ""
        self.finished = ""
        self.differences: list[Comparison] = []
        self.steps: tuple[str, ...] = ()
        self.copy_timer: str | None = None
        self.media = tk.StringVar()
        self.udp = tk.StringVar(value=DEFAULT_UDP)
        self.family = tk.StringVar()
        self.summary = tk.StringVar()
        self.detail = tk.StringVar()
        self.flags: dict[str, tk.BooleanVar] = {}
        self.boxes: dict[str, ttk.Checkbutton] = {}
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)

        top = ttk.Frame(self)
        top.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        ttk.Button(top, text="← Назад", command=self.back).pack(side="left")
        title = ttk.Label(top, text="Диагностика сервисов", style="Section.TLabel")
        title.pack(side="left", padx=10)
        top.bind(
            "<Configure>",
            lambda e: title.configure(
                text="Диагностика" if e.width < 880 else "Диагностика сервисов"
            ),
        )
        self.go = ttk.Button(top, text="Проверить", style="Primary.TButton", command=self.start)
        self.go.pack(side="right")
        self.abort = ttk.Button(top, text="Отменить", command=self._cancel)

        form = NeonFrame(self, surface=PANEL, gold=False, cut=12)
        form.grid(row=1, column=0, sticky="ew")
        body = form.body
        body.columnconfigure(1, weight=1)
        fields = ttk.Frame(body, style="Card.TFrame")
        fields.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        for key, text in (
            ("web", "Сайты"),
            ("video", "Видео"),
            ("voice", "Голос · UDP"),
            ("quic", "HTTP/3"),
        ):
            self.flags[key] = tk.BooleanVar()
            self.boxes[key] = ttk.Checkbutton(
                fields,
                text=text,
                variable=self.flags[key],
                style="Simple.TCheckbutton",
                command=self._fields,
            )
            self.boxes[key].pack(side="left", padx=(0, 10))
        self.pick = named(
            ttk.Combobox(fields, textvariable=self.family, width=21, state="readonly"), "Версия IP"
        )
        self.pick.pack(side="right")
        ttk.Label(fields, text="IP", style="CardMuted.TLabel").pack(side="right", padx=7)
        self.link_label = ttk.Label(body, text="Сегменты", style="Card.TLabel")
        self.link_label.grid(row=1, column=0, sticky="w", padx=(0, 10))
        self.links = named(
            ttk.Entry(body, textvariable=self.media, show="•", width=20, exportselection=False),
            "От двух до шести HTTPS-ссылок на сегменты через пробел",
        )
        self.links.grid(row=1, column=1, sticky="ew", pady=2)
        self.server_label = ttk.Label(body, text="Сервер STUN", style="Card.TLabel")
        self.server_label.grid(row=2, column=0, sticky="w", padx=(0, 10))
        self.server = named(ttk.Entry(body, textvariable=self.udp, width=20), "Сервер STUN и порт")
        self.server.grid(row=2, column=1, sticky="ew", pady=2)
        self.hint = ttk.Label(body, style="CardMuted.TLabel", wraplength=690, justify="left")
        self.hint.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        self.hint.bind(
            "<Configure>", lambda e: self.hint.configure(wraplength=max(180, e.width - 6))
        )

        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, sticky="ew", pady=5)
        bar.columnconfigure(0, weight=1)
        named(
            ttk.Label(bar, textvariable=self.summary, style="Meta.TLabel", width=1),
            "Ход и итог проверки",
        ).grid(row=0, column=0, sticky="ew")
        self.progress = named(
            ttk.Progressbar(
                bar, style="Checks.Horizontal.TProgressbar", mode="determinate", length=195
            ),
            "Выполнено проверок",
        )
        self.progress.grid(row=0, column=1, columnspan=3, sticky="ew", pady=11)
        self.progress.grid_remove()
        self.pin = ttk.Button(bar, text="Закрепить A", command=self._pin, state="disabled")
        self.pin.grid(row=0, column=1)
        self.toggle = ttk.Button(bar, text="Сравнить A/B", command=self._toggle, state="disabled")
        self.toggle.grid(row=0, column=2, padx=5)
        self.copy = ttk.Button(bar, text="Копировать отчёт", command=self._copy, state="disabled")
        self.copy.grid(row=0, column=3)
        results = ttk.Frame(self)
        results.grid(row=3, column=0, sticky="nsew")
        results.columnconfigure(0, weight=1)
        results.rowconfigure(0, weight=1)
        self.table = named(
            ttk.Treeview(results, show="headings", selectmode="browse", height=4),
            "Результаты проверки сервисов",
        )
        self._columns()
        self.table.tag_configure("Сбой", foreground=DANGER)
        self.table.tag_configure("Частично", foreground=ACCENT)
        self.table.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(results, orient="vertical", command=self.table.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scroll.set)
        self.table.bind("<<TreeviewSelect>>", self._select)
        self.table.bind("<<Copy>>", self._copy)
        footer = NeonFrame(self, surface=HERO, gold=True, cut=10)
        footer.grid(row=4, column=0, sticky="ew", pady=(7, 0))
        ttk.Label(footer.body, text="ZAPRET-FLURUX  /  БЕЗ TOR", style="Kicker.TLabel").pack(
            anchor="w"
        )
        details = named(
            ttk.Label(
                footer.body,
                textvariable=self.detail,
                justify="left",
                wraplength=690,
                style="Hero.TLabel",
            ),
            "Пояснение к результату",
        )
        details.pack(fill="x", pady=(4, 0))
        details.bind("<Configure>", lambda e: details.configure(wraplength=max(180, e.width - 6)))
        self.long = StabilityPanel(self)
        self.long_button = ttk.Button(top, text="Длительный тест", command=self.long.open)
        self.long_button.pack(side="right", padx=5)

    def available(self) -> bool:
        """Return whether the current session has a ready Zapret-FLURUX engine."""
        app = self.app
        return bool(
            not app.admin
            and not app.closing
            and app.session
            and not app.session.stop.is_set()
            and "zapret" in app.ready_engines
            and "zapret" in app.pending
            and app.running_settings
            and app.running_settings.flow_profile == MODE
            and app.running_settings.mode in ("zapret", "both")
        )

    def open(self) -> None:
        """Display targets and wait for an explicit start before contacting any endpoint."""
        app = self.app
        if not self.available() or app.diagnostics.busy or app.check_running:
            return
        self.cfg = app.running_settings
        assert self.cfg
        p = Policy.read(self.cfg.flurux_options)
        self.preview = p.youtube
        self.enabled = {"web": p.web, "quic": p.quic and p.web, "video": p.web, "voice": p.voice}
        pinned = self.reference_options
        for key, flag in self.flags.items():
            checked = getattr(pinned, key) if pinned else (key != "video" or p.youtube)
            flag.set(self.enabled[key] and checked)
        family = self.cfg.ip_family
        self.pick.configure(
            values=tuple(FAMILIES.values()) if family == "both" else (FAMILIES[family],)
        )
        self.family.set(FAMILIES[pinned.family if pinned and family == "both" else family])
        self.udp.set(pinned.udp if pinned and self.flags["voice"].get() else DEFAULT_UDP)
        self._reset()
        self.summary.set("Выберите проверки")
        self.detail.set("Проверки используют активный профиль. Звонок проверьте в Discord.")
        if self.reference:
            self._show_reference()
        app.simple.pack_forget()
        app.help.tabs.pack_forget()
        self.pack(fill="both", expand=True)
        self._fields()
        self.go.focus_set()

    def refresh(self) -> None:
        """Disable new tests while the active profile changes or stops."""
        if self.cfg and not self.busy:
            ready = self.available() and self.cfg is self.app.running_settings
            self.long_button.state(["!disabled" if ready else "disabled"])
            self.go.state(
                ["!disabled" if ready and any(f.get() for f in self.flags.values()) else "disabled"]
            )
            if not ready:
                self.detail.set("Сеанс прерван. Дождитесь подключения или вернитесь назад.")

    def hide(self) -> None:
        """Cancel an unfinished test on navigation and forget temporary links."""
        if self.long.winfo_manager():
            self.long.leave()
        if self.busy:
            self.app.diagnostics.cancel.set()
        self.media.set("")
        self.udp.set("")
        self.cfg = None
        self.pack_forget()

    def back(self) -> None:
        """Restore the user's original tab and focus."""
        if self.long.winfo_manager():
            self.long.go_back()
            return
        self.app._show_mode()
        if self.app.dumb_mode.get():
            self.app.simple.service_button.focus_set()
        else:
            self.app.flurux.service_button.focus_set()

    def _reset(self) -> None:
        self._restore_copy()
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        self.last_options = None
        self.finished = ""
        self.differences.clear()
        self._columns()
        self.pin.state(["disabled"])
        self.toggle.state(["disabled"])
        self.toggle.configure(text="Сравнить A/B")
        self.copy.state(["disabled"])

    def _columns(self) -> None:
        titles: tuple[str, ...]
        widths: tuple[int, ...]
        if self.differences:
            titles = (
                "Проверка",
                "IP",
                f"A · {self.reference_time}",
                f"B · {self.finished}",
                "B − A",
            )
            widths = (188, 66, 124, 124, 136)
        else:
            titles = ("Проверка", "Сеть", "Результат", "Измерение")
            widths = (224, 78, 158, 156)
        self.table.configure(columns=tuple(str(i) for i in range(len(titles))))
        for i, (title, width) in enumerate(zip(titles, widths, strict=True)):
            self.table.heading(str(i), text=title, anchor="w")
            self.table.column(str(i), width=width, minwidth=55)

    def _counts(self) -> str:
        ok = sum(r.status == "Успешно" for r in self.rows)
        skipped = sum(r.status in ("Пропущено", "Не измерено") for r in self.rows)
        if len(self.rows) == skipped:
            return f"Без измерения {skipped}"
        return f"Успешно {ok} из {len(self.rows) - skipped}  ·  Без измерения {skipped}"

    def _pin(self) -> None:
        if self.busy:
            return
        if self.reference:
            self.reference = ()
            self.reference_options = None
            self.reference_time = ""
            self.pin.configure(text="Закрепить A")
            self.go.configure(text="Проверить")
            self.toggle.state(["disabled"])
            if self.differences:
                self._toggle()
            self.pin.state(
                [
                    "!disabled"
                    if self.finished and any(r.comparable for r in self.rows)
                    else "disabled"
                ]
            )
            if self.finished:
                self.summary.set(self._counts())
            self.detail.set("Замер A сброшен. Можно закрепить новый результат.")
        elif self.finished and any(r.comparable for r in self.rows):
            self.reference = tuple(self.rows)
            self.reference_options = self.last_options
            self.reference_time = self.finished
            self._show_reference()

    def _show_reference(self) -> None:
        self.rows = list(self.reference)
        self.last_options = self.reference_options
        self.finished = self.reference_time
        self.pin.configure(text="Сбросить A")
        self.pin.state(["!disabled"])
        self.copy.state(["!disabled"])
        self.go.configure(text="Проверить B")
        self._render(select_first=False)
        self.summary.set(f"A · {self.reference_time} · закреплён")
        if not any(flag.get() for flag in self.flags.values()):
            self.detail.set(
                "Для проверок из A нужен другой профиль. Выберите задачи или сбросьте A."
            )
        elif self.flags["voice"].get() and not self.udp.get():
            self.detail.set(
                "Введите прежний адрес и порт STUN. Для сравнения нужны одинаковые цели."
            )
        else:
            self.detail.set(
                "Смените сеть или повторите замер здесь. Нажмите «Проверить B» с теми же целями. "
                "Замер A останется в памяти до сброса или выхода из FLURUX."
            )

    def _render(self, *, select_first: bool = True) -> None:
        self.table.delete(*self.table.get_children())
        self._columns()
        if self.differences:
            for i, pair in enumerate(self.differences):
                self.table.insert("", "end", iid=str(i), values=pair.columns)
        else:
            for i, row in enumerate(self.rows):
                self._insert(i, row)
        if self.table.get_children():
            self.table.focus("0")
            if select_first:
                self.table.selection_set("0")
                self._select()

    def _insert(self, idx: int, row: Reading) -> None:
        self.table.insert(
            "",
            "end",
            iid=str(idx),
            values=(row.name, row.family, row.status, row.value),
            tags=(row.status,),
        )

    def _toggle(self) -> None:
        selected = self.table.selection()
        target = self.table.item(selected[0], "values")[:2] if selected else ()
        self._restore_copy()
        if self.differences:
            self.differences.clear()
            self.toggle.configure(text="Сравнить A/B")
            self.summary.set(self._counts())
        elif self.reference and self.finished:
            self.differences = compare(self.reference, self.rows)
            self.toggle.configure(text="Результаты B")
            self.summary.set(comparison_summary(self.differences))
        self._render()
        if target:
            for item in self.table.get_children():
                if self.table.item(item, "values")[:2] == target:
                    self.table.selection_set(item)
                    self.table.focus(item)
                    self.table.see(item)
                    self._select()
                    break

    def _fields(self) -> None:
        self.long_button.state(["disabled" if self.busy or not self.available() else "!disabled"])
        for k, box in self.boxes.items():
            box.state(["!disabled" if self.enabled[k] and not self.busy else "disabled"])
        for k, entry, label in (
            ("video", self.links, self.link_label),
            ("voice", self.server, self.server_label),
        ):
            if self.flags[k].get():
                label.grid()
                entry.grid()
            else:
                label.grid_remove()
                entry.grid_remove()
            entry.state(["!disabled" if self.flags[k].get() and not self.busy else "disabled"])
        self.pick.state(["disabled" if self.busy else "!disabled"])
        selected = any(flag.get() for flag in self.flags.values())
        self.go.state(
            [
                "disabled"
                if self.busy
                or not selected
                or not self.available()
                or self.cfg is not self.app.running_settings
                else "!disabled"
            ]
        )
        if self.busy:
            self.long_button.pack_forget()
            self.abort.configure(text="Отменить", state="normal")
            self.abort.pack(side="right", padx=6)
            for button in (self.pin, self.toggle, self.copy):
                button.grid_remove()
            self.progress.grid()
        else:
            self.abort.pack_forget()
            self.long_button.pack(side="right", padx=5)
            self.abort.state(["disabled"])
            self.progress.grid_remove()
            for button in (self.pin, self.toggle, self.copy):
                button.grid()
        hints = []
        if not selected:
            hints.append("Выберите хотя бы одну проверку.")
        if self.flags["video"].get():
            hints.append("2–6 HTTPS-ссылок через пробел, до 1 МиБ на сегмент.")
            if self.preview:
                hints.append("Без ссылок — только превью.")
        if self.flags["voice"].get():
            hints.append("STUN измеряет потери и задержку UDP.")
        self.hint.configure(
            text=" ".join(hints)
            or "Проверяются разрешённые адреса из активных правил без перехода по ссылкам."
        )

    def start(self) -> None:
        """Snapshot the current scope and share the route diagnostics cancellation guard."""
        diag = self.app.diagnostics
        if (
            diag.busy
            or self.app.check_running
            or not self.available()
            or not self.cfg
            or self.cfg is not self.app.running_settings
        ):
            return
        opts = Checks(
            web=self.flags["web"].get(),
            video=self.flags["video"].get(),
            voice=self.flags["voice"].get(),
            quic=self.flags["quic"].get(),
            udp=self.udp.get(),
            media=self.media.get() if self.flags["video"].get() else "",
            family=next(k for k, v in FAMILIES.items() if v == self.family.get()),
        )
        try:
            self.steps = check_labels(opts.validate(self.cfg), opts)
        except ValueError as exc:
            self.detail.set(str(exc))
            return
        self.media.set("")
        self._reset()
        session = self.app.session
        self.scope = session.review_scope if session and session.zapret_ready.is_set() else None
        # Keep the choices made at start, never temporary URLs or a custom STUN address.
        self.last_options = replace(
            opts,
            media="",
            udp=DEFAULT_UDP if not opts.voice or opts.udp.strip() == DEFAULT_UDP else "",
        )
        diag.cancel.clear()
        diag.busy = diag.uses_active = self.busy = True
        diag.active_advanced = False
        self.app.advanced.diagnosing = True
        self._fields()
        self.app._refresh_controls()
        self._progress()
        self.abort.focus_set()
        self.detail.set("Результаты появятся по мере проверки. Выберите строку для подробностей.")
        threading.Thread(target=self._work, args=(self.cfg, opts, diag.cancel), daemon=True).start()

    def _attach(self) -> str:
        session = self.app.session
        if not self.scope:
            return ""
        if (
            session is None
            or session.review_scope is not self.scope
            or not session.zapret_ready.is_set()
            or not self.available()
            or self.cfg is not self.app.running_settings
            or any(row.route_changed for row in self.rows)
        ):
            return " · Изменилась сеть или сеанс"
        run = self.scope.collect(self.rows)
        if not run:
            return " · Нет сопоставимых данных для итога"
        if self.app.flurux.history.attach_services(self.scope, run):
            return " · Добавлено в «Итог»"
        return ""

    def _progress(self) -> None:
        done, total = len(self.rows), len(self.steps)
        self.progress.configure(value=done, maximum=max(1, total))
        if done < total:
            self.summary.set(f"{done + 1} из {total}  ·  {self.steps[done]}")

    def _cancel(self) -> None:
        if self.busy:
            self.app.diagnostics.cancel.set()
            self.abort.configure(text="Остановка…", state="disabled")
            self.summary.set("Останавливаем проверку…")

    def _work(self, cfg: Settings, opts: Checks, stop: threading.Event) -> None:
        from route_manager.component_status import Stage
        from route_manager.route_trace import Attempt

        complete = False
        attempt = Attempt(self.app.incidents, "flurux", "active", family=opts.family)
        try:
            with attempt.watch(stop):
                attempt.update(Stage.CHECK, ready=True)
                results = set()
                for result in service_checks(cfg, opts, stop):
                    attempt.service(result.name, result.status)
                    if result.status in ("Сбой", "Успешно", "Частично"):
                        results.add(result.status)
                    self.queue.put(result)
                attempt.outcome = (
                    "cancelled"
                    if stop.is_set()
                    else "skipped"
                    if not results
                    else "success"
                    if results == {"Успешно"}
                    else "failed"
                    if results == {"Сбой"}
                    else "partial"
                )
            complete = True
        except InterruptedError:
            pass
        except (OSError, ValueError):
            self.queue.put(
                Reading("Параметры", "—", "Сбой", "—", "Проверьте домен и настройки профиля.")
            )
        finally:
            self.queue.put(complete)

    def poll(self) -> None:
        """Publish results on the Tk thread and release controls on every exit path."""
        self.long.poll()
        if not self.busy:
            return
        diag = self.app.diagnostics
        if not self.available() or self.app.running_settings is not self.cfg:
            diag.cancel.set()
        while not self.queue.empty():
            row = self.queue.get_nowait()
            if isinstance(row, bool):
                self.busy = diag.busy = diag.uses_active = self.app.advanced.diagnosing = False
                restore_focus = self.focus_get() == self.abort
                self._fields()
                self.app._refresh_controls()
                if restore_focus and self.winfo_ismapped():
                    (self.table if self.rows else self.go).focus_set()
                if self.rows:
                    self.copy.state(["!disabled"])
                if self.reference:
                    self.pin.state(["!disabled"])
                if diag.cancel.is_set():
                    self.summary.set("Остановлено · результаты неполные")
                elif not row:
                    self.summary.set("Проверка не завершена")
                elif self.rows:
                    self.finished = datetime.now().strftime("%H:%M:%S")
                    self.summary.set(self._counts())
                    if self.reference:
                        self.toggle.state(["!disabled"])
                        self._toggle()
                    elif any(r.comparable for r in self.rows):
                        self.pin.state(["!disabled"])
                    self.summary.set(self.summary.get() + self._attach())
                self.scope = None
                if not self.rows:
                    self.summary.set("Остановлено" if diag.cancel.is_set() else "Нет измерений")
                    self.detail.set("Измерений нет. Проверьте соединение и выбранные задачи.")
                return
            if diag.cancel.is_set():
                continue
            idx = len(self.rows)
            self.rows.append(row)
            self._insert(idx, row)
            if not self.table.selection():
                self.table.selection_set(str(idx))
                self.table.focus(str(idx))
                self._select()
            self._progress()

    def _select(self, event: object = None) -> None:
        selected = self.table.selection()
        if selected:
            idx = int(selected[0])
            self.detail.set(
                self.differences[idx].detail if self.differences else self.rows[idx].detail
            )

    def _restore_copy(self) -> None:
        if self.copy_timer is not None:
            self.after_cancel(self.copy_timer)
            self.copy_timer = None
        self.copy.configure(text="Копировать отчёт")

    def _copy(self, event: object = None) -> str:
        if self.busy or not self.rows:
            return "break"
        self._restore_copy()
        lines = ["FLURUX · " + self.summary.get()]
        if self.differences:
            lines.append(f"A · {self.reference_time}   B · {self.finished}   Изменение B − A")
            lines.extend(" | ".join((*pair.columns, pair.detail)) for pair in self.differences)
        else:
            lines.extend(
                " · ".join((r.name, r.family, r.status, r.value, r.detail)) for r in self.rows
            )
        try:
            self.app._copy("\n".join(lines))
        except tk.TclError:
            self.detail.set("Буфер обмена недоступен. Повторите копирование.")
        else:
            self.copy.configure(text="Скопировано")
            self.copy_timer = self.after(1800, self._restore_copy)
        return "break"
