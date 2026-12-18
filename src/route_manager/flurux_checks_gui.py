"""One in-window service report shared by both desktop modes."""

import threading
import tkinter as tk
from queue import SimpleQueue
from tkinter import ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import Settings
from route_manager.diagnostics import DEFAULT_UDP
from route_manager.flurux_checks import FAMILIES, Checks, Reading, service_checks
from route_manager.flurux_policy import MODE, Policy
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
        self.queue: SimpleQueue[Reading | None] = SimpleQueue()
        self.rows: list[Reading] = []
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
        ttk.Label(top, text="Диагностика сервисов", style="Section.TLabel").pack(
            side="left", padx=12
        )
        self.go = ttk.Button(top, text="Проверить", style="Primary.TButton", command=self.start)
        self.go.pack(side="right")
        self.abort = ttk.Button(
            top, text="Отменить", command=app.diagnostics.cancel.set, state="disabled"
        )
        self.abort.pack(side="right", padx=6)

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
        ttk.Label(fields, text="Версия IP", style="CardMuted.TLabel").pack(side="right", padx=7)
        ttk.Label(body, text="Сегменты", style="Card.TLabel").grid(
            row=1, column=0, sticky="w", padx=(0, 10)
        )
        self.links = named(
            ttk.Entry(body, textvariable=self.media, show="•", width=20, exportselection=False),
            "От двух до шести HTTPS-ссылок на сегменты через пробел",
        )
        self.links.grid(row=1, column=1, sticky="ew", pady=2)
        ttk.Label(body, text="Сервер STUN", style="Card.TLabel").grid(
            row=2, column=0, sticky="w", padx=(0, 10)
        )
        self.server = named(ttk.Entry(body, textvariable=self.udp, width=20), "Сервер STUN и порт")
        self.server.grid(row=2, column=1, sticky="ew", pady=2)
        self.hint = ttk.Label(body, style="CardMuted.TLabel", wraplength=690, justify="left")
        self.hint.grid(row=3, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        self.hint.bind(
            "<Configure>", lambda e: self.hint.configure(wraplength=max(180, e.width - 6))
        )

        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, sticky="ew", pady=5)
        ttk.Label(bar, textvariable=self.summary, style="Meta.TLabel").pack(side="left")
        self.copy = ttk.Button(bar, text="Копировать отчёт", command=self._copy, state="disabled")
        self.copy.pack(side="right")
        results = ttk.Frame(self)
        results.grid(row=3, column=0, sticky="nsew")
        results.columnconfigure(0, weight=1)
        results.rowconfigure(0, weight=1)
        columns = ("Проверка", "Сеть", "Результат", "Измерение")
        self.table = named(
            ttk.Treeview(results, columns=columns, show="headings", selectmode="browse", height=4),
            "Результаты проверки сервисов",
        )
        for key, width in zip(columns, (224, 78, 158, 156), strict=True):
            self.table.heading(key, text=key, anchor="w")
            self.table.column(key, width=width, minwidth=60)
        self.table.tag_configure("Сбой", foreground=DANGER)
        self.table.tag_configure("Частично", foreground=ACCENT)
        self.table.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(results, orient="vertical", command=self.table.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.table.configure(yscrollcommand=scroll.set)
        self.table.bind("<<TreeviewSelect>>", self._select)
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
        for key, flag in self.flags.items():
            flag.set(self.enabled[key] and (key != "video" or p.youtube))
        self.pick.configure(
            values=tuple(FAMILIES.values())
            if self.cfg.ip_family == "both"
            else (FAMILIES[self.cfg.ip_family],)
        )
        self.family.set(FAMILIES[self.cfg.ip_family])
        self.udp.set(DEFAULT_UDP)
        self._reset()
        self.summary.set("Выберите проверки для активного подключения.")
        self.detail.set(
            "Будут проверены выбранные сайты активного профиля. Для голоса измеряются потери и задержка UDP. Проверить сам звонок можно в Discord."
        )
        app.simple.pack_forget()
        app.help.tabs.pack_forget()
        self.pack(fill="both", expand=True)
        self._fields()
        self.go.focus_set()

    def refresh(self) -> None:
        """Disable new tests while the active profile changes or stops."""
        if self.cfg and not self.busy:
            ready = self.available() and self.cfg is self.app.running_settings
            self.go.state(["!disabled" if ready else "disabled"])
            if not ready:
                self.detail.set("Сеанс прерван. Дождитесь подключения или вернитесь назад.")

    def hide(self) -> None:
        """Cancel an unfinished test on navigation and forget temporary links."""
        if self.busy:
            self.app.diagnostics.cancel.set()
        self.media.set("")
        self.cfg = None
        self.pack_forget()

    def back(self) -> None:
        """Restore the user's original tab and focus."""
        self.app._show_mode()
        if self.app.dumb_mode.get():
            self.app.simple.service_button.focus_set()
        else:
            self.app.flurux.service_button.focus_set()

    def _reset(self) -> None:
        self.table.delete(*self.table.get_children())
        self.rows.clear()
        self.copy.state(["disabled"])

    def _fields(self) -> None:
        for k, box in self.boxes.items():
            box.state(["!disabled" if self.enabled[k] and not self.busy else "disabled"])
        for k, entry in (("video", self.links), ("voice", self.server)):
            entry.state(["!disabled" if self.flags[k].get() and not self.busy else "disabled"])
        self.pick.state(["disabled" if self.busy else "!disabled"])
        self.go.state(
            [
                "disabled"
                if self.busy or not self.available() or self.cfg is not self.app.running_settings
                else "!disabled"
            ]
        )
        self.abort.state(["!disabled" if self.busy else "disabled"])
        hints = []
        if self.flags["video"].get():
            hints.append("Видео · 2–6 HTTPS-ссылок через пробел, до 1 МиБ на сегмент.")
            if self.preview:
                hints.append("Без ссылок проверяется только превью YouTube.")
        if self.flags["voice"].get():
            hints.append("STUN на порту 3478 измеряет общую связь UDP вне голосовых портов.")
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
            opts.validate(self.cfg)
        except ValueError as exc:
            self.detail.set(str(exc))
            return
        self.media.set("")
        self._reset()
        diag.cancel.clear()
        diag.busy = diag.uses_active = self.busy = True
        diag.active_advanced = False
        self.app.advanced.diagnosing = True
        self._fields()
        self.app._refresh_controls()
        self.summary.set("Идёт проверка…")
        self.detail.set("Результаты появятся по мере проверки. Выберите строку для подробностей.")
        threading.Thread(target=self._work, args=(self.cfg, opts, diag.cancel), daemon=True).start()

    def _work(self, cfg: Settings, opts: Checks, stop: threading.Event) -> None:
        try:
            for result in service_checks(cfg, opts, stop):
                self.queue.put(result)
        except InterruptedError:
            pass
        except (OSError, ValueError):
            self.queue.put(
                Reading("Параметры", "—", "Сбой", "—", "Проверьте домен и настройки профиля.")
            )
        finally:
            self.queue.put(None)

    def poll(self) -> None:
        """Publish results on the Tk thread and release controls on every exit path."""
        if not self.busy:
            return
        diag = self.app.diagnostics
        if not self.available() or self.app.running_settings is not self.cfg:
            diag.cancel.set()
        while not self.queue.empty():
            row = self.queue.get_nowait()
            if row is None:
                self.busy = diag.busy = diag.uses_active = self.app.advanced.diagnosing = False
                self._fields()
                self.app._refresh_controls()
                if self.rows:
                    self.copy.state(["!disabled"])
                if diag.cancel.is_set():
                    self.summary.set("Остановлено · результаты неполные")
                if not self.rows:
                    self.summary.set("Остановлено" if diag.cancel.is_set() else "Нет измерений")
                    self.detail.set("Измерений нет. Проверьте соединение и выбранные задачи.")
                return
            if diag.cancel.is_set():
                continue
            idx = str(len(self.rows))
            self.rows.append(row)
            self.table.insert(
                "",
                "end",
                iid=idx,
                values=(row.name, row.family, row.status, row.value),
                tags=(row.status,),
            )
            if not self.table.selection():
                self.table.selection_set(idx)
                self._select()
            ok = sum(r.status == "Успешно" for r in self.rows)
            skipped = sum(r.status in ("Пропущено", "Не измерено") for r in self.rows)
            self.summary.set(
                f"Успешно {ok} из {len(self.rows) - skipped}  ·  Без измерения {skipped}"
                if len(self.rows) > skipped
                else f"Без измерения {skipped}"
            )

    def _select(self, event: object = None) -> None:
        selected = self.table.selection()
        if selected:
            self.detail.set(self.rows[int(selected[0])].detail)

    def _copy(self) -> None:
        lines = ["FLURUX · " + self.summary.get()]
        lines.extend(" · ".join((r.name, r.family, r.status, r.value, r.detail)) for r in self.rows)
        self.app._copy("\n".join(lines))
