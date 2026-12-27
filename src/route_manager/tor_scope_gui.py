"""Tor scope editor shared by the WPF workspace and the native settings window."""

import tkinter as tk
from dataclasses import replace
from time import strftime
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import load_settings, save_settings
from route_manager.editor_view import EditorDialog, EditorList
from route_manager.security import unlock_network
from route_manager.theme import ACCENT, BG, INK, INPUT, TEXT
from route_manager.tor_audit import Audit, Finding, audit
from route_manager.tor_bundle import packaged_tor
from route_manager.tor_compare import RoutePlan
from route_manager.tor_preview import preview
from route_manager.tor_ru import bundled
from route_manager.tor_scope import SCOPES, Targets, TorScope, ru_networks
from route_manager.tor_tun import interface_snapshot
from route_manager.tor_video import TorVideo
from route_manager.windows import system_curl

if TYPE_CHECKING:
    from route_manager.gui import App

_HINTS = {
    "local": "Укажите SOCKS5 в программе или откройте Edge через FLURUX. Системные маршруты Windows остаются прежними.",
    "device": "Весь перехваченный TCP идёт через Tor. Списки программ, сайтов и сетей РФ отключены.",
    "include": "Совпадает программа ИЛИ адрес — через Tor. Остальной трафик идёт напрямую.",
    "exclude": "Совпадает программа ИЛИ адрес — напрямую, с вашим IP. Остальной TCP идёт через Tor.",
}


class ScopeChild(EditorDialog):
    """Open a nested view over the current scope editor."""

    def __init__(self, owner: "ScopeDialog", title: str) -> None:
        super().__init__(owner.app.root, background=BG)
        self.owner = owner
        owner.requested_selection = None
        self.title(f"FLURUX · {title}")
        self.transient(owner)
        self.bind("<Escape>", lambda _: self.destroy())

    def destroy(self) -> None:
        """Return the keyboard and modal grab to the unchanged draft."""
        super().destroy()
        if not self.inline and self.owner.winfo_exists():
            self.owner.grab_set()
            self.owner.selection.focus_set()


class WindowsDialog(ScopeChild):
    """Show the current OS route independently from the unsaved rule preview."""

    def __init__(self, owner: "ScopeDialog") -> None:
        super().__init__(owner, "Маршруты Windows")
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure((0, 1), weight=1, uniform="routes")
        body.rowconfigure(0, weight=1)
        left = owner.app._card(body, "Выбор Windows", padding=(0, 0, 5, 0))
        right = owner.app._card(body, "Текущий сеанс", column=1, padding=(5, 0, 0, 0))

        def row(parent: ttk.Frame, text: str = "", *, muted: bool = False) -> ttk.Label:
            widget = ttk.Label(
                parent,
                text=text,
                style="CardMuted.TLabel" if muted else "Card.TLabel",
                wraplength=320,
            )
            widget.pack(anchor="w", fill="x", pady=(5, 4))
            return widget

        row(left, "Адаптер FLURUX-Tor", muted=True)
        self.adapter = row(left)
        row(left, "IPv4 · 1.1.1.1", muted=True)
        self.ipv4 = row(left)
        row(left, "IPv6 · 2606:4700:4700::1111", muted=True)
        self.ipv6 = row(left)
        ttk.Separator(left).pack(fill="x", pady=8)
        self.stamp = row(left, muted=True)
        self.active = row(right)
        self.explain = row(right, muted=True)
        ttk.Separator(right).pack(fill="x", pady=8)
        row(
            right,
            "Запросов к сайтам и DNS нет. Снимок показывает два контрольных адреса. Он не проверяет защиту Windows и трафик отдельных программ.",
            muted=True,
        )
        row(
            right, "Для расчёта по несохранённым спискам выберите «Проверить правило…».", muted=True
        )
        actions = ttk.Frame(body)
        actions.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(10, 0))
        self.refresh = ttk.Button(
            actions, text="Обновить снимок", command=self._refresh, style="Primary.TButton"
        )
        self.refresh.pack(side="left")
        ttk.Button(actions, text="К спискам", command=self.destroy).pack(side="right")
        self._refresh()
        self.grab_set()
        self.refresh.focus_set()

    def _refresh(self) -> None:
        app = self.owner.app
        snapshot = interface_snapshot()
        adapter = snapshot.adapter
        problem = snapshot.issue()
        text = "Найден" if adapter.index else "Не найден"
        if adapter.error:
            text = f"Недоступен · код Windows {adapter.error}"
        self.adapter.configure(text=text)
        self.ipv4.configure(text=snapshot.ipv4.label(adapter.index))
        self.ipv6.configure(text=snapshot.ipv6.label(adapter.index))
        self.stamp.configure(text=f"Снимок от {strftime('%H:%M:%S')} · по местному времени")
        session = app.session
        if not session or "tor" not in app.pending:
            status = "Нет активного сеанса TOR"
            help_text = "Без системного TOR Windows может выбрать обычный интерфейс. Это ожидаемо."
        elif session.scope.mode == "local":
            status = "Режим SOCKS5"
            help_text = "При локальном подключении путь задаёт программа. Системный адаптер TOR не требуется."
        elif session.stop.is_set():
            status = "Остановка TOR"
            help_text = "Дождитесь завершения сеанса и обновите снимок."
        elif problem:
            status = "Системный маршрут не подтверждён"
            help_text = "Если подключение ещё выполняется, дождитесь его завершения. Затем проверьте другие VPN и обновите снимок."
        elif app.tor_ready and session.tun_identity == snapshot.identity:
            status = "Оба маршрута выбраны"
            help_text = "При последней проверке Tor Project подтвердил выход контрольного приложения. Сейчас новый запрос не выполнялся."
        else:
            status = "Ожидается подтверждение выхода"
            help_text = "Windows выбрала адаптер TOR для обоих адресов. Дождитесь результата проверки выхода."
        self.active.configure(text=status)
        self.explain.configure(text=help_text)


class PreviewDialog(ScopeChild):
    """Check a draft in isolation without persisting the example destination."""

    def __init__(self, owner: "ScopeDialog", draft: TorScope) -> None:
        super().__init__(owner, "Проверка правила TOR")
        self.draft = draft
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure((0, 1), weight=1, uniform="preview")
        body.rowconfigure(0, weight=1)
        left = owner.app._card(body, "Пример подключения", padding=(0, 0, 5, 0))
        right = owner.app._card(body, "Результат по черновику", column=1, padding=(5, 0, 0, 0))

        def label(parent: ttk.Frame, title: str, style: str = "CardMuted.TLabel") -> ttk.Label:
            item = ttk.Label(parent, text=title, style=style, wraplength=310)
            item.pack(anchor="w", fill="x", pady=(6, 3))
            return item

        def entry(title: str, default: str = "") -> tk.StringVar:
            label(left, title)
            value = tk.StringVar(self, default)
            box = named(ttk.Entry(left, textvariable=value, width=38), title)
            box.pack(fill="x")
            value.trace_add("write", self._reset)
            return value

        self.program = entry("Программа · имя.exe или полный путь")
        ttk.Button(left, text="Выбрать EXE…", command=self._pick_exe).pack(anchor="w", pady=(4, 0))
        self.domain = entry("Домен без https://")
        self.ip = entry("IP сайта · IPv4 или IPv6")
        label(left, "Протокол")
        self.transport_box = named(
            ttk.Combobox(left, state="readonly", values=("TCP", "UDP / QUIC")), "Протокол"
        )
        self.transport_box.current(0)
        self.transport_box.pack(fill="x")
        self.transport_box.bind("<<ComboboxSelected>>", self._reset)
        self.port = entry("Порт назначения", "443")
        label(right, SCOPES[draft.mode])
        self.verdict = label(right, "", "Card.TLabel")
        self.reasons = label(right, "")
        self.limits = label(right, "")
        self.ru_alert = label(right, "", "Card.TLabel")
        ttk.Separator(right).pack(fill="x", pady=8)
        if draft.mode in ("include", "exclude"):
            label(right, "Для выбора правила достаточно совпадения программы или адреса.")
        if draft.mode != "local":
            label(
                right,
                "DNS на порту 53 идёт через Tor. На пути через Tor FLURUX блокирует остальной UDP, включая QUIC. Если браузер скрывает имя сайта, доменное правило может не сработать.",
            )
        label(
            right,
            "Фактическое соединение не проверено. Расчёт не отправляет запросов и не сохраняет пример.",
        )
        actions = ttk.Frame(body)
        actions.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(8, 0))
        ttk.Button(
            actions, text="Рассчитать маршрут", command=self._evaluate, style="Primary.TButton"
        ).pack(side="left")
        self.omit_ips = ttk.Button(
            actions, text="Отключить сети РФ в черновике", command=self._omit_ips
        )
        self.omit_ips.pack(side="left", padx=8)
        self._reset()
        ttk.Button(actions, text="К спискам", command=self.destroy).pack(side="right")
        self.bind("<Return>", lambda _: self._evaluate())
        self.grab_set()

    def _pick_exe(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="Программа для проверки", filetypes=[("Программы Windows", "*.exe")]
        )
        if path:
            self.program.set(path.replace("/", "\\"))

    def _reset(self, *_args: object) -> None:
        self.verdict.configure(text="Введите данные и нажмите «Рассчитать маршрут».")
        self.reasons.configure(text="")
        self.limits.configure(text="")
        self.ru_alert.configure(text="")
        self.omit_ips.configure(state="disabled")

    def _evaluate(self) -> None:
        try:
            probe = str(system_curl()) if self.program.get().lower().endswith("curl.exe") else ""
            tor = packaged_tor()
            bypass = [str(tor)]
            if self.owner.app.shown_transport != "direct":
                bypass.append(str(tor.parent / "pluggable_transports/lyrebird.exe"))
            decision = preview(
                self.draft,
                program=self.program.get(),
                domain=self.domain.get(),
                ip=self.ip.get(),
                port=self.port.get().strip(),
                protocol="tcp" if self.transport_box.current() == 0 else "udp",
                probe=probe,
                bypass=tuple(bypass),
            )
        except (ValueError, OSError) as exc:
            self._reset()
            self.verdict.configure(text=str(exc)[:180])
            return
        self.omit_ips.configure(state="normal" if decision.ru_network else "disabled")
        self.ru_alert.configure(
            text="Адрес входит в сети РФ. Другие сайты на этом IP тоже могут открыться напрямую. Можно отключить сети и оставить настройки доменов."
            if decision.ru_network
            else ""
        )
        self.verdict.configure(text=decision.summary())
        self.reasons.configure(text="\n".join(decision.reasons))
        self.limits.configure(
            text="Для уточнения укажите " + ", ".join(decision.missing) + "."
            if decision.missing
            else ""
        )

    def _omit_ips(self) -> None:
        if self.omit_ips.instate(["disabled"]):
            return
        self.owner.nets.set(False)
        self.draft = replace(self.draft, ru_ips=False)
        message = "Сети РФ выключены в черновике. Настройки доменов не изменились."
        self.owner.note.configure(text=message + " Нажмите «Сохранить» для следующего подключения.")
        self._evaluate()
        self.ru_alert.configure(text=message)


class AuditDialog(ScopeChild):
    """Inspect one draft and optionally remove repeated tokens before saving."""

    PAGE = 30

    def __init__(self, owner: "ScopeDialog", scope: TorScope, result: Audit) -> None:
        super().__init__(owner, "Проверка списков TOR")
        self.scope = scope
        self.original = result
        self.result = result
        self.page = 0
        self.rows: list[Finding] = []
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure((0, 1), weight=1, uniform="audit")
        body.rowconfigure(0, weight=1)
        left = owner.app._card(body, "Проверка списков", padding=(0, 0, 5, 0))
        right = owner.app._card(body, "Разбор записи", column=1, padding=(5, 0, 0, 0))

        def label(parent: ttk.Frame, style: str = "CardMuted.TLabel") -> ttk.Label:
            item = ttk.Label(parent, style=style, wraplength=338)
            item.pack(fill="x", anchor="w", pady=(4, 4))
            return item

        self.summary = label(left, "Card.TLabel")
        self.category = named(
            ttk.Combobox(
                left,
                state="readonly",
                values=("Все замечания", "Ошибки", "Охват", "Перекрытия", "Повторы"),
            ),
            "Фильтр проверки списков",
        )
        self.category.current(0)
        self.category.pack(fill="x", pady=(0, 6))
        self.category.bind("<<ComboboxSelected>>", lambda _: self._show(0))
        box = ttk.Frame(left, style="Card.TFrame")
        box.pack(fill="both", expand=True)
        self.listing = named(
            EditorList(
                box,
                command=self._details,
                exportselection=False,
                width=42,
                height=10,
                background=INPUT,
                foreground=TEXT,
                selectbackground=ACCENT,
                selectforeground=INK,
                font=("Segoe UI", 10),
                relief="flat",
                highlightcolor=ACCENT,
                highlightbackground=INPUT,
            ),
            "Замечания по списку",
        )
        scroll = ttk.Scrollbar(box, command=self.listing.yview)
        scroll.pack(side="right", fill="y")
        self.listing.configure(yscrollcommand=scroll.set)
        self.listing.pack(fill="both", expand=True)
        nav = ttk.Frame(left, style="Card.TFrame")
        nav.pack(fill="x", pady=(5, 0))
        self.prev = ttk.Button(nav, text="Назад", command=lambda: self._show(self.page - 1))
        self.prev.pack(side="left")
        self.counter = ttk.Label(nav, style="CardMuted.TLabel")
        self.counter.pack(side="left", padx=8)
        self.next = ttk.Button(nav, text="Далее", command=lambda: self._show(self.page + 1))
        self.next.pack(side="left")
        self.title_row = label(right, "Card.TLabel")
        self.location = label(right)
        self.value = label(right, "Card.TLabel")
        self.explain = label(right)
        ttk.Separator(right).pack(fill="x", pady=7)
        direction = (
            "Напрямую при совпадении программы или адреса."
            if scope.mode == "exclude"
            else "При совпадении TCP идёт через Tor. UDP блокируется."
        )
        label(right, "Card.TLabel").configure(text=SCOPES[scope.mode])
        label(right).configure(text=direction)
        label(right).configure(
            text="Очистка оставит первую запись. Перекрытия и встроенные правила сохранятся."
        )
        self.note = ttk.Label(body, style="Meta.TLabel", wraplength=740)
        self.note.grid(row=1, column=0, columnspan=2, sticky="w", pady=8)
        actions = ttk.Frame(body)
        actions.grid(row=2, column=0, columnspan=2, sticky="ew")
        self.clean = ttk.Button(
            actions, text="Убрать повторы", command=self._clean, style="Primary.TButton"
        )
        self.clean.pack(side="left")
        self.undo = ttk.Button(actions, text="Отменить очистку", command=self._undo)
        self.undo.pack(side="left", padx=8)
        self.jump = ttk.Button(actions, text="Перейти к записи", command=self._jump)
        self.jump.pack(side="left")
        ttk.Button(actions, text="К спискам", command=self.destroy).pack(side="right")
        self._render(
            "Проверен текущий черновик. Изменения вступят в силу только после сохранения и нового подключения."
        )
        self.grab_set()
        self.category.focus_set()

    def _render(self, message: str) -> None:
        errors = sum(f.category == "Ошибки" for f in self.result.findings)
        repeats = sum(f.category == "Повторы" for f in self.result.findings)
        self.summary.configure(
            text=f"Записей {self.result.count}   ·   Ошибок {errors}   ·   Повторов {repeats}"
        )
        self.clean.configure(state="normal" if repeats else "disabled")
        self.undo.configure(state="disabled" if self.result is self.original else "normal")
        self.note.configure(text=message)
        self.category.current(0)
        self._show(0)

    def _show(self, page: int) -> None:
        selected = self.category.get() if self.category.current() > 0 else ""
        items = [f for f in self.result.findings if not selected or f.category == selected]
        pages = max(1, (len(items) + self.PAGE - 1) // self.PAGE)
        self.page = min(max(0, page), pages - 1)
        self.rows = items[self.page * self.PAGE : (self.page + 1) * self.PAGE]
        self.listing.delete(0, "end")
        if self.rows:
            self.listing.insert("end", *(row.caption for row in self.rows))
            self.listing.selection_set(0)
            self.listing.activate(0)
            self.listing.see(0)
        self.prev.configure(state="normal" if self.page else "disabled")
        self.next.configure(state="normal" if self.page + 1 < pages else "disabled")
        self.counter.configure(text=f"{self.page + 1} / {pages}   ·   Всего {len(items)}")
        self._details()

    def _details(self) -> None:
        picks = self.listing.curselection()  # type: ignore[no-untyped-call]
        self.jump.configure(state="normal" if picks and picks[0] < len(self.rows) else "disabled")
        if picks and picks[0] < len(self.rows):
            finding = self.rows[picks[0]]
            self.title_row.configure(text=f"{finding.category} · {finding.title}")
            self.location.configure(text=finding.rule.location)
            raw = finding.rule.raw if finding.rule.value else ""
            self.value.configure(text=raw if len(raw) <= 112 else raw[:52] + "…" + raw[-52:])
            self.explain.configure(text=finding.explanation)
        else:
            self.title_row.configure(
                text="По фильтру нет замечаний" if self.result.findings else "Замечаний нет"
            )
            self.location.configure(text="")
            self.value.configure(text="")
            self.explain.configure(
                text="Для конкретного подключения выберите «Проверить правило…» в окне маршрутизации."
            )

    def _jump(self) -> None:
        picks = self.listing.curselection()  # type: ignore[no-untyped-call]
        if not picks or picks[0] >= len(self.rows):
            return
        rule = self.rows[picks[0]].rule
        field = self.owner.programs if rule.kind == "program" else self.owner.sites
        text = field.get("1.0", "end-1c")
        start = sum(map(len, text.splitlines(keepends=True)[: rule.line - 1])) + rule.column - 1
        size = len(rule.raw)
        if text[start : start + size] != rule.raw:
            self.note.configure(text="Список изменился. Повторите проверку.")
            return
        self.owner.requested_selection = (field, start, size)
        self.destroy()
        if not self.inline:
            first = f"1.0 + {start} chars"
            field.focus_set()
            field.tag_remove("sel", "1.0", "end")
            field.tag_add("sel", first, f"{first} + {size} chars")
            field.mark_set("insert", first)
            field.see(first)

    def _replace(self, target: Targets) -> None:
        for box, text in ((self.owner.programs, target.programs), (self.owner.sites, target.sites)):
            box.delete("1.0", "end")
            box.insert("1.0", text)
        self.owner._capture()
        self.owner.note.configure(
            text="Списки в черновике. Нажмите «Сохранить», чтобы применить их при следующем подключении."
        )

    def _clean(self) -> None:
        if self.result is not self.original:
            return
        target = self.original.cleaned()
        try:
            draft = (
                replace(self.scope, exclude=target)
                if self.scope.mode == "exclude"
                else replace(self.scope, include=target)
            )
            result = audit(draft)
        except (OSError, ValueError) as exc:
            self.note.configure(text=str(exc)[:200])
            return
        self._replace(target)
        self.result = result
        self._render(
            f"Повторов убрано · {self.original.count - result.count}. Черновик изменён. Можно отменить очистку до возврата к спискам."
        )

    def _undo(self) -> None:
        self._replace(self.original.source)
        self.result = self.original
        self._render("Исходный черновик восстановлен. Настройки на диске не изменились.")


class ComparisonDialog(ScopeChild):
    """Compare local copies of the active, saved and proposed policy."""

    def __init__(self, owner: "ScopeDialog") -> None:
        super().__init__(owner, "Сравнение настроек TOR")
        self.draft = RoutePlan(owner._draft(), owner._video(), owner.recheck.get())
        app = owner.app
        self.saved = RoutePlan(app.scope, app.video, app.tor_recheck)
        self.live: RoutePlan | None = None
        session = app.session
        if session and "tor" in app.pending and app.running_settings and not session.stop.is_set():
            self.live = RoutePlan(
                session.scope, TorVideo.read(app.running_settings.tor_video), session.tor_recheck
            )
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure((0, 1), weight=1, uniform="views")
        body.rowconfigure(1, weight=1)
        self.views: list[tuple[str, RoutePlan | None, RoutePlan]] = []
        stored = None if app.scope_error else self.saved
        if self.live:
            if stored:
                self.views.append(("Сеанс и сохранённые", self.live, stored))
            self.views.append(("Сеанс и черновик", self.live, self.draft))
        self.views.append(("Сохранённые и черновик", stored, self.draft))
        self.selector = named(
            ttk.Combobox(body, state="readonly", values=tuple(name for name, _, _ in self.views)),
            "Сравнить настройки",
        )
        self.selector.grid(row=0, column=0, sticky="ew", padx=(0, 6), pady=(0, 8))
        self.selector.current(0)
        self.selector.bind("<<ComboboxSelected>>", lambda _: self._render())
        context = (
            "Сеанс на момент открытия. Для обновления откройте это окно снова."
            if self.live
            else "Нет активного сеанса TOR. Сравните сохранённые данные и черновик."
        )
        ttk.Label(body, text=context, style="Muted.TLabel", wraplength=355).grid(
            row=0, column=1, sticky="w", padx=(8, 0)
        )
        self.headers = []
        self.details = []
        self.lists = []
        for column in (0, 1):
            panel = app._card(
                body,
                "Маршрут " + str(column + 1),
                row=1,
                column=column,
                padding=(5 if column else 0, 0, 0 if column else 5, 0),
            )
            header = ttk.Label(panel, style="Card.TLabel", wraplength=350)
            header.pack(fill="x", pady=(5, 2))
            self.headers.append(header)
            detail = ttk.Label(panel, style="CardMuted.TLabel", wraplength=350)
            detail.pack(fill="x", pady=(2, 6))
            self.details.append(detail)
            field = named(app._text(panel, 6), "Правила слева" if column == 0 else "Правила справа")
            field.pack(fill="both", expand=True)
            self.lists.append(field)
        self.diff = ttk.Label(body, style="Meta.TLabel", wraplength=790)
        self.diff.grid(row=2, column=0, columnspan=2, sticky="w", pady=(8, 3))
        try:
            stamp = bundled().manifest
            info = f"База РФ · RIPEstat · {stamp.query_time[:10]} · IPv4 {stamp.ipv4} · IPv6 {stamp.ipv6} · SHA-256 проверена"
        except ValueError as exc:
            info = str(exc)
        ttk.Label(body, text=info, style="Muted.TLabel", wraplength=790).grid(
            row=3, column=0, columnspan=2, sticky="w", pady=(2, 5)
        )
        ttk.Button(body, text="К спискам", command=self.destroy).grid(
            row=4, column=0, columnspan=2, sticky="w"
        )
        self._render()
        self.grab_set()
        self.selector.focus_set()

    def _render(self) -> None:
        _, left, right = self.views[self.selector.current()]
        for index, plan in enumerate((left, right)):
            if plan is None:
                title = "Сохранённые настройки повреждены"
                description = "Сравнение недоступно."
                text = "Проверьте и сохраните настройки TOR."
            else:
                source = (
                    "Сеанс"
                    if plan is self.live
                    else "Черновик"
                    if plan is self.draft
                    else "Сохранено"
                )
                title = source + " · " + SCOPES[plan.scope.mode]
                description = plan.description()
                text = plan.lists()
            self.headers[index].configure(text=title)
            self.details[index].configure(text=description)
            field = self.lists[index]
            field.configure(state="normal")
            field.delete("1.0", "end")
            field.insert("1.0", text)
            field.configure(state="disabled")
        message = "Повреждённые настройки нельзя использовать для сравнения."
        if left is not None:
            changes = left.differences(right)
            message = (
                "Отличаются · " + ", ".join(changes)
                if changes
                else "Для выбранных режимов настройки и тексты списков совпадают."
            )
        self.diff.configure(text=message)


class ScopeDialog(EditorDialog):
    """Keep include and exclude drafts separate while changing the selected scope."""

    def __init__(self, app: "App") -> None:
        super().__init__(app.root, background=BG)
        self.title("FLURUX · Маршрутизация TOR")
        self.transient(app.root)
        self.bind("<Escape>", lambda _: self.destroy())
        self.app = app
        self.policy = app.scope
        self.shown = ""
        self.drafts = {"include": self.policy.include, "exclude": self.policy.exclude}
        body = ttk.Frame(self, padding=12)
        body.pack(fill="both", expand=True)
        body.columnconfigure((0, 1), weight=1, uniform="routing")
        body.rowconfigure(0, weight=1)
        left = app._card(body, "TOR   /   Маршрут", padding=(0, 0, 5, 0))
        right = app._card(body, "Программы и адреса", column=1, padding=(5, 0, 0, 0))

        def label(parent: ttk.Frame, text: str) -> ttk.Label:
            item = ttk.Label(parent, text=text, style="CardMuted.TLabel", wraplength=335)
            item.pack(anchor="w", pady=(6, 4))
            return item

        label(left, "Что подключить через Tor")
        self.selection = named(
            ttk.Combobox(left, state="readonly", values=tuple(SCOPES.values())),
            "Область действия TOR",
        )
        self.selection.set(SCOPES[self.policy.mode])
        self.selection.pack(fill="x")
        self.selection.bind("<<ComboboxSelected>>", self._switch)
        self.hint = label(left, "")
        self.multiple = tk.BooleanVar(self, app.video.conflux == "1")
        self.path_mode = app.video.conflux
        path_controls = ttk.Frame(left, style="Card.TFrame")
        path_controls.pack(fill="x", pady=(6, 0))
        self.paths = ttk.Checkbutton(
            path_controls,
            text="Несколько путей · Conflux",
            variable=self.multiple,
            command=self._paths,
            style="Simple.TCheckbutton",
        )
        self.paths.pack(side="left")
        self.auto_paths = ttk.Button(path_controls, text="Авто", command=self._auto)
        self.auto_paths.pack(side="left", padx=(8, 0))
        self.info = label(left, "")
        self._show_paths()
        self.recheck = tk.BooleanVar(self, app.tor_recheck)
        self.retry = ttk.Checkbutton(
            left,
            text="Повторить проверку при смене маршрута",
            variable=self.recheck,
            style="Simple.TCheckbutton",
        )
        self.retry.pack(anchor="w", pady=(4, 0))
        self.domains = tk.BooleanVar(self, self.policy.ru_domains)
        self.nets = tk.BooleanVar(self, self.policy.ru_ips)
        label(left, "Исключения · напрямую")
        self.ru = []
        for title, flag in (
            ("Домены РФ и российские сервисы", self.domains),
            ("Сети РФ · IPv4 и IPv6", self.nets),
        ):
            check = ttk.Checkbutton(left, text=title, variable=flag, style="Simple.TCheckbutton")
            check.pack(anchor="w", pady=(3, 0))
            self.ru.append(check)
        label(right, "Программы · имя.exe или полный путь, по одной на строку")
        self.programs = named(app._text(right, 3), "Программы TOR")
        self.programs.pack(fill="both", expand=True)
        list_tools = ttk.Frame(right, style="Card.TFrame")
        list_tools.pack(fill="x", pady=(5, 0))
        self.add = ttk.Button(list_tools, text="Добавить EXE…", command=self._file)
        self.add.pack(side="left")
        self.review = ttk.Button(list_tools, text="Проверить списки…", command=self._review)
        self.review.pack(side="left", padx=(8, 0))
        ttk.Button(list_tools, text="Сравнить…", command=lambda: ComparisonDialog(self)).pack(
            side="left", padx=(8, 0)
        )
        label(
            right,
            "Домены, IP и сети · например, example.org или 192.0.2.0/24",
        )
        self.sites = named(app._text(right, 3), "Сайты и сети TOR")
        self.sites.pack(fill="both", expand=True)
        label(
            right,
            "Домен включает поддомены. Если браузер скрывает имя, выберите программу. Исключение сети действует на все сайты с общим IP.",
        )
        self.note = ttk.Label(body, style="Meta.TLabel", wraplength=748)
        self.note.grid(row=1, column=0, columnspan=2, sticky="w", pady=8)
        actions = ttk.Frame(body)
        actions.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Button(actions, text="Сохранить", command=self.save, style="Primary.TButton").pack(
            side="left"
        )
        ttk.Button(actions, text="Проверить правило…", command=self._preview).pack(
            side="left", padx=(8, 0)
        )
        ttk.Button(actions, text="Маршруты Windows…", command=lambda: WindowsDialog(self)).pack(
            side="left", padx=(8, 0)
        )
        ttk.Button(actions, text="Снять блокировку TOR", command=self._unlock).pack(
            side="left", padx=10
        )
        ttk.Button(actions, text="Закрыть", command=self.destroy).pack(side="right")
        self._switch()
        if app.scope_error:
            self.note.configure(
                text="Сохранённые правила повреждены. Проверьте параметры и сохраните заново."
            )
        self.grab_set()
        self.selection.focus_set()

    def _unlock(self) -> None:
        if (
            "tor" in self.app.pending
            and self.app.session
            and self.app.session.scope.mode != "local"
        ):
            self.note.configure(
                text="Сначала остановите системный TOR. Затем проверьте состояние сети."
            )
            return
        if not messagebox.askyesno(
            "FLURUX · TOR",
            "Снять защиту после сбоя TOR? Windows сможет подключаться напрямую.",
            parent=self,
            default="no",
        ):
            return
        try:
            unlock_network(tor_only=True)
        except (OSError, ValueError) as exc:
            self.note.configure(text=str(exc)[:240])
            return
        self.note.configure(text="Блокировка TOR снята. Проверьте подключение.")

    def _paths(self) -> None:
        self.path_mode = "1" if self.multiple.get() else "0"
        self._show_paths()

    def _auto(self) -> None:
        self.multiple.set(False)
        self.path_mode = "auto"
        self._show_paths()

    def _video(self) -> TorVideo:
        return replace(self.app.video, conflux=self.path_mode)

    def _show_paths(self) -> None:
        self.auto_paths.configure(state="disabled" if self.path_mode == "auto" else "normal")
        self.info.configure(text=self._video().paths_label + " · число цепочек определяет Tor.")

    def _capture(self) -> None:
        if self.shown in self.drafts:
            self.drafts[self.shown] = Targets(
                self.programs.get("1.0", "end-1c"), self.sites.get("1.0", "end-1c")
            )

    def _switch(self, event: "tk.Event[tk.Misc] | None" = None) -> None:
        self.requested_selection = None
        self._capture()
        self.shown = tuple(SCOPES)[self.selection.current()]
        editable = self.shown in self.drafts
        target = self.drafts.get(self.shown, Targets())
        for box, text in ((self.programs, target.programs), (self.sites, target.sites)):
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("1.0", text)
            if not editable:
                box.configure(state="disabled")
        self.add.configure(state="normal" if editable else "disabled")
        self.review.configure(state="normal" if editable else "disabled")
        self.retry.configure(state="disabled" if self.shown == "local" else "normal")
        for check in self.ru:
            check.configure(state="normal" if self.shown == "exclude" else "disabled")
        self.hint.configure(text=_HINTS[self.shown])
        self.note.configure(
            text="Для чистого TOR. Другие маршруты используют свои настройки."
            if self.shown == "local"
            else "Для системного TOR нужен Full-STANDALONE. DNS идёт через Tor. При сбое прямой доступ останется заблокирован."
        )

    def _file(self) -> None:
        path = filedialog.askopenfilename(
            parent=self, title="Выберите приложение", filetypes=[("Программы Windows", "*.exe")]
        )
        if path:
            previous = self.programs.get("1.0", "end-1c")
            self.programs.insert(
                "end",
                ("\n" if previous and not previous.endswith("\n") else "")
                + path.replace("/", "\\"),
            )

    def _review(self) -> None:
        draft = self._draft()
        try:
            result = audit(draft)
        except (OSError, ValueError) as exc:
            self.note.configure(text=str(exc)[:240])
            return
        AuditDialog(self, draft, result)

    def _preview(self) -> None:
        try:
            draft = self._draft()
            draft.validate()
        except ValueError as exc:
            self.note.configure(text=str(exc)[:240])
            return
        PreviewDialog(self, draft)

    def _draft(self) -> TorScope:
        self._capture()
        return TorScope(
            self.shown,
            self.drafts["include"],
            self.drafts["exclude"],
            self.domains.get(),
            self.nets.get(),
        )

    def save(self) -> None:
        """Commit both routing lists, recovery and the shared Conflux preference together."""
        value = self._draft()
        video = self._video()
        try:
            value.validate()
            if value.mode == "exclude" and value.ru_ips:
                ru_networks()
            path = self.app.settings_path
            saved = load_settings(path)
            save_settings(
                path,
                replace(
                    saved,
                    tor_scope=value.encode(),
                    tor_video=video.encode(),
                    tor_recheck="on" if self.recheck.get() else "off",
                ),
            )
        except (ValueError, OSError) as exc:
            self.note.configure(text=str(exc)[:240])
            return
        self.app.scope = value
        self.app.tor_recheck = self.recheck.get()
        self.app.scope_error = ""
        self.app.video = video
        self.app._mode_changed()
        self.note.configure(
            text="Сохранено для следующего подключения. Текущий сеанс не изменён. Нажмите «Сравнить…»."
            if "tor" in self.app.pending
            else "Сохранено. Параметры применятся при следующем подключении TOR."
        )
