"""Simplified connection workspace and an accessible, client-drawn title switch."""

import tkinter as tk
from dataclasses import replace
from tkinter import ttk
from typing import TYPE_CHECKING

from route_manager import flowseal_install as packages
from route_manager.accessibility import named
from route_manager.config import Settings, load_settings, save_settings
from route_manager.countries import REGIONS
from route_manager.exits import country
from route_manager.simple_mode import BRIDGES, PROFILES, ROUTES, SimpleOptions
from route_manager.theme import ACCENT, BG, EDGE, HERO, INK, INPUT, MUTED, TEXT, NeonFrame

if TYPE_CHECKING:
    from route_manager.gui import App
    from route_manager.runtime import Update


def _track(parent: tk.Misc, selected: bool) -> tk.PhotoImage:
    """Draw the two switch positions at the current Windows text scale."""
    scale = max(1.0, float(parent.tk.call("tk", "scaling")) * 0.75)
    radius = round(10 * scale)
    width = round(46 * scale)
    image = tk.PhotoImage(master=parent, width=width, height=2 * radius)
    mid = width - radius if selected else radius
    for y in range(2 * radius):
        v = (y + 0.5 - radius) ** 2
        for x in range(width):
            u = x + 0.5
            dist = (u - max(radius, min(width - radius, u))) ** 2 + v
            if dist > radius**2:
                continue
            fill = ACCENT if selected else EDGE if dist > (radius - scale) ** 2 else INPUT
            if (u - mid) ** 2 + v <= (radius - 3 * scale) ** 2:
                fill = INK if selected else TEXT
            image.put(fill, (x, y))
    return image


class ModeSwitch(ttk.Checkbutton):
    """Native checked state, focus and Space support with a sliding visual indicator."""

    def __init__(self, parent: ttk.Frame, app: "App") -> None:
        style = ttk.Style(parent)
        name = "Mode.TCheckbutton"
        style.layout(
            name, [("Checkbutton.focus", {"children": [("Checkbutton.label", {"sticky": "nswe"})]})]
        )
        style.configure(
            name, background=BG, foreground=MUTED, padding=(5, 4), font=("Segoe UI", 10, "bold")
        )
        style.map(
            name, foreground=[("selected", ACCENT), ("active", TEXT)], background=[("active", BG)]
        )
        self.off = _track(parent, False)
        self.on = _track(parent, True)
        super().__init__(
            parent,
            text="Dumb-mode  ",
            style=name,
            variable=app.dumb_mode,
            image=f"{self.off} selected {self.on}",
            compound="right",
            takefocus=True,
            command=app.toggle_mode,
            cursor="hand2",
        )
        named(self, "Dumb-mode · простой интерфейс")
        self.bind("<Return>", lambda _: self.invoke())
        self.bind("<ButtonPress-1>", self._begin)
        self.bind("<ButtonRelease-1>", self._end)
        self.press_x = 0

    def _begin(self, event: "tk.Event[tk.Misc]") -> None:
        self.press_x = event.x_root

    def _end(self, event: "tk.Event[tk.Misc]") -> str | None:
        delta = event.x_root - self.press_x
        if abs(delta) < 8:
            return None
        self.state(["!pressed"])
        if (delta > 0) != self.instate(["selected"]):
            self.invoke()
        return "break"


class SimplePanel(ttk.Notebook):
    """Show two pages backed by the same session, download and exit managers as the full UI."""

    def __init__(self, parent: ttk.Frame, app: "App", saved: Settings) -> None:
        super().__init__(parent, style="Main.TNotebook")
        named(self, "Dumb-mode")
        self.app = app
        options = SimpleOptions.read(saved.simple_options)
        self.request: Settings | None = None
        self.installing = False
        self.route = tk.StringVar(value=ROUTES[options.route])
        self.active_route = tk.StringVar()
        self.advanced_busy = False
        self.bridge = tk.StringVar(value=BRIDGES[options.bridge])
        self.profile = tk.StringVar(value=options.profile)
        self.voice = tk.BooleanVar(value=options.voice)
        self.quic = tk.BooleanVar(value=options.quic)
        self.watch = tk.BooleanVar(value=options.watch)
        self.region = tk.StringVar(value=REGIONS.get(app.exit_country, app.exit_country))
        self.state_text = tk.StringVar()
        self.summary = tk.StringVar()
        self.route_hint = tk.StringVar()
        self.current = tk.StringVar()
        self.message = tk.StringVar()
        self.home = ttk.Frame(self, padding=(5, 6))
        self.settings = ttk.Frame(self, padding=(5, 6))
        self.add(self.home, text="Подключение")
        self.add(self.settings, text="Параметры")
        self.enable_traversal()
        self._build_home()
        self._build_settings()
        self.route.trace_add("write", lambda *_: self.refresh())

    def _build_home(self) -> None:
        page = self.home
        page.columnconfigure((0, 1), weight=1, uniform="simple")
        page.rowconfigure(0, weight=1)
        frame = NeonFrame(page, surface=HERO, cut=18)
        frame.grid(row=0, column=0, columnspan=2, sticky="nsew", pady=(0, 10))
        hero = frame.body
        hero.columnconfigure(0, weight=6, uniform="hero")
        hero.columnconfigure(1, weight=5, uniform="hero")
        hero.rowconfigure(0, weight=1)
        text = ttk.Frame(hero, style="Hero.TFrame", padding=(18, 5))
        text.grid(row=0, column=0, sticky="ew")
        ttk.Label(text, text="СОСТОЯНИЕ ПОДКЛЮЧЕНИЯ", style="Kicker.TLabel").pack(anchor="w")
        named(
            ttk.Label(text, textvariable=self.state_text, style="HeroTitle.TLabel"),
            "Состояние подключения",
        ).pack(anchor="w", pady=(4, 1))
        self._paragraph(text, self.summary, "Hero.TLabel")
        bar = ttk.Frame(text, style="Hero.TFrame")
        bar.pack(anchor="w", pady=(11, 0))
        self.action = ttk.Button(bar, style="Primary.TButton", command=self.toggle_connection)
        self.action.pack(side="left")
        self.browser = ttk.Button(
            bar, text="Открыть Edge", command=lambda: self.app.open_edge(simple=True)
        )
        self.browser.pack(side="left", padx=7)
        art = tk.Canvas(
            hero, bg=HERO, height=1, width=1, highlightthickness=0, borderwidth=0, takefocus=False
        )
        art.grid(row=0, column=1, sticky="nsew")
        image = art.create_image(0, 0, image=self.app.route_art)
        art.bind("<Configure>", lambda e: art.coords(image, e.width / 2, e.height / 2))

        left = self.app._card(page, "Что подключить", row=1, column=0, padding=(0, 0, 5, 0))
        self.route_box = self._choice(left, self.route, tuple(ROUTES.values()), "Что подключить")
        self._paragraph(left, self.route_hint, "CardMuted.TLabel")
        self.check = ttk.Button(left, text="Проверить подключение", command=self.probe)
        self.check.pack(anchor="w", pady=(8, 0))
        self.exit_frame = ttk.Frame(page)
        self.exit_frame.grid(row=1, column=1, sticky="nsew", padx=(5, 0))
        self.exit_frame.columnconfigure(0, weight=1)
        self.exit_frame.rowconfigure(0, weight=1)
        right = self.app._card(self.exit_frame, "Страна выхода")
        self.picker = self._choice(right, self.region, tuple(REGIONS.values()), "Страна выхода")
        self.picker.configure(state="normal", postcommand=self._filter, height=12)
        self.picker.bind("<FocusIn>", lambda _: self.picker.selection_range(0, "end"))
        self.picker.bind(
            "<Return>", lambda _: self.change_ip() if self.app.tor_ready else self.save_country()
        )
        self._paragraph(right, self.current, "CardMuted.TLabel")
        actions = ttk.Frame(right, style="Card.TFrame")
        actions.pack(anchor="w", pady=(8, 0))
        self.rotate = ttk.Button(actions, text="Сменить IP", command=self.change_ip)
        self.rotate.pack(side="left")
        self.same = ttk.Button(
            actions, text="Другой IP здесь", command=lambda: self.change_ip(same=True)
        )
        self.same.pack(side="left", padx=(5, 0))
        self.media_frame = ttk.Frame(page)
        self.media_frame.grid(row=1, column=1, sticky="nsew", padx=(5, 0))
        self.media_frame.columnconfigure(0, weight=1)
        self.media_frame.rowconfigure(0, weight=1)
        media = self.app._card(self.media_frame, "Видео и связь")
        self.media = tk.StringVar()
        self._paragraph(media, self.media, "Card.TLabel")
        ttk.Button(media, text="Изменить параметры", command=self.show_settings).pack(
            anchor="w", pady=(10, 0)
        )
        status = named(
            ttk.Label(
                page,
                textvariable=self.message,
                style="Muted.TLabel",
                wraplength=740,
                justify="left",
            ),
            "Результат",
        )
        status.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(7, 0))
        status.bind("<Configure>", lambda e: status.configure(wraplength=max(200, e.width - 6)))

    @staticmethod
    def _choice(
        parent: ttk.Frame, var: tk.StringVar, values: tuple[str, ...], label: str
    ) -> ttk.Combobox:
        box = named(
            ttk.Combobox(parent, textvariable=var, values=values, state="readonly", width=12), label
        )
        box.pack(fill="x", pady=(10, 4))
        return box

    @staticmethod
    def _paragraph(parent: ttk.Frame, value: tk.StringVar | str, style: str) -> None:
        label = ttk.Label(parent, style=style, wraplength=320, justify="left")
        if isinstance(value, str):
            label.configure(text=value)
        else:
            label.configure(textvariable=value)
        label.pack(anchor="w", fill="x", pady=(5, 0))
        label.bind("<Configure>", lambda e: label.configure(wraplength=max(140, e.width - 4)))

    def _build_settings(self) -> None:
        page = self.settings
        page.columnconfigure((0, 1), weight=1, uniform="prefs")
        page.rowconfigure(1, weight=1)
        ttk.Label(page, text="Параметры подключения", style="Section.TLabel").grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(4, 14)
        )
        left = self.app._card(page, "Браузер со сменой IP", row=1, column=0, padding=(0, 0, 5, 0))
        self._paragraph(left, "Подключение к сети Tor", "Card.TLabel")
        self._choice(left, self.bridge, tuple(BRIDGES.values()), "Подключение к сети Tor")
        self._paragraph(
            left,
            "Если обычное подключение не работает, попробуйте мост Snowflake. Для своего моста выберите «Как в полном режиме».",
            "CardMuted.TLabel",
        )
        self._paragraph(
            left,
            "После подключения нажмите «Открыть Edge». Новый IP действует в этом окне браузера. Для смены IP в текущей стране нажмите «Другой IP здесь».",
            "CardMuted.TLabel",
        )
        right = self.app._card(page, "YouTube и Discord", row=1, column=1, padding=(5, 0, 0, 0))
        self._paragraph(right, "Способ подключения", "Card.TLabel")
        self._choice(right, self.profile, PROFILES, "Способ подключения YouTube и Discord")
        for name, var in (
            ("Голосовой чат Discord", self.voice),
            ("Учитывать QUIC / HTTP/3", self.quic),
            ("Повторять подбор при сбоях", self.watch),
        ):
            ttk.Checkbutton(right, text=name, variable=var, style="Simple.TCheckbutton").pack(
                anchor="w", pady=(6, 0)
            )
        self._paragraph(
            right,
            "Автоподбор сравнивает три способа на YouTube. При включённом контроле сайт проверяется раз в минуту. Два сбоя запускают новый подбор.",
            "CardMuted.TLabel",
        )
        footer = ttk.Frame(page)
        footer.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(12, 0))
        ttk.Button(footer, text="Готово", style="Primary.TButton", command=self.save_options).pack(
            side="left"
        )
        ttk.Button(footer, text="По умолчанию", command=self.defaults).pack(side="left", padx=6)
        ttk.Label(
            footer, text="Изменения применятся при следующем подключении.", style="Muted.TLabel"
        ).pack(side="right")

    def options(self) -> SimpleOptions:
        """Return a validated selection for the next connection."""
        route = next(k for k, v in ROUTES.items() if self.route.get() == v)
        bridge = next(k for k, v in BRIDGES.items() if self.bridge.get() == v)
        return SimpleOptions(
            route, bridge, self.profile.get(), self.voice.get(), self.quic.get(), self.watch.get()
        )

    def show_settings(self) -> None:
        """Open compact preferences and help without revealing full-mode tabs."""
        self.select(self.settings)  # type: ignore[no-untyped-call]

    def defaults(self) -> None:
        """Reset only the preferences on the current page."""
        defaults = SimpleOptions()
        self.bridge.set(BRIDGES[defaults.bridge])
        self.profile.set(defaults.profile)
        self.quic.set(defaults.quic)
        self.voice.set(defaults.voice)
        self.watch.set(defaults.watch)

    def save_options(self) -> None:
        """Save only simplified preferences and return to the main screen."""
        self.select(self.home)  # type: ignore[no-untyped-call]
        try:
            path = self.app.settings_path
            save_settings(
                path, replace(load_settings(path), simple_options=self.options().encode())
            )
            self.message.set("Параметры сохранены. Они применятся при следующем подключении.")
        except (ValueError, OSError) as exc:
            self.message.set(str(exc))
        self.refresh()

    def _filter(self) -> None:
        query = self.region.get().strip().casefold()
        names = tuple(REGIONS.values())
        if query and not any(query == label.casefold() for label in names):
            names = tuple(
                name
                for code, name in REGIONS.items()
                if query in name.casefold() or query == code.lower()
            )
        self.picker.configure(values=names)

    def _region(self) -> str:
        value = country(self.region.get())
        if value not in REGIONS:
            raise ValueError("Выберите страну в списке или укажите её код, например DE.")
        return value

    def save_country(self) -> None:
        """Store a country without rotating any running connection."""
        if self.app.pending:
            return
        try:
            self.app.apply_exit(self._region(), True)
            self.message.set("Страна сохранена для следующего подключения.")
        except (OSError, ValueError) as exc:
            self.message.set(str(exc))

    def change_ip(self, *, same: bool = False) -> None:
        """Rotate a verified exit, optionally retaining the current country and Auto preference."""
        app = self.app
        exits = app.session.exits if app.session and app.tor_ready else None
        if not exits or not exits.current:
            return
        try:
            app.apply_exit(exits.current.country if same else self._region(), not same)
            self.message.set("Подбираем новый IP…")
        except (ValueError, OSError) as exc:
            self.message.set(str(exc))

    def probe(self) -> None:
        """Use the session's actual route for a bounded connectivity check."""
        if self.app.tor_ready:
            self.app.check(True, identity=True)
        elif "zapret" in self.app.ready_engines:
            self.app.check(False, site="https://www.youtube.com/")
        if self.app.check_running:
            self.message.set("Проверяем подключение…")

    def toggle_connection(self) -> None:
        """Start the selected template or cancel all stages of its preparation."""
        app = self.app
        if app.pending or app.downloading or self.request:
            app.stop()
            return
        if app.admin or app.closing or app.zapret.busy or app.advanced.busy or app.diagnostics.busy:
            return
        try:
            options = self.options()
            region = self._region() if options.route != "zapret" else app.exit_country
            saved = load_settings(app.settings_path)
            saved = replace(saved, simple_options=options.encode(), exit_country=region)
            save_settings(app.settings_path, saved)
            app.exit_country = region
            self.region.set(REGIONS.get(region, region))
            self.request = options.template(saved, region, app.tor.get().strip())
            self.message.set("")
            self.advance()
        except (OSError, ValueError) as exc:
            self.request = None
            self.message.set(str(exc))
            self.refresh()

    def advance(self) -> None:
        """Resume only the original user request after each successful component download."""
        app = self.app
        draft = self.request
        if draft and (app.advanced.busy or app.diagnostics.busy or app.pending):
            self.cancel()
            self.message.set("Уже запущена другая операция. Завершите её и повторите подключение.")
            return
        if draft is None or app.closing or app.downloading or app.zapret.busy or app.pending:
            return
        if draft.mode != "zapret" and not draft.tor:
            if not app._get_tor():
                self.cancel()
                self.refresh()
            return
        if draft.mode != "tor" and not packages.chat_ready(
            packages.chat_base(packages.folder().parent)
        ):
            if app.zapret.checking:
                self.message.set("Дождитесь проверки обновлений. Загрузка начнётся автоматически.")
                self.refresh()
                return
            if self.installing:
                self.request = None
                self.installing = False
                self.message.set(
                    "Не удалось проверить базу 2.0.0. Откройте полный режим для восстановления."
                )
                self.refresh()
                return
            self.installing = True
            app.zapret.operate("install-chat")
            return
        self.request = None
        self.installing = False
        self.message.set("")
        app.start(draft, simple=True)

    def cancel(self) -> None:
        """Clear the continuation before a late download event can resume it."""
        if self.installing:
            self.app.zapret.cancel.set()
        if self.request:
            self.message.set("Подключение отменено.")
        self.request = None
        self.installing = False

    def event(self, event: "Update") -> None:
        """Keep the simplified status synchronized with the shared worker queue."""
        if event.kind == "component-feed-done" and self.request:
            self.advance()
        elif self.installing and event.kind in (
            "component-ok",
            "component-error",
            "component-progress",
        ):
            self.message.set(event.message)
            if event.kind == "component-ok":
                self.advance()
            elif event.kind == "component-error":
                self.cancel()
                self.message.set(event.message)
        elif event.kind in ("check", "exit", "download-error"):
            self.message.set(event.message)
        elif event.kind == "log" and event.engine in self.app.expected_engines:
            state = str(self.app.status[event.engine].cget("text"))
            if state.startswith(("Ошибка", "Запуск отменён")) or (
                event.engine == "zapret" and "подбор" in event.message.lower()
            ):
                self.message.set(event.message[:260])
        elif (
            event.kind == "done"
            and self.app.session
            and self.app.session.stop.is_set()
            and not self.app.pending
        ):
            self.message.set("Подключение остановлено.")
        if self.app.dumb_mode.get() and event.kind not in (
            "log",
            "status",
            "component-feed-progress",
        ):
            self.refresh()

    def refresh(self) -> None:
        """Display actual readiness and exit information, never a guessed public address."""
        app = self.app
        self.advanced_busy = app.advanced.busy
        live = bool(app.pending)
        active = live or app.downloading or bool(self.request)
        stopping = (app.downloading and app.download_stop.is_set()) or (
            live and app.session and app.session.stop.is_set()
        )
        ready = live and app.expected_engines == app.ready_engines and not stopping
        mode = (
            app.running_settings.mode
            if live and app.running_settings
            else self.request.mode
            if self.request
            else self.options().route
        )
        tor = mode != "zapret"
        state = "Отключено"
        detail = (
            "Выберите страну или оставьте автоматический подбор."
            if tor
            else "Выберите подключение для видео и голосового чата."
        )
        if stopping:
            state, detail = "Остановка", "Завершаем подключение…"
        elif app.downloading:
            state, detail = "Загрузка", str(app.status["tor"].cget("text"))
        elif self.request:
            state, detail = (
                "Подготовка",
                "Установка компонентов. Подтвердите запрос Windows."
                if self.installing
                else "Проверяем компоненты…",
            )
        elif live:
            if ready and (not tor or app.tor_ready):
                state = "Подключено"
                detail = (
                    "Откройте Edge, чтобы использовать выбранный IP."
                    if tor
                    else "Откройте YouTube или Discord как обычно."
                )
            elif app.expected_engines - app.pending:
                state, detail = (
                    "Частично",
                    "Один из компонентов остановился. Отключитесь и повторите попытку.",
                )
            else:
                state = "Подключение"
                waiting = next(
                    (
                        k
                        for k in ("tor", "zapret")
                        if k in app.pending and k not in app.ready_engines
                    ),
                    "tor",
                )
                detail = (
                    str(app.status[waiting].cget("text")) if not ready else "Подбираем новый IP…"
                )
        elif app.advanced.busy:
            detail = "Остановите маршрут в разделе «Каскады» полного режима."
        elif app.zapret.busy or app.diagnostics.busy:
            detail = "Дождитесь завершения операции в полном режиме."
        elif app.overview.get() == "Ошибка маршрута":
            state, detail = "Нет связи", "Проверьте подключение к интернету или измените параметры."
        self.state_text.set(state)
        self.summary.set(detail)
        busy = bool(app.closing or app.zapret.busy or app.advanced.busy or app.diagnostics.busy)
        self.action.configure(
            text=(
                "Отключиться"
                if live and (ready or app.expected_engines - app.pending)
                else "Отменить"
            )
            if active
            else "Подключиться",
            state="disabled" if stopping or app.closing or (not active and busy) else "normal",
        )
        self.route_box.configure(
            state="disabled" if active else "readonly",
            textvariable=self.active_route if live and app.running_settings else self.route,
        )
        if live and app.running_settings:
            self.active_route.set(
                ROUTES[mode]
                if app.return_mode is not None
                else {
                    "both": "Zapret + Tor",
                    "tor": "Tor",
                    "zapret": "Zapret",
                    "cascade": "Tor через WebTunnel",
                }.get(mode, mode)
            )
            self.route_hint.set(
                "Сменить сценарий можно после отключения."
                if app.return_mode is not None
                else "Сеанс запущен в полном режиме."
            )
        else:
            self.route_hint.set(
                {
                    "tor": "IP изменится только в отдельном окне Edge через Tor.",
                    "zapret": "Для обычного браузера и Discord. Ваш IP останется прежним.",
                    "both": "Новый IP в отдельном Edge. YouTube и Discord работают также в обычных приложениях.",
                }.get(mode, "Подключение через Tor.")
            )
        if tor:
            self.media_frame.grid_remove()
            self.exit_frame.grid()
        else:
            self.exit_frame.grid_remove()
            self.media_frame.grid()
            self.media.set(
                "YouTube и Discord · без смены IP\n"
                + (
                    "Настройки действующего сеанса смотрите в полном режиме."
                    if live
                    else self.profile.get()
                    + " · "
                    + ("с голосовым чатом" if self.voice.get() else "без голосового чата")
                )
            )
        if tor and not self.browser.winfo_manager():
            self.browser.pack(side="left", padx=7)
        elif not tor:
            self.browser.pack_forget()
        self.browser.configure(state="normal" if app.tor_ready else "disabled")
        exits = app.session.exits if live and app.tor_ready and app.session else None
        current = exits.current if exits else None
        self.current.set(
            (
                REGIONS.get(current.country, current.country)
                + " · "
                + current.ip
                + f" · {current.ms:.0f} мс"
            )
            if current
            else "IP появится после проверки выхода Tor."
            if active
            else "Введите страну или её код, например DE."
        )
        can_change = bool(current and not busy and not app.check_running)
        self.picker.configure(state="normal" if not active or can_change else "disabled")
        self.rotate.configure(state="normal" if can_change else "disabled")
        self.same.configure(state="normal" if can_change else "disabled")
        self.check.configure(
            state="normal"
            if ready
            and (not tor or app.tor_ready)
            and not app.check_running
            and not app.diagnostics.busy
            else "disabled"
        )
