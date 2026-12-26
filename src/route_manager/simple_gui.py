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
from route_manager.flurux_policy import CHOICES, LABEL, MODE, Policy
from route_manager.recovery import MODES as RECOVERY_MODES
from route_manager.simple_mode import BRIDGES, PROFILES, ROUTES, SERVICES, SimpleOptions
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
        self.install_error = ""
        self.failed_operation = ""
        self.route = tk.StringVar(value=ROUTES[options.route])
        self.partial = False
        self.active_route = tk.StringVar()
        self.advanced_busy = False
        self.bridge = tk.StringVar(value=BRIDGES[options.bridge])
        self.profile = tk.StringVar(value=options.profile)
        self.services = tk.StringVar(value=SERVICES[options.services])
        self.voice = tk.BooleanVar(value=options.voice)
        self.no_voice = tk.BooleanVar(value=False)
        self.voice_boxes: list[ttk.Checkbutton] = []
        self.quic = tk.BooleanVar(value=options.quic)
        self.watch = tk.BooleanVar(value=options.watch)
        self.remember = tk.BooleanVar(value=options.remember)
        self.memory_boxes: list[ttk.Checkbutton] = []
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
        self.services.trace_add("write", self._sync_services)
        self.profile.trace_add("write", self._sync_services)
        self._sync_services()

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
        self.route_label = ttk.Label(text, style="Kicker.TLabel")
        self.route_label.pack(anchor="w")
        named(
            ttk.Label(text, textvariable=self.state_text, style="HeroTitle.TLabel"),
            "Состояние подключения",
        ).pack(anchor="w", pady=(4, 1))
        self._paragraph(text, self.summary, "Hero.TLabel")
        bar = ttk.Frame(text, style="Hero.TFrame")
        bar.pack(anchor="w", pady=(11, 0))
        self.action = ttk.Button(bar, style="Primary.TButton", command=self.toggle_connection)
        self.action.pack(side="left")
        self.why = ttk.Button(
            bar,
            text="Почему не работает?",
            command=lambda: self.app.show_incidents(self.failed_operation),
        )
        self.browser = ttk.Button(
            bar, text="Открыть Edge", command=lambda: self.app.open_edge(simple=True)
        )
        art = self.app.motion.canvas(hero)
        art.grid(row=0, column=1, sticky="nsew")

        left = self.app._card(page, "Что подключить", row=1, column=0, padding=(0, 0, 5, 0))
        self.route_box = self._choice(left, self.route, tuple(ROUTES.values()), "Что подключить")
        self.route_box.bind("<<ComboboxSelected>>", self._save_home)
        self.direct_frame = ttk.Frame(left, style="Card.TFrame")
        self._paragraph(self.direct_frame, self.route_hint, "CardMuted.TLabel")
        self.add_tor = ttk.Button(
            self.direct_frame,
            text="Добавить Tor для смены IP",
            command=lambda: self._switch("both"),
        )
        self.exit_frame = ttk.Frame(left, style="Card.TFrame")
        self._paragraph(self.exit_frame, "Страна выхода Tor", "Card.TLabel")
        self.picker = self._choice(
            self.exit_frame, self.region, tuple(REGIONS.values()), "Страна выхода"
        )
        self.picker.configure(state="normal", postcommand=self._filter, height=12)
        self.picker.bind("<FocusIn>", lambda _: self.picker.selection_range(0, "end"))
        self.picker.bind("<<ComboboxSelected>>", lambda _: self.save_country())
        self.picker.bind(
            "<Return>", lambda _: self.change_ip() if self.app.tor_ready else self.save_country()
        )
        self._paragraph(self.exit_frame, self.current, "CardMuted.TLabel")
        self.countries = ttk.Frame(self.exit_frame, style="Card.TFrame")
        self.shortcuts: dict[str, ttk.Radiobutton] = {}
        for col, code in enumerate(("", "US", "DE", "NL")):
            choice = ttk.Radiobutton(
                self.countries,
                text=REGIONS[code] if code else "Авто",
                variable=self.region,
                value=REGIONS[code],
                command=self.save_country,
                style="Country.TRadiobutton",
            )
            self.countries.columnconfigure(col, weight=1)
            choice.grid(row=0, column=col, sticky="ew", padx=(5 if col else 0, 0))
            self.shortcuts[code] = choice
        self.exit_actions = ttk.Frame(self.exit_frame, style="Card.TFrame")
        self.rotate = ttk.Button(self.exit_actions, text="Сменить IP", command=self.change_ip)
        self.rotate.pack(side="left")
        self.same = ttk.Button(
            self.exit_actions, text="Другой IP здесь", command=lambda: self.change_ip(same=True)
        )
        self.same.pack(side="left", padx=(5, 0))
        self.check = ttk.Button(self.exit_actions, text="Проверить IP", command=self.probe)
        self.check.pack(side="left", padx=(5, 0))

        right = self.app._card(page, LABEL, row=1, column=1, padding=(5, 0, 0, 0))
        self.offer = ttk.Frame(right, style="Card.TFrame")
        ttk.Button(self.offer, text="Маршрутизация TOR…", command=self.app.routing).pack(anchor="w")
        self._paragraph(
            self.offer,
            "YouTube и Discord в привычных приложениях. Ваш IP останется прежним.",
            "Card.TLabel",
        )
        self._paragraph(
            self.offer,
            "Можно включить отдельно или вместе с SOCKS5 через Tor.",
            "CardMuted.TLabel",
        )
        shortcuts = ttk.Frame(self.offer, style="Card.TFrame")
        shortcuts.pack(anchor="w", pady=(12, 0))
        self.only_flurux = ttk.Button(
            shortcuts, text="Только Zapret-FLURUX", command=lambda: self._switch("zapret")
        )
        self.only_flurux.pack(side="left")
        self.add_flurux = ttk.Button(
            shortcuts, text="Добавить к Tor", command=lambda: self._switch("both")
        )
        self.add_flurux.pack(side="left", padx=(6, 0))
        self.quick = self._flurux_controls(right, quick=True)
        self.session_panel = ttk.Frame(right, style="Card.TFrame")
        self.media = tk.StringVar()
        self._paragraph(self.session_panel, self.media, "Card.TLabel")
        tests = ttk.Frame(self.session_panel, style="Card.TFrame")
        tests.pack(anchor="w", pady=(10, 0))
        self.test_youtube = ttk.Button(
            tests, text="Сайт YouTube", command=lambda: self.probe("youtube")
        )
        self.test_discord = ttk.Button(
            tests, text="Сайт Discord", command=lambda: self.probe("discord")
        )
        self.service_button = ttk.Button(tests, text="Диагностика", command=self.app.services.open)
        ttk.Button(
            self.session_panel, textvariable=self.app.backup_label, command=self.app.backup.open
        ).pack(anchor="w", pady=(6, 0))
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

    def _flurux_controls(self, parent: ttk.Frame, *, quick: bool) -> ttk.Frame:
        controls = ttk.Frame(parent, style="Card.TFrame")
        controls.columnconfigure(1, weight=1)
        for row, (title, var, values) in enumerate(
            (
                ("Сервисы", self.services, tuple(SERVICES.values())),
                ("Профиль", self.profile, PROFILES),
            )
        ):
            ttk.Label(controls, text=title, style="Card.TLabel").grid(
                row=row, column=0, sticky="w", padx=(0, 10)
            )
            box = named(
                ttk.Combobox(controls, textvariable=var, values=values, state="readonly", width=12),
                f"{title} Zapret-FLURUX",
            )
            box.grid(row=row, column=1, sticky="ew", pady=3)
            if quick:
                box.bind("<<ComboboxSelected>>", self._save_home)
        flags = ttk.Frame(controls, style="Card.TFrame")
        flags.grid(row=2, column=0, columnspan=2, sticky="ew", pady=(4, 0))
        for row, col, name, flag in (
            (0, 0, "Голос Discord", self.voice),
            (0, 1, "QUIC / HTTP/3", self.quic),
            (1, 0, "Автоповтор", self.watch),
            (1, 1, "Запоминать метод", self.remember),
        ):
            toggle = ttk.Checkbutton(flags, text=name, variable=flag, style="Simple.TCheckbutton")
            toggle.grid(row=row, column=col, sticky="w", padx=(0, 8), pady=1)
            if quick:
                toggle.configure(command=self._save_home)
            if flag is self.voice:
                self.voice_boxes.append(toggle)
            elif flag is self.remember:
                self.memory_boxes.append(toggle)
        return controls

    def _sync_services(self, *_: str) -> None:
        discord = self.services.get() != SERVICES["youtube"]
        for box in self.voice_boxes:
            box.configure(variable=self.voice if discord else self.no_voice)
            box.state(["!disabled" if discord else "disabled"])
        for box in self.memory_boxes:
            box.state(["!disabled" if self.profile.get() == PROFILES[0] else "disabled"])

    def _switch(self, route: str) -> None:
        self.route.set(ROUTES[route])
        self.route_box.focus_set()
        self._save_home()

    def _save_home(self, event: "tk.Event[tk.Misc] | None" = None) -> None:
        try:
            self._save_options()
            self.message.set("")
        except (OSError, ValueError) as exc:
            self.message.set(str(exc))
        self.refresh()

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
        tools = ttk.Frame(page)
        tools.grid(row=0, column=0, columnspan=2, sticky="e", pady=(0, 8))
        ttk.Button(tools, text="Диагностика…", command=self.app.show_incidents).pack(side="left")
        ttk.Button(
            tools, textvariable=self.app.inspection_label, command=self.app.inspect_route
        ).pack(side="left", padx=5)
        self.guide_button = ttk.Button(
            tools, text="Помощник настройки", command=lambda: self.app.guide.open()
        )
        self.guide_button.pack(side="left")
        left = self.app._card(page, "TOR", row=1, column=0, padding=(0, 0, 5, 0))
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
        video = ttk.Frame(left, style="Card.TFrame")
        video.pack(anchor="w", pady=(6, 0))
        ttk.Button(video, textvariable=self.app.backup_label, command=self.app.backup.open).pack(
            side="left"
        )
        ttk.Button(video, text="Производительность Tor…", command=self.app.performance).pack(
            side="left", padx=(4, 0)
        )
        right = self.app._card(page, LABEL, row=1, column=1, padding=(5, 0, 0, 0))
        ttk.Button(left, text="Маршрутизация TOR…", command=self.app.routing).pack(
            anchor="w", pady=(5, 0)
        )
        self._flurux_controls(right, quick=False).pack(fill="x", pady=(7, 0))
        self._paragraph(right, "Восстановление при автоповторе", "Card.TLabel")
        self.recovery_box = self._choice(
            right, self.app.recovery_mode, tuple(RECOVERY_MODES.values()), "Восстановление"
        )
        self._paragraph(
            right,
            "Выбор действует сразу. «Беречь Discord» запрещает перезапуск при сбое. Автоматический перезапуск может прервать звонок.",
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
        services = next(k for k, v in SERVICES.items() if self.services.get() == v)
        return SimpleOptions(
            route,
            bridge,
            self.profile.get(),
            self.voice.get(),
            self.quic.get(),
            self.watch.get(),
            services,
            self.remember.get(),
        )

    def show_settings(self) -> None:
        """Open compact preferences and help without revealing full-mode tabs."""
        self.select(self.settings)  # type: ignore[no-untyped-call]

    def defaults(self) -> None:
        """Reset only the preferences on the current page."""
        defaults = SimpleOptions()
        self.bridge.set(BRIDGES[defaults.bridge])
        self.services.set(SERVICES[defaults.services])
        self.profile.set(defaults.profile)
        self.quic.set(defaults.quic)
        self.voice.set(defaults.voice)
        self.watch.set(defaults.watch)
        self.app.recovery_mode.set(RECOVERY_MODES["confirm"])
        self.remember.set(defaults.remember)

    def _save_options(self) -> None:
        path = self.app.settings_path
        save_settings(path, replace(load_settings(path), simple_options=self.options().encode()))

    def save_options(self) -> None:
        """Save only simplified preferences and return to the main screen."""
        self.select(self.home)  # type: ignore[no-untyped-call]
        try:
            self._save_options()
            self.message.set("Параметры сохранены. Они применятся при следующем подключении.")
        except (ValueError, OSError) as exc:
            self.message.set(str(exc))
        self.refresh()

    def _matches(self) -> tuple[str, ...]:
        query = self.region.get().strip().casefold()
        return tuple(
            code
            for code, name in REGIONS.items()
            if query in name.casefold() or query == code.lower()
        )

    def _filter(self) -> None:
        query = self.region.get().strip().casefold()
        full = (
            not query
            or query == "авто"
            or any(query == name.casefold() for name in REGIONS.values())
        )
        codes = tuple(REGIONS) if full else self._matches()
        self.picker.configure(values=tuple(REGIONS[code] for code in codes))

    def _region(self) -> str:
        try:
            value = country(self.region.get())
        except ValueError:
            matches = self._matches()
            if len(matches) == 1 and len(self.region.get().strip()) >= 3:
                return matches[0]
            raise
        if value not in REGIONS:
            raise ValueError("Выберите страну в списке или укажите её код, например DE.")
        return value

    def save_country(self) -> None:
        """Store a country without rotating any running connection."""
        if self.app.pending or self.app.downloading or self.request:
            return
        try:
            self.app.apply_exit(self._region(), True)
            self.message.set("")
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

    def _session_policy(self) -> Policy | None:
        app = self.app
        draft = app.running_settings if app.pending else self.request
        if not draft or draft.mode == "tor" or draft.flow_profile != MODE:
            return None
        return Policy.read(draft.flurux_options)

    def probe(self, service: str = "tor") -> None:
        """Check the selected service directly, or verify the separate browser's exit."""
        app = self.app
        if app.check_running or app.closing:
            return
        if service == "tor" and app.tor_ready:
            app.check(True, identity=True)
        elif "zapret" in app.ready_engines and (policy := self._session_policy()):
            if service == "youtube" and policy.youtube:
                app.check(False, site="https://www.youtube.com/", service="YouTube")
            elif service == "discord" and policy.discord:
                app.check(False, site="https://discord.com/", service="Discord")
        if app.check_running:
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
            self.install_error = ""
            self.failed_operation = ""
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
            self.message.set("Готовим базу Flowseal 2.0.0…")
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
        if event.kind in ("done", "download-error", "check") and not (
            event.kind == "check" and self.failed_operation and self.app.remaining_connection()
        ):
            if event.operation:
                self.failed_operation = event.operation
            elif event.kind == "check":
                self.failed_operation = ""
        if event.engine == "zapret" and event.kind in ("status", "done"):
            self.partial = False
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
                self.install_error = event.message
                self.failed_operation = event.operation
                self.message.set(event.message)
        elif event.kind == "selection":
            self.partial = not event.ready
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
            and self.app.session.stop.origin == "user_stop"
            and not self.app.pending
        ):
            self.message.set("Подключение остановлено.")
        if (self.app.hosted or self.app.dumb_mode.get()) and event.kind not in (
            "log",
            "status",
            "component-feed-progress",
        ):
            self.refresh()

    def _connection_cards(self, tor: bool, active: bool, stopping: bool) -> None:
        app = self.app
        chosen, hidden = (
            (self.exit_frame, self.direct_frame) if tor else (self.direct_frame, self.exit_frame)
        )
        hidden.pack_forget()
        chosen.pack(fill="x")
        if active:
            self.add_tor.pack_forget()
        else:
            self.add_tor.pack(anchor="w", pady=(12, 0))

        panel = (
            self.session_panel
            if active
            else self.offer
            if self.options().route == "tor"
            else self.quick
        )
        for frame in (self.session_panel, self.offer, self.quick):
            if frame is not panel:
                frame.pack_forget()
        panel.pack(fill="x", pady=(7, 0))
        if not active:
            return
        policy = self._session_policy()
        if not policy:
            self.media.set(
                "Работает другой профиль полного режима."
                if "zapret" in app.pending
                else app.session.scope.summary()
                if app.session
                else app.scope.summary()
            )
        else:
            services = [
                name
                for name, checked in (
                    ("YouTube", policy.youtube),
                    ("Discord", policy.discord),
                    ("голос", policy.voice),
                    ("QUIC", policy.web and policy.quic),
                    ("свои списки", policy.custom),
                )
                if checked
            ]
            self.media.set(
                " · ".join(services)
                + "\n"
                + CHOICES[policy.method]
                + (f" · контроль от {policy.interval} с" if policy.watch else "")
                + (
                    "\nПроверка сайта не оценивает голос и видео."
                    if policy.youtube or policy.discord
                    else ""
                )
            )
        can_test = "zapret" in app.ready_engines and not (
            stopping or app.check_running or app.diagnostics.busy or app.closing
        )
        for button, enabled in (
            (self.test_youtube, policy and policy.youtube),
            (self.test_discord, policy and policy.discord),
            (self.service_button, policy is not None),
        ):
            if enabled:
                button.pack(side="left", padx=(0, 5))
                button.configure(state="normal" if can_test else "disabled")
            else:
                button.pack_forget()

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
            app.scope.summary()
            if mode == "tor"
            else "Новый IP — в отдельном окне Edge. Выберите сервисы для обычных приложений."
            if tor
            else "Выберите сервисы и профиль Zapret-FLURUX."
        )
        if stopping:
            state, detail = "Остановка", "Завершаем подключение…"
        elif app.downloading:
            state, detail = "Загрузка", str(app.status["tor"].cget("text"))
        elif self.request:
            state, detail = (
                "Подготовка",
                self.message.get() if self.installing else "Проверяем компоненты…",
            )
        elif live:
            if remaining := app.remaining_connection():
                state, detail = remaining
            elif ready and self.partial:
                state, detail = "Частично", "Доступность всех сайтов не подтверждена."
            elif ready and (not tor or app.tor_ready):
                state = "Подключено"
                detail = (
                    app.session.scope.summary()
                    if mode == "tor" and app.session
                    else "Откройте Edge, чтобы использовать выбранный IP."
                    if tor
                    else "Откройте выбранные сервисы как обычно."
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
        elif self.install_error and mode != "tor" and self.message.get() == self.install_error:
            state, detail = "Нет базы", "Установка Flowseal 2.0.0 прервана. См. сообщение внизу."
        elif app.overview.get() == "Ошибка маршрута":
            state, detail = "Сбой подключения", "Откройте диагностику и проверьте причину сбоя."
        self.route_label.configure(
            text={
                "tor": "TOR",
                "zapret": "ZAPRET  /  ПРИЛОЖЕНИЯ",
                "both": "TOR + ZAPRET  /  БРАУЗЕР И ПРИЛОЖЕНИЯ",
            }.get(mode, "СОСТОЯНИЕ ПОДКЛЮЧЕНИЯ")
        )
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
            else "Повторить"
            if state == "Нет базы"
            else "Подключиться",
            state="disabled" if stopping or app.closing or (not active and busy) else "normal",
        )
        if state == "Нет базы" or (
            self.failed_operation and (not active or app.remaining_connection())
        ):
            self.why.pack(side="left", padx=(6, 0))
        else:
            self.why.pack_forget()
        self.route_box.configure(
            state="disabled" if active else "readonly",
            textvariable=self.active_route if live and app.running_settings else self.route,
        )
        if live and app.running_settings:
            self.active_route.set(
                ROUTES[mode]
                if app.return_mode is not None
                else {
                    "both": "Zapret-FLURUX + Tor"
                    if app.running_settings.flow_profile == MODE
                    else "Zapret + Tor",
                    "tor": "Tor",
                    "zapret": LABEL if app.running_settings.flow_profile == MODE else "Zapret",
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
                "Для обычного браузера и приложений. Ваш IP останется прежним. "
                "Для смены IP в отдельном окне Edge добавьте Tor."
            )
        self._connection_cards(tor, active, bool(stopping))
        if tor and app.tor_ready and not stopping and not app.closing:
            if not self.browser.winfo_manager():
                self.browser.pack(side="left", padx=7)
            self.browser.state(["!disabled"])
        else:
            self.browser.pack_forget()
            self.browser.state(["disabled"])
        exits = (
            app.session.exits if live and app.tor_ready and app.session and not stopping else None
        )
        current = exits.current if exits else None
        if active:
            self.countries.pack_forget()
        elif not self.countries.winfo_manager():
            self.countries.pack(fill="x", pady=(8, 0))
        if current and tor:
            if not self.exit_actions.winfo_manager():
                self.exit_actions.pack(anchor="w", pady=(8, 0))
        else:
            self.exit_actions.pack_forget()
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
            else "Введите название или код страны, например DE."
        )
        can_change = bool(
            current
            and not busy
            and not app.check_running
            and (not app.session or app.session.scope.mode == "local")
        )
        self.picker.configure(state="normal" if not active or can_change else "disabled")
        self.rotate.configure(state="normal" if can_change else "disabled")
        self.same.configure(state="normal" if can_change else "disabled")
        self.check.configure(
            state="normal"
            if app.tor_ready and not stopping and not app.check_running and not app.diagnostics.busy
            else "disabled"
        )
