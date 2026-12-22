"""The standalone zapret2 workspace and component maintenance controls."""

import http.client
import subprocess
import threading
import tkinter as tk
import webbrowser
import zipfile
from dataclasses import replace
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager import flowseal as feed
from route_manager import flowseal_install as packages
from route_manager import flurux_policy, game_chat, offline
from route_manager import zapret_bundle as bundle
from route_manager.accessibility import named
from route_manager.component_incident import record
from route_manager.component_status import Stage, mark
from route_manager.config import STRATEGIES, Settings, load_settings, parse_domains, save_settings
from route_manager.game_chat_gui import ChatPanel
from route_manager.runtime import Update
from route_manager.task_gui import TaskPanel
from route_manager.task_policy import IPSETS, TASK_LABEL, TASK_MODE
from route_manager.theme import VERSION
from route_manager.zapret_lists import (
    BASE_DOMAINS,
    BASE_EXCLUDED_DOMAINS,
    BASE_EXCLUDED_IPS,
    BASE_IPS,
    MAX_LIST_BYTES,
    parse_ips,
)
from route_manager.zapret_presets import FAMILIES, PORT_SETS, PRESETS, QUIC_METHODS

if TYPE_CHECKING:
    from route_manager.gui import App

HINTS = dict(
    zip(
        STRATEGIES.values(),
        (
            "Для сайтов с HTTPS. Сначала попробуйте этот вариант.",
            "Для HTTPS, если разделение TLS не помогло.",
            "Разделение для HTTPS и дополнительная обработка QUIC для HTTP/3.",
            "Перестановка для HTTPS и дополнительная обработка QUIC для HTTP/3.",
        ),
        strict=True,
    )
)


class ZapretPanel(ttk.Frame):
    """Edit, install, verify and operate the same zapret2 session as the connection screen."""

    def __init__(self, parent: ttk.Frame, app: "App", saved: Settings) -> None:
        super().__init__(parent, padding=(4, 5))
        self.app = app
        self.busy = ""
        self.cancel = threading.Event()
        self.cache = app.data / "flowseal-updates"
        self.update_stop = threading.Event()
        self.checking = False
        self.clock: str | None = None
        self.installed = packages.installed_version(packages.active(packages.folder().parent))
        self.available = feed.cached(self.cache)
        self.installed_folder = bool(self.installed)
        self.present = False
        self.component = tk.StringVar()
        self.profile_labels: dict[str, str] = {}
        self.profile = tk.StringVar()
        self.game = tk.StringVar(value=feed.GAME.get(saved.game_filter, feed.GAME["off"]))
        self.youtube = tk.StringVar(
            value=feed.YOUTUBE.get(saved.youtube_ws, feed.YOUTUBE["ws-disorder"])
        )
        self.auto = tk.BooleanVar(value=saved.auto_flow != "off")
        self.update_note = tk.StringVar(value="")
        self.session_state = tk.StringVar(value="Остановлен")
        self.notice = tk.StringVar(
            value="Выберите список адресов или запустите профиль с текущими списками."
        )
        self.family = tk.StringVar(value=FAMILIES.get(saved.ip_family, FAMILIES["both"]))
        self.port_profile = tk.StringVar(
            value=next(
                (k for k, v in PORT_SETS.items() if v == saved.tcp_ports == saved.udp_ports),
                "Свой набор",
            )
        )
        self.tcp = tk.StringVar(value=saved.tcp_ports)
        self.udp = tk.StringVar(value=saved.udp_ports)
        self.hint = tk.StringVar()
        self.columnconfigure(0, weight=1)
        self.rowconfigure(1, weight=1)
        title = ttk.Frame(self)
        title.grid(row=0, column=0, sticky="ew", pady=(0, 7))
        self.heading = tk.StringVar(value="Zapret · Flowseal")
        ttk.Label(title, textvariable=self.heading, style="Section.TLabel").pack(side="left")
        ttk.Label(title, textvariable=self.session_state, style="Meta.TLabel").pack(
            side="left", padx=14
        )
        ttk.Button(
            title,
            text="Журнал",
            command=lambda: app.help.tabs.select(app.journal_page),  # type: ignore[no-untyped-call]
        ).pack(side="right")
        ttk.Button(
            title,
            text="Сравнить профили",
            command=lambda: (
                app.flurux.compare()
                if self.selected_profile() == flurux_policy.MODE
                else app.diagnostics.open(
                    "chat"
                    if self.selected_profile() == game_chat.MODE
                    else "tasks"
                    if self.selected_profile() == TASK_MODE
                    else "flow"
                    if self.selected_profile()
                    else "zapret"
                )
            ),
        ).pack(side="right", padx=4)
        ttk.Button(
            title, text="Тест стратегии", command=lambda: app.diagnostics.open("selected")
        ).pack(side="right")
        self.pages = named(ttk.Notebook(self), "Управление Zapret")
        self.pages.grid(row=1, column=0, sticky="nsew")
        route = ttk.Frame(self.pages, padding=(7, 5))
        extra = ttk.Frame(self.pages, padding=(7, 5))
        engine = ttk.Frame(self.pages, padding=(7, 5))
        library = ttk.Frame(self.pages, padding=(7, 5))
        self.tasks = TaskPanel(self.pages, self, saved)
        self.chat = ChatPanel(self.pages, self, saved)
        self.engine = engine
        self.route = route
        for page, label in (
            (engine, "Управление"),
            (self.tasks, "По задачам"),
            (self.chat, "Игровой чат"),
            (route, "Списки адресов"),
            (library, "Каталог FLURUX"),
            (extra, "Порты и сеть"),
        ):
            self.pages.add(page, text=label)
        library.columnconfigure(0, weight=1)
        library.rowconfigure(0, weight=1)
        self.catalog = named(
            ttk.Treeview(library, columns=("family", "ports"), selectmode="browse", height=4),
            "60 профилей zapret2",
        )
        self.catalog.heading("#0", text="Обработка")
        self.catalog.heading("family", text="Семейство IP")
        self.catalog.heading("ports", text="Порты назначения")
        for key in ("#0", "family", "ports"):
            self.catalog.column(key, width=140, minwidth=70)
        for index, preset in enumerate(PRESETS):
            self.catalog.insert(
                "",
                "end",
                iid=str(index),
                text=STRATEGIES[preset.method],
                values=(FAMILIES[preset.family], preset.ports),
            )
            if (preset.method, preset.family, preset.ports) == (
                saved.strategy,
                saved.ip_family,
                saved.tcp_ports,
            ):
                self.catalog.selection_set(str(index))
                self.catalog.see(str(index))
        self.catalog.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(library, orient="vertical", command=self.catalog.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.catalog.configure(yscrollcommand=scroll.set)
        actions = ttk.Frame(library)
        actions.grid(row=1, column=0, sticky="w", pady=(5, 0))
        ttk.Button(
            actions, text="Выбрать профиль", style="Primary.TButton", command=self._apply_preset
        ).pack(side="left")
        ttk.Button(
            actions, text="Проверить профиль", command=lambda: self._apply_preset(test=True)
        ).pack(side="left", padx=6)
        self.catalog.bind("<Return>", self._apply_preset)
        self.catalog.bind("<Double-1>", self._apply_preset)
        route.columnconfigure((0, 1), weight=1, uniform="route")
        route.rowconfigure(0, weight=1)
        left = app._card(route, "Списки адресов", padding=(0, 0, 4, 0))
        self.list_specs = {
            "Домены": (
                saved.domains,
                BASE_DOMAINS,
                parse_domains,
                "domains",
                "Имя сайта охватывает его поддомены.",
            ),
            "IP и сети": (
                saved.ips,
                BASE_IPS,
                parse_ips,
                "ips",
                "IPv4, IPv6 или сеть CIDR, по одному адресу в строке.",
            ),
            "Исключения доменов": (
                saved.exclude_domains,
                BASE_EXCLUDED_DOMAINS,
                parse_domains,
                "exclude-domains",
                "Эти домены и их поддомены пропускаются.",
            ),
            "Исключения IP и сетей": (
                saved.exclude_ips,
                BASE_EXCLUDED_IPS,
                parse_ips,
                "exclude-ips",
                "Адреса и сети из этого списка пропускаются.",
            ),
        }
        self.list_name = tk.StringVar(value="Домены")
        self.list_hint = tk.StringVar()
        pick = named(
            ttk.Combobox(
                left, textvariable=self.list_name, values=tuple(self.list_specs), state="readonly"
            ),
            "Списки адресов · выбрать список",
        )
        pick.pack(fill="x", pady=(4, 2))
        pick.bind("<<ComboboxSelected>>", self._select_list)
        ttk.Label(left, textvariable=self.list_hint, style="CardMuted.TLabel", wraplength=273).pack(
            anchor="w"
        )
        editors = ttk.Frame(left, style="Card.TFrame")
        editors.pack(fill="both", expand=True, pady=3)
        self.editors: dict[str, tk.Text] = {}
        for label, (raw, _, _, _, _) in self.list_specs.items():
            editor = named(app._text(editors, 3, expand=True), label)
            editor.insert("1.0", raw)
            self.editors[label] = editor
        self.domains = self.editors["Домены"]
        self.excluded = self.editors["Исключения доменов"]
        self.ips = self.editors["IP и сети"]
        self.excluded_ips = self.editors["Исключения IP и сетей"]
        self._select_list()
        files = ttk.Frame(left, style="Card.TFrame")
        files.pack(fill="x", pady=(4, 0))
        ttk.Button(files, width=0, text="Импорт", command=self.import_sites).pack(side="left")
        ttk.Button(files, width=0, text="Экспорт", command=self.export_sites).pack(
            side="left", padx=3
        )
        ttk.Button(files, width=0, text="Добавить базовые", command=self.add_base).pack(side="left")
        right = app._card(route, "Свой профиль FLURUX", column=1, padding=(4, 0, 0, 0))
        choice = named(
            ttk.Combobox(
                right,
                textvariable=app.strategy,
                values=tuple(STRATEGIES.values()),
                state="readonly",
            ),
            "Стратегия zapret2",
        )
        choice.pack(fill="x", pady=(8, 3))
        choice.bind("<<ComboboxSelected>>", self._custom_profile)
        ttk.Label(right, textvariable=self.hint, style="CardMuted.TLabel", wraplength=285).pack(
            anchor="w"
        )
        self.hint.set(HINTS[app.strategy.get()])
        app.strategy.trace_add("write", self._strategy)
        ttk.Separator(right).pack(fill="x", pady=8)
        ttk.Label(right, text="Проверка HTTPS · адрес сайта", style="Card.TLabel").pack(anchor="w")
        self.target = named(ttk.Entry(right, textvariable=app.target), "Сайт для проверки zapret2")
        self.target.pack(fill="x", pady=(3, 4))
        self.probe = ttk.Button(right, text="Проверить доступ", command=self.check)
        self.probe.pack(anchor="w")
        result = ttk.Label(
            right, textvariable=app.probe_result, style="CardMuted.TLabel", wraplength=280
        )
        result.pack(anchor="w", fill="x", pady=(4, 0))
        result.bind("<Configure>", lambda e: result.configure(wraplength=max(100, e.width - 4)))
        extra.columnconfigure((0, 1), weight=1, uniform="options")
        extra.rowconfigure(0, weight=1)
        ports = app._card(extra, "Сеть и набор портов", padding=(0, 0, 4, 0))
        app._caption(ports, "Сеть")
        named(
            ttk.Combobox(
                ports, textvariable=self.family, values=tuple(FAMILIES.values()), state="readonly"
            ),
            "Семейство IP",
        ).pack(fill="x")
        app._caption(ports, "Набор портов")
        chooser = named(
            ttk.Combobox(
                ports,
                textvariable=self.port_profile,
                values=(*PORT_SETS, "Свой набор"),
                state="readonly",
            ),
            "Набор портов",
        )
        self.port_chooser = chooser
        chooser.pack(fill="x")
        chooser.bind("<<ComboboxSelected>>", self._port_set)
        ports = app._card(extra, "Порты назначения", column=1, padding=(4, 0, 0, 0))
        for label, var in (("TCP для HTTPS", self.tcp), ("UDP для QUIC", self.udp)):
            app._caption(ports, label)
            field = named(ttk.Entry(ports, textvariable=var), label)
            field.pack(fill="x")
            if var is self.tcp:
                self.tcp_field = field
            if var is self.udp:
                self.udp_field = field
        ttk.Label(
            ports,
            text="В профилях Flowseal порты задаёт автор стратегии. Для своих портов выберите «Свой профиль FLURUX».",
            style="CardMuted.TLabel",
            wraplength=278,
        ).pack(anchor="w", pady=6)
        app._caption(ports, "IPSet для стратегий Flowseal")
        self.ipset_box = named(
            ttk.Combobox(
                ports,
                textvariable=self.tasks.ipset,
                values=tuple(IPSETS.values()),
                state="readonly",
            ),
            "IPSet Flowseal",
        )
        self.ipset_box.pack(fill="x")
        self._strategy()
        self.tcp.trace_add("write", self._port_name)
        self.udp.trace_add("write", self._port_name)
        engine.columnconfigure((0, 1), weight=1, uniform="flowcards")
        engine.rowconfigure(0, weight=1)
        params = app._card(engine, "Параметры подключения", column=0, padding=(0, 4, 0, 0))
        updates = app._card(engine, "Обновления", column=1, padding=(4, 0, 0, 0))
        self.flow_choices: list[ttk.Combobox] = []
        for name, var, choices in (
            ("Стратегия", self.profile, ()),
            ("Игровой фильтр", self.game, tuple(feed.GAME.values())),
            ("YouTube WS", self.youtube, tuple(feed.YOUTUBE.values())),
        ):
            app._caption(params, name)
            choice = named(
                ttk.Combobox(params, textvariable=var, values=choices, state="readonly", width=14),
                name,
            )
            choice.pack(fill="x", pady=(0, 3))
            if var is self.profile:
                self.profile_box = choice
                choice.bind("<<ComboboxSelected>>", self._profile_changed)
            else:
                self.flow_choices.append(choice)
        ttk.Button(
            params,
            text="Списки адресов",
            command=lambda: self.pages.select(self.route),  # type: ignore[no-untyped-call]
        ).pack(anchor="w", pady=(6, 0))
        ttk.Label(updates, textvariable=self.component, style="Card.TLabel").pack(anchor="w")
        ttk.Label(
            updates, textvariable=self.update_note, style="CardMuted.TLabel", wraplength=258
        ).pack(anchor="w", pady=(3, 6))
        ttk.Checkbutton(
            updates, text="Скачивать автоматически", variable=self.auto, command=self._toggle_auto
        ).pack(anchor="w")
        row = ttk.Frame(updates, style="Card.TFrame")
        row.pack(fill="x", pady=(5, 2))
        self.check_button = ttk.Button(
            row,
            text="Проверить сейчас",
            command=lambda: self.update_stop.set() if self.checking else self.check_updates(),
        )
        self.check_button.pack(side="left")
        self.offline = ttk.Button(row, text="Из ZIP…", command=self.from_zip)
        self.offline.pack(side="left", padx=(4, 0))
        row = ttk.Frame(updates, style="Card.TFrame")
        row.pack(fill="x", pady=(3, 0))
        self.setup = ttk.Button(
            row, command=lambda: self.operate("install"), style="Primary.TButton"
        )
        self.setup.pack(side="left")
        self.verify = ttk.Button(
            row, text="Проверить файлы", command=lambda: self.operate("verify")
        )
        self.verify.pack(side="left", padx=(4, 0))
        tools = ttk.Frame(updates, style="Card.TFrame")
        tools.pack(fill="x", pady=4)
        self.delete = ttk.Button(tools, text="Удалить…", command=self.remove)
        self.delete.pack(side="left")
        self.rollback = ttk.Button(tools, text="Откатить", command=self.rollback_package)
        self.rollback.pack(side="left", padx=3)
        ttk.Button(
            tools, text="О выпуске ↗", command=lambda: webbrowser.open(feed.REPO + "/releases")
        ).pack(side="left", padx=(4, 0))
        self.cancel_button = ttk.Button(updates, text="Отменить", command=self._cancel_download)
        self._versions(saved.flow_profile)
        footer = ttk.Frame(self)
        self.footer = footer
        footer.grid(row=2, column=0, sticky="ew", pady=(7, 0))
        self.run = ttk.Button(footer, style="Primary.TButton", command=self.primary)
        self.run.pack(side="left")
        self.stop = ttk.Button(footer, text="Остановить", command=app.stop)
        self.stop.pack(side="left", padx=5)
        self.save = ttk.Button(footer, text="Сохранить", command=app.save_zapret)
        self.save.pack(side="left")
        ttk.Button(footer, text="Шум…", command=lambda: app.edit_noise(standalone=True)).pack(
            side="left", padx=4
        )
        self.component_link = ttk.Button(
            footer, textvariable=self.component, command=self.show_engine
        )
        self.component_link.pack(side="right")
        feedback = ttk.Label(self, textvariable=self.notice, style="Muted.TLabel", wraplength=710)
        feedback.grid(row=3, column=0, sticky="ew", pady=(5, 0))
        feedback.bind("<Configure>", lambda e: feedback.configure(wraplength=max(180, e.width - 4)))

        self.pages.bind("<<NotebookTabChanged>>", self._page_changed)
        if saved.flow_profile in (game_chat.MODE, TASK_MODE):
            self.show_setup_for_profile()

    def selected_profile(self) -> str:
        """Return the official strategy ID, or the existing FLURUX compatibility mode."""
        return self.profile_labels.get(self.profile.get(), "")

    def _versions(self, selected: str) -> None:
        self.installed = packages.installed_version(packages.active(packages.folder().parent))
        self.installed_folder = packages.folder().is_dir()
        previous = packages.installed_version(packages.folder().with_name("flowseal.backup"))
        self.has_backup = bool(
            self.installed and previous and feed.version(previous) < feed.version(self.installed)
        )
        ids = (
            packages.profile_names(packages.active(packages.folder().parent))
            if self.installed
            else feed.STANDARD
        )
        self.profile_labels = {feed.label(i): i for i in ids}
        self.profile_labels["Свой профиль FLURUX"] = ""
        self.profile_labels[TASK_LABEL] = TASK_MODE
        self.profile_labels[game_chat.LABEL] = game_chat.MODE
        self.profile_labels[flurux_policy.LABEL] = flurux_policy.MODE
        self.profile_box.configure(values=tuple(self.profile_labels))
        self.profile.set(
            flurux_policy.LABEL
            if selected == flurux_policy.MODE
            else game_chat.LABEL
            if selected == game_chat.MODE
            else TASK_LABEL
            if selected == TASK_MODE
            else feed.label(selected)
            if selected in ids
            else "General"
            if selected
            else "Свой профиль FLURUX"
        )
        self.available = feed.cached(self.cache)
        self.component.set(
            "Установлен Flowseal " + self.installed if self.installed else "Flowseal не установлен"
        )
        if self.available:
            tag = self.available.stem.removeprefix("zapret-discord-youtube-")
            self.update_note.set(
                "Скачан выпуск " + tag
                if self.installed != tag
                else "ZIP доступен для восстановления"
            )
        else:
            self.update_note.set(
                "Локальная база 2.0.0 · Full-STANDALONE"
                if offline.enabled()
                else "Источник · Flowseal на GitHub"
            )
        self._sync_present()

    def _sync_present(self) -> None:
        legacy = packages.folder().parent / "engine" / "winws2.exe"
        profile = self.selected_profile()
        chat = profile == game_chat.MODE
        self.heading.set(
            flurux_policy.LABEL
            if profile == flurux_policy.MODE
            else game_chat.LABEL
            if chat
            else TASK_LABEL
            if profile == TASK_MODE
            else "Zapret · Flowseal"
        )
        self.present = (
            packages.chat_ready(packages.chat_base(legacy.parent.parent))
            if self.pinned_profile()
            else bool(self.installed) or (not profile and legacy.is_file())
        )

        custom = self.selected_profile() in ("", TASK_MODE)
        self.ipset_box.configure(
            state="disabled" if custom or self.pinned_profile() else "readonly"
        )
        self.port_chooser.configure(state="readonly" if custom else "disabled")
        self.tcp_field.configure(state="normal" if custom else "disabled")
        for option in self.flow_choices:
            option.configure(state="disabled" if custom or self.pinned_profile() else "readonly")
        self._strategy()

    def _profile_changed(self, event: object = None) -> None:
        self._sync_present()
        if self.selected_profile() == flurux_policy.MODE:
            self.show_setup_for_profile()
        if self.selected_profile() == TASK_MODE:
            self.pages.select(self.tasks)  # type: ignore[no-untyped-call]
        elif self.selected_profile() == game_chat.MODE:
            self.pages.select(self.chat)  # type: ignore[no-untyped-call]
        self.notice.set("Нажмите «Сохранить» или примените настройки запуском профиля.")
        self.app._refresh_controls()

    def _cancel_download(self) -> None:
        self.cancel.set()
        self.update_stop.set()

    def _toggle_auto(self) -> None:
        try:
            old = load_settings(self.app.settings_path)
            save_settings(
                self.app.settings_path, replace(old, auto_flow="on" if self.auto.get() else "off")
            )
        except (ValueError, OSError) as exc:
            self.notice.set(str(exc))
            self.auto.set(not self.auto.get())
            return
        if not self.auto.get():
            self.update_stop.set()
        self.schedule_updates()

    def schedule_updates(self) -> None:
        """Check on ordinary application startup and periodically while it stays open."""
        if self.clock:
            self.app.root.after_cancel(self.clock)
        self.clock = None
        if self.auto.get() and not self.app.admin and not self.app.closing:
            self.clock = self.app.root.after(1500, self._tick)

    def _tick(self) -> None:
        self.clock = None
        if self.auto.get() and not self.app.closing:
            self.check_updates()
            self.clock = self.app.root.after(6 * 60 * 60 * 1000, self._tick)

    def check_updates(self) -> None:
        """Fetch the latest stable release without interrupting a running connection."""
        if self.checking or self.busy or self.app.admin or self.app.closing:
            return
        self.checking = True
        self.update_stop.clear()
        self.update_note.set("Проверяем выпуски на GitHub…")
        self.app._refresh_controls()

        def work() -> None:
            def progress(note: str) -> None:
                self.app.events.put(Update("zapret", "component-feed-progress", note))

            try:
                item = feed.release()
                if not self.installed or feed.version(item.tag) > feed.version(self.installed):
                    feed.download(self.cache, item, self.update_stop, progress)
                    note = f"Выпуск {item.tag} скачан. Можно установить."
                else:
                    note = "Установлена актуальная версия " + self.installed
            except (OSError, ValueError, http.client.HTTPException) as exc:
                note = "Проверка обновлений: " + str(exc)
            self.app.events.put(Update("zapret", "component-feed-done", note))

        threading.Thread(target=work, daemon=True).start()

    def _custom_profile(self, event: object = None) -> None:
        self.profile.set("Свой профиль FLURUX")
        self._profile_changed()

    def _apply_preset(self, event: object = None, *, test: bool = False) -> None:
        selected = self.catalog.selection()
        if not selected:
            self.notice.set("Выберите строку в каталоге.")
            return
        self.profile.set("Свой профиль FLURUX")
        self._profile_changed()
        preset = PRESETS[int(selected[0])]
        self.app.strategy.set(STRATEGIES[preset.method])
        self.family.set(FAMILIES[preset.family])
        self.tcp.set(preset.ports)
        self.udp.set(preset.ports)
        self.notice.set("Выбран профиль · " + preset.label)
        if test:
            self.app.diagnostics.open("selected")
        else:
            self.pages.select(self.route)  # type: ignore[no-untyped-call]

    def _page_changed(self, event: object = None) -> None:
        if self.pages.select() == str(self.tasks):  # type: ignore[no-untyped-call]
            self.tasks.activate()
        elif self.pages.select() == str(self.chat):  # type: ignore[no-untyped-call]
            if self.selected_profile() != game_chat.MODE:
                self.profile.set(game_chat.LABEL)
                self._sync_present()
                self.notice.set(
                    "Укажите адреса серверов чата. Игровые серверы можно добавить в «Напрямую»."
                )
                self.app._refresh_controls()
            self.chat.refresh_page()
        if self.pages.select() in (str(self.engine), str(self.chat), str(self.tasks)):  # type: ignore[no-untyped-call]
            self.component_link.pack_forget()
        else:
            self.component_link.pack(side="right")

    def _port_set(self, event: object = None) -> None:
        ports = PORT_SETS.get(self.port_profile.get())
        if ports:
            self.tcp.set(ports)
            self.udp.set(ports)

    def _port_name(self, *args: str) -> None:
        self.port_profile.set(
            next(
                (k for k, v in PORT_SETS.items() if v == self.tcp.get() == self.udp.get()),
                "Свой набор",
            )
        )

    def _strategy(self, *args: str) -> None:
        self.hint.set(HINTS.get(self.app.strategy.get(), ""))
        if hasattr(self, "udp_field"):
            self.udp_field.state(
                ["!disabled"]
                if not self.selected_profile()
                and self.app.strategy.get() in [STRATEGIES[k] for k in QUIC_METHODS]
                else ["disabled"]
            )

    def show_engine(self) -> None:
        """Open the component management page."""
        self.pages.select(self.engine)  # type: ignore[no-untyped-call]

    def show_setup_for_profile(self) -> None:
        """Open the installation controls belonging to the selected profile."""
        if self.selected_profile() == flurux_policy.MODE:
            self.app.help.tabs.select(self.app.user_tabs["flurux"])  # type: ignore[no-untyped-call]
        elif self.pinned_profile():
            page = self.tasks if self.selected_profile() == TASK_MODE else self.chat
            self.pages.select(page)  # type: ignore[no-untyped-call]
        else:
            self.show_engine()

    def pinned_profile(self) -> bool:
        """Return whether the selected mode requires the exact FLURUX base."""
        return self.selected_profile() in (game_chat.MODE, TASK_MODE, flurux_policy.MODE)

    def base_menu(self, parent: ttk.Frame) -> ttk.Menubutton:
        """Build the common maintenance menu for the pinned runtime."""
        button = ttk.Menubutton(parent, text="База 2.0.0")
        menu = tk.Menu(button, tearoff=False)
        menu.add_command(label="Проверить файлы", command=lambda: self.operate("verify-base"))
        menu.add_command(
            label="Установить или восстановить", command=lambda: self.operate("install-chat")
        )
        menu.add_command(label="Установить из ZIP…", command=lambda: self.from_zip(pinned=True))
        menu.add_command(label="Удалить отдельную базу…", command=self.remove_chat)
        button.configure(menu=menu)
        return button

    def primary(self) -> None:
        """Choose the next step for the current component and session state."""
        if not self.present:
            if self.pinned_profile():
                self.operate("install-chat")
                return
            self.show_engine()
            if not self.checking:
                self.operate("install")
        else:
            self.app.start_zapret()

    def _select_list(self, event: object = None) -> None:
        name = self.list_name.get()
        for field in self.editors.values():
            field.pack_forget()
        self.editors[name].pack(fill="both", expand=True)
        self.list_hint.set(self.list_specs[name][4])

    def _merge(self, text: str) -> None:
        name = self.list_name.get()
        parse = self.list_specs[name][2]
        field = self.editors[name]
        try:
            merged = tuple(dict.fromkeys((*parse(field.get("1.0", "end-1c")), *parse(text))))
            size = sum(len(item) + 1 for item in merged)
            for key, other in self.editors.items():
                if key != name:
                    size += sum(
                        len(v) + 1 for v in self.list_specs[key][2](other.get("1.0", "end-1c"))
                    )
            if size > MAX_LIST_BYTES:
                raise ValueError("Четыре списка вместе могут занимать до 1 МиБ.")
            field.delete("1.0", "end")
            field.insert("1.0", "\n".join(merged))
            self.notice.set(f"{name} · записей {len(merged)}. Нажмите «Сохранить».")
        except ValueError as exc:
            self.notice.set(str(exc))

    def add_base(self) -> None:
        """Merge the starter entries into the selected list."""
        self._merge("\n".join(self.list_specs[self.list_name.get()][1]))

    def import_sites(self) -> None:
        """Import a UTF-8 hostlist or ipset into the selected draft."""
        path = filedialog.askopenfilename(
            parent=self,
            title=self.list_name.get(),
            filetypes=[("Список TXT", "*.txt"), ("Все файлы", "*")],
        )
        if path:
            try:
                with Path(path).open("rb") as stream:
                    data = stream.read(MAX_LIST_BYTES + 1)
                if len(data) > MAX_LIST_BYTES:
                    raise ValueError("Выберите текстовый файл размером до 1 МиБ.")
                self._merge(data.decode("utf-8-sig"))
            except (OSError, ValueError) as exc:
                self.notice.set(str(exc))

    def export_sites(self) -> None:
        """Export the selected list as one UTF-8 entry per line."""
        name = self.list_name.get()
        try:
            items = self.list_specs[name][2](self.editors[name].get("1.0", "end-1c"))
            path = filedialog.asksaveasfilename(
                parent=self,
                defaultextension=".txt",
                initialfile=f"flurux-{self.list_specs[name][3]}.txt",
                filetypes=[("Список TXT", "*.txt")],
            )
            if path:
                Path(path).write_text("".join(v + "\n" for v in items), encoding="utf-8")
        except (OSError, ValueError) as exc:
            self.notice.set(str(exc))

    def check(self) -> None:
        """Probe the entered address or the first site using the system route."""
        if not self.app.target.get().strip():
            try:
                sites = parse_domains(self.domains.get("1.0", "end"))
            except ValueError as exc:
                self.notice.set(str(exc))
                return
            if not sites:
                self.notice.set("Для проверки IP-профиля введите HTTPS-адрес сайта на нужном IP.")
                self.target.focus_set()
                return
            self.app.target.set(sites[0])
        self.app.check(False)

    def from_zip(self, *, pinned: bool = False) -> None:
        """Select an offline copy of the Windows bundle."""
        path = filedialog.askopenfilename(
            parent=self, title="Выберите ZIP сборки zapret2", filetypes=[("ZIP-архив", "*.zip")]
        )
        if path:
            self.operate("install-chat" if pinned else "install", Path(path))

    def remove_chat(self) -> None:
        """Confirm removal of just the dedicated game-chat runtime."""
        if not packages.folder().with_name("flowseal-2.0.0").is_dir():
            self.notice.set("Отдельная база не установлена.")
        elif messagebox.askyesno(
            "База Flowseal 2.0.0",
            "Удалить отдельную базу 2.0.0 для режимов «По задачам» и «Игровой чат»? Сохранённые профили останутся доступны.",
            parent=self,
        ):
            self.operate("remove-chat")

    def remove(self) -> None:
        """Confirm removal of the machine-wide engine files."""
        if messagebox.askyesno(
            "Удалить движок zapret2?",
            "Это затронет все окна FLURUX на компьютере. Списки сайтов и настройки сохранятся.",
            parent=self,
        ):
            self.operate("remove")

    def rollback_package(self) -> None:
        """Roll back only the protected previous installation after explicit selection."""
        old = packages.installed_version(packages.folder().with_name("flowseal.backup"))
        if old and messagebox.askyesno(
            "Предыдущий пакет", f"Вернуть проверенный пакет Flowseal {old}?", parent=self
        ):
            self.operate("rollback")

    def operate(self, action: str, source: Path | None = None) -> None:
        """Perform a maintenance job outside the Tk event loop."""
        if (
            self.app.admin
            or self.app.closing
            or self.busy
            or self.checking
            or self.app.pending
            or self.app.downloading
            or self.app.diagnostics.busy
        ):
            return
        self.busy = action
        if action in ("install", "install-chat"):
            self.cancel_button.pack(anchor="w", pady=(4, 0))
        self.cancel.clear()
        self.notice.set(
            {
                "install": "Подготовка установки…",
                "install-chat": "Подготовка базы Flowseal 2.0.0…",
                "verify-base": "Проверяем файлы базы Flowseal 2.0.0…",
                "rollback": "Подтвердите возврат к предыдущей версии в окне Windows.",
                "verify": "Проверяем файлы движка…",
                "remove": "Подтвердите удаление в окне Windows.",
                "remove-chat": "Подтвердите удаление отдельной базы 2.0.0 в окне Windows.",
            }[action]
        )
        self.app._refresh_controls()

        def progress(message: str) -> None:
            self.app.events.put(Update("zapret", "component-progress", message))

        simple = self.app.dumb_mode.get()
        prefer_local = offline.enabled() and not self.auto.get()
        history = self.app.incidents

        def worker() -> None:
            operation = ""
            try:
                with record(action, simple, history.session, VERSION, history.publish) as operation:
                    if source is None and action in ("install", "install-chat"):
                        mark(Stage.HASH if offline.enabled() else Stage.DOWNLOAD)
                    if action == "install-chat":
                        pinned = (
                            source
                            or feed.bundled()
                            or feed.download(self.cache, feed.PINNED, self.cancel, progress)
                        )
                        bundle.install(pinned, self.cancel, progress, pinned_chat=True)
                    elif action == "install":
                        local = (
                            source
                            or (feed.bundled() if prefer_local else feed.cached(self.cache))
                            or feed.bundled()
                        )
                        if (
                            not source
                            and local
                            and self.installed
                            and feed.version(local.stem.removeprefix("zapret-discord-youtube-"))
                            < feed.version(self.installed)
                        ):
                            if offline.enabled():
                                raise ValueError(
                                    "Установлена более новая версия. Для восстановления выберите её ZIP в разделе Zapret."
                                )
                            local = None
                        if local is None:
                            local = feed.download(self.cache, feed.release(), self.cancel, progress)
                        bundle.install(local, self.cancel, progress)
                    elif action == "remove-chat":
                        bundle.remove(pinned_chat=True)
                    elif action in ("verify", "verify-base"):
                        bundle.verify_installed(pinned=action == "verify-base")
                    elif action == "rollback":
                        bundle.rollback()
                    else:
                        bundle.remove()
                    if action in ("install", "install-chat"):
                        progress("Проверяем установленные файлы…")
                        bundle.verify_installed(pinned=action == "install-chat")
                    event = Update(
                        "zapret",
                        "component-ok",
                        {
                            "install": "Движок готов. Укажите сайты и нажмите «Запустить Zapret».",
                            "install-chat": "База 2.0.0 готова. Можно запускать профиль.",
                            "verify-base": "Файлы базы совпадают с выпуском Flowseal 2.0.0.",
                            "verify": "Проверка завершена. Файлы совпадают с комплектом FLURUX.",
                            "rollback": "Предыдущий пакет восстановлен.",
                            "remove": "Движок удалён. Списки сайтов сохранены.",
                            "remove-chat": "Отдельная база Flowseal 2.0.0 удалена.",
                        }[action],
                    )
            except (
                OSError,
                ValueError,
                zipfile.BadZipFile,
                RuntimeError,
                http.client.HTTPException,
                subprocess.SubprocessError,
            ) as exc:
                note = (
                    "Операция отменена в окне Windows."
                    if getattr(exc, "winerror", None) == 1223
                    and not isinstance(exc, bundle.MaintenanceError)
                    else str(exc)
                )
                if operation:
                    note += f" · Отчёт {operation[:8].upper()}"
                event = Update("zapret", "component-error", note, operation=operation)
            self.app.events.put(event)

        threading.Thread(target=worker, daemon=True).start()

    def update_job(self, event: Update) -> None:
        """Apply progress or completion for the active maintenance operation."""
        if event.kind.startswith("component-feed-"):
            self.update_note.set(event.message)
            if event.kind == "component-feed-done":
                self.checking = False
                self.available = feed.cached(self.cache)
                self.app._refresh_controls()
            return
        self.notice.set(event.message)
        if event.kind == "component-progress":
            if event.message.startswith("Подтвердите"):
                self.cancel_button.pack_forget()
            return
        self.cancel_button.pack_forget()
        self._versions(self.selected_profile())
        self.busy = ""
        self.app._log("zapret", event.message)
        self.app._refresh_controls()

    def controls(self) -> None:
        """Keep the primary action and availability synchronized across the two screens."""
        app = self.app
        active = bool(app.pending) or app.downloading
        pure = bool(app.pending) and app.expected_engines == {"zapret"}
        stopping = app.session is not None and app.session.stop.is_set()
        locked = bool(self.busy) or app.closing or app.admin or app.diagnostics.busy
        self.session_state.set(str(app.status["zapret"].cget("text")))
        newer = self.available and (
            not self.installed
            or feed.version(self.available.stem.removeprefix("zapret-discord-youtube-"))
            > feed.version(self.installed)
        )
        self.setup.configure(
            text="Установить" if not self.installed else "Обновить" if newer else "Восстановить"
        )
        self.check_button.configure(
            text="Отменить загрузку" if self.checking else "Проверить сейчас",
            state="disabled" if self.busy or app.closing else "normal",
        )
        self.run.configure(
            text="Перезапустить"
            if pure
            else "Запустить Zapret"
            if self.present
            else "Установить базу 2.0.0"
            if self.pinned_profile()
            else "Установить Flowseal",
            state="normal"
            if not locked
            and (self.present or not self.checking)
            and (not active or (pure and not stopping))
            else "disabled",
        )
        self.stop.configure(state="normal" if pure and not stopping and not locked else "disabled")
        self.probe.configure(
            state="disabled"
            if app.check_running or app.closing or app.diagnostics.busy
            else "normal"
        )
        if self.selected_profile() == TASK_MODE:
            self.udp_field.configure(state="normal")
        self.rollback.configure(
            state="normal"
            if not locked and not active and not self.checking and self.has_backup
            else "disabled"
        )
        for menu in (self.chat.base_menu, self.tasks.base_menu):
            menu.configure(state="disabled" if locked or active or self.checking else "normal")
        for button in (self.setup, self.offline, self.verify, self.delete):
            enabled = (
                not locked
                and not self.checking
                and not active
                and (
                    self.installed_folder
                    or button in (self.setup, self.offline)
                    or (button is self.verify and self.installed)
                )
            )
            button.configure(state="normal" if enabled else "disabled")
