"""Edit chat destinations and inspect which FLURUX rule a connection would use."""

import tkinter as tk
from tkinter import messagebox, ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import Settings
from route_manager.editor_view import EditorDialog
from route_manager.game_chat import (
    CHANNEL_LABELS,
    CHANNEL_SETS,
    PORT_FIELDS,
    PortException,
    parse_exceptions,
    port_ranges,
)
from route_manager.game_chat_profiles import ChatLibrary, Profile

if TYPE_CHECKING:
    from route_manager.zapret_gui import ZapretPanel

CHANNELS = {
    "voice": "Голос",
    "text": "Текст",
    "both": "Текст и голос",
    "media": "Медиа",
    "text_media": "Текст и медиа",
    "voice_media": "Голос и медиа",
    "all": "Текст, голос и медиа",
}


class ChatPanel(ttk.Frame):
    """Keep the editable network lists separate from the local endpoint check."""

    def __init__(self, parent: ttk.Notebook, panel: "ZapretPanel", saved: Settings) -> None:
        super().__init__(parent, padding=(6, 4))
        self.panel = panel
        app = panel.app
        self.pages = named(ttk.Notebook(self), "Настройки игрового чата")
        self.pages.pack(fill="both", expand=True)
        self.editor = ttk.Frame(self.pages, padding=2)
        self.editor.columnconfigure((0, 1), weight=1, uniform="chat")
        self.editor.rowconfigure(0, weight=1)
        self.pages.add(self.editor, text="Правила")
        left = app._card(self.editor, "Каналы игрового чата", padding=(0, 0, 4, 0))
        self.channels = tk.StringVar(value=CHANNELS.get(saved.chat_channels, CHANNELS["voice"]))
        named(
            ttk.Combobox(
                left, textvariable=self.channels, state="readonly", values=tuple(CHANNELS.values())
            ),
            "Активные каналы",
        ).pack(fill="x", pady=3)
        tabs = named(ttk.Notebook(left), "Адреса каналов и исключения")
        tabs.pack(fill="both", expand=True)
        self.boxes: dict[str, tk.Text] = {}
        self.port_vars = {
            field: tk.StringVar(value=getattr(saved, field))
            for fields in PORT_FIELDS.values()
            for field in fields.values()
        }
        self.discord = tk.BooleanVar(value=saved.chat_discord == "on")
        self.port_buttons: dict[str, ttk.Button] = {}
        for role, label, raw in (
            ("text", "Текст", saved.chat_text),
            ("voice", "Голос", saved.chat_voice),
            ("media", "Медиа", saved.chat_media),
            ("bypass", "Напрямую", saved.chat_bypass),
        ):
            page = ttk.Frame(tabs, padding=3)
            tabs.add(page, text=label)
            caption = {
                "media": "Домены, IP и сети стриминговых сервисов",
                "bypass": "Игровые IP и сети для исключения",
            }.get(role, "IP и сети серверов чата")
            ttk.Label(page, text=caption).pack(anchor="w")
            key = "chat_" + role
            self.boxes[key] = named(app._text(page, 2, expand=True), label + " · адреса")
            self.boxes[key].insert("1.0", raw)
            if role == "bypass":
                ttk.Button(
                    page,
                    text="Добавить исключение по порту…",
                    command=lambda: PortExceptionDialog(self),
                ).pack(anchor="w")
            else:

                def edit_ports(channel: str = role) -> None:
                    ChannelPortsDialog(self, channel)

                self.port_buttons[role] = ttk.Button(
                    page, text="Протоколы и порты…", command=edit_ports
                )
                self.port_buttons[role].pack(anchor="w")

        def choose_list(*_: str) -> None:
            key = next(k for k, v in CHANNELS.items() if v == self.channels.get())
            first = CHANNEL_SETS[key][0]
            tabs.select(("text", "voice", "media").index(first))  # type: ignore[no-untyped-call]

        choose_list()

        self.channels.trace_add("write", choose_list)
        right = app._card(self.editor, "Проверить правило", column=1, padding=(4, 0, 0, 0))
        ttk.Label(
            right, text="IP и, при необходимости, домен через пробел", style="Card.TLabel"
        ).pack(anchor="w")
        self.host = tk.StringVar()
        named(ttk.Entry(right, textvariable=self.host), "Удалённый IP").pack(fill="x")
        ttk.Label(right, text="Протокол и порт назначения", style="Card.TLabel").pack(
            anchor="w", pady=(5, 0)
        )
        row = ttk.Frame(right, style="Card.TFrame")
        row.pack(fill="x")
        self.protocol = tk.StringVar(value="UDP")
        self.port = tk.StringVar()
        named(
            ttk.Combobox(
                row,
                textvariable=self.protocol,
                values=("TCP", "UDP", "QUIC", "Discord/STUN"),
                state="readonly",
                width=11,
            ),
            "Протокол назначения",
        ).pack(side="left")
        named(ttk.Entry(row, textvariable=self.port, width=8), "Порт назначения").pack(
            side="left", padx=5
        )
        ttk.Button(right, text="Проверить адрес", command=self.preview).pack(anchor="w", pady=6)
        self.result = tk.StringVar(value="Проверка по правилам работает без подключения.")
        result = ttk.Label(
            right, textvariable=self.result, style="CardMuted.TLabel", wraplength=260
        )
        result.pack(anchor="w", fill="x")
        result.bind("<Configure>", lambda e: result.configure(wraplength=max(120, e.width - 5)))
        actions = ttk.Frame(right, style="Card.TFrame")
        actions.pack(anchor="w", pady=3)
        ttk.Button(actions, text="Справка · F1", command=lambda: app.help.show("game_chat")).pack(
            side="left"
        )
        self.base_menu = panel.base_menu(actions)
        self.base_menu.pack(side="left", padx=3)
        self.library = GameProfilesPage(self.pages, self)
        self.pages.add(self.library, text="Профили игр")
        self.coverage_page = ttk.Frame(self.pages, padding=4)
        self.pages.add(self.coverage_page, text="Охват сетей")
        table_frame = ttk.Frame(self.coverage_page)
        table_frame.pack(fill="both", expand=True)
        self.coverage_table = named(
            ttk.Treeview(
                table_frame,
                columns=("channel", "family", "ports", "status", "example"),
                show="headings",
                height=4,
            ),
            "Охват правил игрового чата",
        )
        for key, label, width in (
            ("channel", "Канал", 110),
            ("family", "Сеть", 58),
            ("ports", "Порты", 110),
            ("status", "Действие правил", 155),
            ("example", "Пример исключённого IP", 210),
        ):
            self.coverage_table.heading(key, text=label)
            self.coverage_table.column(key, width=width, minwidth=45)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.coverage_table.yview)
        self.coverage_table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.coverage_table.pack(side="left", fill="both", expand=True)
        self.coverage_note = tk.StringVar()
        note = ttk.Label(self.coverage_page, textvariable=self.coverage_note, wraplength=550)
        note.pack(anchor="w", fill="x", pady=(4, 0))
        note.bind("<Configure>", lambda e: note.configure(wraplength=max(150, e.width - 5)))
        self.coverage_table.bind("<<TreeviewSelect>>", self._coverage_detail)
        self.coverage_details: dict[str, str] = {}
        self.pages.bind("<<NotebookTabChanged>>", self.refresh_page)

    def refresh_page(self, event: object = None) -> None:
        """Refresh visible data even after exclusions changed on another Zapret tab."""
        if self.pages.select() == str(self.library):  # type: ignore[no-untyped-call]
            self.library.refresh()
        elif self.pages.select() == str(self.coverage_page):  # type: ignore[no-untyped-call]
            self.refresh_coverage()

    def refresh_coverage(self) -> None:
        """Show effective IPv4 and IPv6 scope for the current unsaved rules."""
        self.coverage_table.delete(*self.coverage_table.get_children())
        self.coverage_details.clear()
        try:
            policy = Settings(
                **self.values(), exclude_ips=self.panel.excluded_ips.get("1.0", "end-1c")
            ).chat_policy()
        except ValueError as exc:
            self.coverage_note.set(str(exc))
            return
        for row in policy.coverage():
            key = self.coverage_table.insert(
                "",
                "end",
                values=(
                    row.channel + " · " + row.protocol,
                    f"IPv{row.family}",
                    row.ports,
                    row.status,
                    row.example or "—",
                ),
            )
            self.coverage_details[key] = (
                f"{row.channel} · IPv{row.family} · {row.ports}. Адресов в правиле после исключений: {row.total - row.excluded:,} из {row.total:,}. Исключено: {row.excluded:,}.".replace(
                    ",", " "
                )
            )
        for rule in policy.rules:
            if rule.channel == "media" and rule.protocol != "UDP" and policy.hosts:
                status = "По домену"
                detail = "Домены и их поддомены: " + ", ".join(policy.hosts)
            elif rule.channel == "voice" and rule.protocol == "UDP" and policy.discord:
                status = "Discord / STUN"
                detail = "Распознанные пакеты Discord Voice и STUN на выбранных портах."
            else:
                continue
            key = self.coverage_table.insert(
                "",
                "end",
                values=(
                    CHANNEL_LABELS[rule.channel] + " · " + rule.protocol,
                    "IPv4 / IPv6",
                    rule.ports,
                    status,
                    "—",
                ),
            )
            self.coverage_details[key] = detail + " Исключения IP и портов имеют приоритет."
        self.coverage_note.set(
            "Числа показывают охват IP после исключений, до выбора между пересекающимися каналами. Выберите строку для подробностей."
        )

    def _coverage_detail(self, event: object = None) -> None:
        selected = self.coverage_table.selection()
        if selected:
            self.coverage_note.set(self.coverage_details.get(selected[0], ""))

    def add_exception(self, protocol: str, network: str, ports: str) -> None:
        """Append one validated direct rule without replacing existing entries or comments."""
        rule = PortException.parse(protocol, network.strip(), ports)
        box = self.boxes["chat_bypass"]
        current = box.get("1.0", "end-1c")
        line = rule.line()
        suffix = ("" if not current or current.endswith("\n") else "\n") + line
        _, existing = parse_exceptions(current)
        if rule in existing:
            raise ValueError("Такое исключение уже есть в списке.")
        parse_exceptions(current + suffix)
        box.insert("end-1c", suffix)
        box.see("end")
        self.panel.notice.set(
            f"Добавлено исключение {line}. Примените изменения запуском или перезапуском профиля."
        )

    def show_rules(self, rules: dict[str, str], notice: str) -> None:
        """Load a draft in the editor without changing a running session."""
        self.channels.set(CHANNELS[rules["chat_channels"]])
        for field, var in self.port_vars.items():
            var.set(rules[field])
        self.discord.set(rules["chat_discord"] == "on")
        for key, box in self.boxes.items():
            box.delete("1.0", "end")
            box.insert("1.0", rules[key])
        self.result.set("Проверка по правилам работает без подключения.")
        self.pages.select(self.editor)  # type: ignore[no-untyped-call]
        self.panel.notice.set(notice)

    def values(self) -> dict[str, str]:
        """Read editable fields without affecting other profiles or channels."""
        return {
            **{key: box.get("1.0", "end-1c") for key, box in self.boxes.items()},
            "chat_channels": next(k for k, v in CHANNELS.items() if v == self.channels.get()),
            **{field: var.get() for field, var in self.port_vars.items()},
            "chat_discord": "on" if self.discord.get() else "off",
        }

    def preview(self) -> None:
        """Explain the draft rule for one IP, protocol and destination port."""
        try:
            policy = Settings(
                **self.values(), exclude_ips=self.panel.excluded_ips.get("1.0", "end-1c")
            ).chat_policy()
            ip, _, hostname = self.host.get().strip().partition(" ")
            self.result.set(
                policy.classify(ip, self.protocol.get(), self.port.get(), hostname.strip())
            )
        except ValueError as exc:
            self.result.set(str(exc))


class ChannelPortsDialog(EditorDialog):
    """Edit the active transports of one channel as a single draft change."""

    def __init__(self, chat: ChatPanel, role: str) -> None:
        super().__init__(chat)
        self.chat, self.role = chat, role
        self.title(CHANNEL_LABELS[role] + " · протоколы и порты")
        self.transient(chat.winfo_toplevel())
        form = ttk.Frame(self, padding=12)
        form.pack(expand=True, fill="both")
        form.columnconfigure(1, weight=1)
        ttk.Label(
            form,
            text="Порты назначения через запятую. Пустое поле выключает протокол.",
            wraplength=330,
        ).grid(row=0, columnspan=2, sticky="w", pady=(0, 6))
        self.ports: dict[str, tk.StringVar] = {}
        first: ttk.Entry | None = None
        for row, (proto, key) in enumerate(PORT_FIELDS[role].items(), 1):
            ttk.Label(form, text=proto).grid(row=row, column=0, sticky="w", padx=(0, 8))
            value = tk.StringVar(self, value=chat.port_vars[key].get())
            self.ports[proto] = value
            field = named(
                ttk.Entry(form, textvariable=value, width=34),
                f"{CHANNEL_LABELS[role]} · порты {proto}",
            )
            field.grid(row=row, column=1, sticky="ew", pady=2)
            if first is None:
                first = field
        self.discord = tk.BooleanVar(self, value=chat.discord.get())
        if role == "voice":
            ttk.Checkbutton(
                form, text="Распознавать Discord Voice и STUN на портах UDP", variable=self.discord
            ).grid(row=4, columnspan=2, sticky="w")
            ttk.Button(form, text="Подставить порты Discord", command=self.discord_ports).grid(
                row=5, columnspan=2, sticky="w"
            )
        self.error = tk.StringVar(self)
        ttk.Label(form, textvariable=self.error, wraplength=330).grid(
            row=6, columnspan=2, sticky="w"
        )
        actions = ttk.Frame(form)
        actions.grid(row=7, columnspan=2, sticky="e", pady=(6, 0))
        ttk.Button(actions, text="Применить", command=self.apply, style="Primary.TButton").pack(
            side="left"
        )
        ttk.Button(actions, text="Отмена", command=self.destroy).pack(side="left", padx=4)
        self.bind("<Return>", lambda _: self.apply())
        self.bind("<Escape>", lambda _: self.destroy())
        self.grab_set()
        if first is not None:
            first.focus_set()

    def discord_ports(self) -> None:
        """Load the voice UDP ports from the pinned Flowseal profile."""
        self.ports["UDP"].set("19294-19344,50000-50100")
        self.discord.set(True)

    def apply(self) -> None:
        """Validate all port inputs before changing the editor."""
        try:
            values = {
                proto: port_ranges(var.get().strip()) if var.get().strip() else ""
                for proto, var in self.ports.items()
            }
            if not any(values.values()):
                raise ValueError(
                    "Укажите хотя бы один порт или уберите канал из выбора активных каналов."
                )
        except ValueError as exc:
            self.error.set(str(exc))
            return
        for proto, value in values.items():
            self.chat.port_vars[PORT_FIELDS[self.role][proto]].set(value)
        if self.role == "voice":
            self.chat.discord.set(self.discord.get())
        self.chat.panel.notice.set(
            "Порты изменены. Запустите или перезапустите профиль для применения."
        )
        self.destroy()


class PortExceptionDialog(EditorDialog):
    """Collect a transport, destination and ports for the direct list."""

    def __init__(self, chat: ChatPanel) -> None:
        super().__init__(chat)
        self.chat = chat
        self.title("Исключение по порту")
        self.transient(chat.winfo_toplevel())
        self.resizable(False, False)
        form = ttk.Frame(self, padding=12)
        form.pack(fill="both", expand=True)
        self.transport = tk.StringVar(self, value="TCP" if chat.protocol.get() == "TCP" else "UDP")
        self.network = tk.StringVar(self, value=chat.host.get().split(" ", 1)[0])
        self.ports = tk.StringVar(self, value=chat.port.get())
        self.error = tk.StringVar(self)
        ttk.Label(form, text="IP или подсеть игрового сервера").pack(anchor="w")
        target = named(
            ttk.Entry(form, textvariable=self.network, width=42), "IP или подсеть игрового сервера"
        )
        target.pack(fill="x")
        ttk.Label(form, text="Протокол").pack(anchor="w", pady=(5, 0))
        named(
            ttk.Combobox(
                form, textvariable=self.transport, values=("UDP", "TCP"), state="readonly"
            ),
            "Протокол исключения",
        ).pack(fill="x")
        ttk.Label(form, text="Порты назначения (например 50005,50010-50012)").pack(
            anchor="w", pady=(5, 0)
        )
        named(ttk.Entry(form, textvariable=self.ports), "Порты исключения").pack(fill="x")
        ttk.Label(form, textvariable=self.error, wraplength=335).pack(anchor="w")
        actions = ttk.Frame(form)
        actions.pack(anchor="e", pady=(7, 0))
        ttk.Button(actions, text="Добавить", style="Primary.TButton", command=self.apply).pack(
            side="left"
        )
        ttk.Button(actions, text="Отмена", command=self.destroy).pack(side="left", padx=3)
        self.bind("<Return>", lambda _: self.apply())
        self.bind("<Escape>", lambda _: self.destroy())
        self.grab_set()
        target.focus_set()

    def apply(self) -> None:
        """Commit a valid row to the draft, keeping validation errors beside the inputs."""
        try:
            self.chat.add_exception(self.transport.get(), self.network.get(), self.ports.get())
        except ValueError as exc:
            self.error.set(str(exc))
            return
        self.destroy()


class GameProfilesPage(ttk.Frame):
    """Manage snapshots of the six game-chat fields for each game and network."""

    def __init__(self, parent: ttk.Notebook, chat: ChatPanel) -> None:
        super().__init__(parent, padding=2)
        self.chat = chat
        app = chat.panel.app
        self.store = ChatLibrary(app.data)
        self.profiles: dict[str, Profile] = {}
        self.origin: Profile | None = None
        self.previous: tuple[dict[str, str], Profile | None] | None = None
        self.columnconfigure((0, 1), weight=1, uniform="profiles")
        self.rowconfigure(0, weight=1)
        left = app._card(self, "Сохранённые профили", padding=(0, 0, 4, 0))
        frame = ttk.Frame(left, style="Card.TFrame")
        frame.pack(fill="both", expand=True)
        self.table = named(
            ttk.Treeview(
                frame, columns=("game", "network"), show="headings", selectmode="browse", height=3
            ),
            "Сохранённые игры и сети",
        )
        for key, label in (("game", "Игра"), ("network", "Сеть")):
            self.table.heading(key, text=label)
            self.table.column(key, width=100, minwidth=45, stretch=True)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(side="left", fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", self._selection)
        self.table.bind("<Return>", self.open)
        self.table.bind("<Double-1>", self.open)
        bar = ttk.Frame(left, style="Card.TFrame")
        bar.pack(fill="x", pady=3)
        self.open_button = ttk.Button(
            bar, text="Открыть", style="Primary.TButton", command=self.open
        )
        self.open_button.pack(side="left")
        self.manage = ttk.Menubutton(bar, text="Действия")
        menu = tk.Menu(self.manage, tearoff=False)
        menu.add_command(label="Обновить из редактора…", command=self.update_profile)
        menu.add_command(label="Удалить из библиотеки…", command=self.remove)
        self.manage.configure(menu=menu)
        self.manage.pack(side="left", padx=3)
        right = app._card(self, "Сохранить правила как профиль", column=1, padding=(4, 0, 0, 0))
        self.game = tk.StringVar()
        self.network = tk.StringVar()
        for label, value in (("Игра", self.game), ("Сеть (необязательно)", self.network)):
            ttk.Label(right, text=label, style="Card.TLabel").pack(anchor="w")
            named(ttk.Entry(right, textvariable=value), label).pack(fill="x", pady=(0, 3))
        ttk.Button(right, text="Сохранить новый профиль", command=self.create).pack(anchor="w")
        self.undo_button = ttk.Button(
            right, text="Вернуть прежние правила", command=self.undo, state="disabled"
        )
        self.undo_button.pack(anchor="w", pady=3)
        self._selection()

    def _selected(self) -> Profile | None:
        selected = self.table.selection()
        return self.profiles.get(selected[0]) if selected else None

    def _selection(self, event: object = None) -> None:
        state = "normal" if self._selected() is not None else "disabled"
        self.open_button.configure(state=state)
        self.manage.configure(state=state)

    def refresh(self, select: int | None = None) -> None:
        """Reload the library after a change or upon entering the page."""
        current = self._selected()
        target = str(select if select is not None else current.id if current else "")
        try:
            rows = self.store.entries()
        except (ValueError, OSError) as exc:
            self.chat.panel.notice.set(str(exc))
            rows = []
        self.profiles = {str(p.id): p for p in rows}
        self.table.delete(*self.table.get_children())
        for key, profile in self.profiles.items():
            self.table.insert("", "end", iid=key, values=(profile.game, profile.network))
        if target in self.profiles:
            self.table.selection_set(target)
            self.table.focus(target)
            self.table.see(target)
        self._selection()

    def create(self) -> None:
        """Save the current editor contents under a new game and network pair."""
        try:
            profile = self.store.create(self.game.get(), self.network.get(), self.chat.values())
        except (ValueError, OSError) as exc:
            self.chat.panel.notice.set(str(exc))
            return
        self.refresh(profile.id)
        self.origin = profile
        self.chat.panel.notice.set(f"Сохранён профиль «{profile.game} · {profile.network}».")

    def open(self, event: object = None) -> None:
        """Copy the selected profile to the rule editor and retain the old draft."""
        profile = self._selected()
        if profile is None:
            return
        try:
            rules = self.store.load(profile)
        except (ValueError, OSError) as exc:
            self.refresh()
            self.chat.panel.notice.set(str(exc))
            return
        current = self.chat.values()
        if current != rules:
            self.previous = current, self.origin
            self.undo_button.configure(state="normal")
        self.origin = profile
        action = "Перезапустить" if "zapret" in self.chat.panel.app.pending else "Запустить Zapret"
        self.chat.show_rules(
            rules,
            f"Открыт профиль «{profile.game} · {profile.network}». Чтобы применить правила, нажмите «{action}».",
        )

    def undo(self) -> None:
        """Return to the draft that preceded the last profile switch."""
        if self.previous is not None:
            rules, self.origin = self.previous
            self.chat.show_rules(rules, "В редактор возвращены прежние правила.")
            self.previous = None
            self.undo_button.configure(state="disabled")

    def update_profile(self) -> None:
        """Replace a selected saved revision with the editor contents after confirmation."""
        profile = self._selected()
        if profile is None or not messagebox.askyesno(
            "Обновить профиль",
            f"Заменить правила «{profile.game} · {profile.network}» текущими полями редактора?",
            parent=self,
        ):
            return
        try:
            source = self.origin if self.origin and self.origin.id == profile.id else profile
            self.origin = self.store.update(source, self.chat.values())
        except (ValueError, OSError) as exc:
            self.refresh()
            self.chat.panel.notice.set(str(exc))
            return
        self.refresh(profile.id)
        self.chat.panel.notice.set(
            f"Правила профиля «{profile.game} · {profile.network}» обновлены."
        )

    def remove(self) -> None:
        """Delete the selected saved copy after confirmation."""
        profile = self._selected()
        if profile is None or not messagebox.askyesno(
            "Удалить профиль",
            f"Удалить «{profile.game} · {profile.network}» из библиотеки?",
            parent=self,
        ):
            return
        try:
            self.store.remove(profile)
        except (ValueError, OSError) as exc:
            self.refresh()
            self.chat.panel.notice.set(str(exc))
            return
        self.refresh()
        self.chat.panel.notice.set(
            f"Профиль «{profile.game} · {profile.network}» удалён из библиотеки."
        )
