import copy
import os
import sqlite3
import threading
import tkinter as tk
from collections.abc import Callable
from dataclasses import asdict
from functools import partial
from pathlib import Path
from queue import Empty, SimpleQueue
from tkinter import filedialog, messagebox, ttk

from route_manager import FOLDER, route_trace
from route_manager.accessibility import named
from route_manager.component_status import Stage
from route_manager.dns_catalog import Resolver
from route_manager.dns_gui import AddressBook, DnsPanel
from route_manager.dns_session import JOURNAL, recover_dns, validate_upstream
from route_manager.dns_windows import Adapter, adapters
from route_manager.exit_gui import edit_exit
from route_manager.form_view import FormView
from route_manager.incident_history import IncidentHistory
from route_manager.noise import CoverTraffic, Noise, https_path
from route_manager.noise_gui import edit_noise
from route_manager.private_files import clean_sessions, private_directory
from route_manager.profiles import (
    CHAIN_TYPES,
    STRATEGIES,
    TLS_TYPES,
    WG_TYPES,
    Obj,
    load_profiles,
    template,
    update_profile,
    validate,
)
from route_manager.proxy_pool import ProxyPool, supports
from route_manager.routes import (
    binary,
    command,
    engine_name,
    mesh_peers,
    mesh_select,
    provision,
    start_route,
    synchronize,
)
from route_manager.security import unlock_network
from route_manager.theme import NeonFrame
from route_manager.tor_exits import TorExits


class AdvancedPanel:
    """Edit route profiles and manage their SSH hosts and Tailscale peers."""

    def __init__(self, tabs: ttk.Notebook, data: Path, *, admin: bool = False) -> None:
        self.tabs = tabs
        self.root = tabs.winfo_toplevel()
        self.admin = admin
        self.history: IncidentHistory | None = None
        self.cache = data
        self.path = self.cache / "profiles.dpapi"
        self.saved: list[Obj] = []
        self.read_error = ""
        try:
            private_directory(self.cache, admin=admin)
            clean_sessions(private_directory(self.cache / "sessions-v3", admin=admin))
            self.saved = load_profiles(self.path)
            if admin:
                user_path = Path(os.environ["LOCALAPPDATA"]) / FOLDER / "profiles.dpapi"
                user_profiles = load_profiles(user_path)
                existing = {p["id"] for p in self.saved}
                self.saved.extend(p for p in user_profiles if p["id"] not in existing)
        except (ValueError, OSError) as error:
            self.read_error = "Хранилище профилей недоступно. " + str(error)
        self.queue: SimpleQueue[tuple[str, object]] = SimpleQueue()
        self.mesh_busy = False
        self.diagnosing = False
        self.active_profile: Obj | None = None
        self.tor_exits: TorExits | None = None
        self.exit_pool: ProxyPool | None = None
        self.available_exits: set[str] = set()
        self.busy = False
        self.closing = False
        self.stop_event = route_trace.StopSignal()
        self.modes = list(STRATEGIES)
        self.status = tk.StringVar(
            value=self.read_error or "Выберите стратегию и заполните параметры входа."
        )
        self.title = tk.StringVar()
        self.current: Obj = {}
        self.baseline: Obj = {}
        self.bindings: list[tuple[Obj, str, tk.StringVar | tk.BooleanVar]] = []
        self.page = ttk.Frame(tabs, padding=6)
        tabs.add(self.page, text="Каскады")
        self.dns_page = ttk.Frame(tabs)
        tabs.add(self.dns_page, text="База DNS")
        self.dns_panel: DnsPanel | None = None
        self.adapter_choices: list[Adapter] = []
        self.adapter_choice: ttk.Combobox | None = None
        self.dns_context: tuple[str, bool, Resolver] | None = None
        self.dns_page.bind("<Map>", self._dns_visible)
        self.page.columnconfigure(0, weight=1)
        self.page.rowconfigure(1, weight=1)
        form = ttk.Frame(self.page)
        form.grid(row=0, column=0, sticky="ew")
        self.kind = ttk.Combobox(
            form, values=[STRATEGIES[k][0] for k in self.modes], state="readonly", width=40
        )
        named(self.kind, "Стратегия")
        self.kind.current(0)
        form.columnconfigure(0, weight=3)
        form.columnconfigure(2, weight=2)
        ttk.Label(form, text="Стратегия", style="Muted.TLabel").grid(row=0, column=0, sticky="w")
        self.kind.grid(row=1, column=0, sticky="ew")
        self.kind.bind("<<ComboboxSelected>>", lambda _: self.new())
        self.new_button = ttk.Button(form, text="Новый профиль", command=self.new)
        self.new_button.grid(row=1, column=1, padx=6)
        ttk.Label(form, text="Сохранённый профиль", style="Muted.TLabel").grid(
            row=0, column=2, sticky="w"
        )
        self.pick = named(ttk.Combobox(form, state="readonly", width=20), "Сохранённый профиль")
        self.pick.grid(row=1, column=2, sticky="ew")
        self.pick.bind("<<ComboboxSelected>>", self.choose)
        editor_frame = NeonFrame(self.page, gold=False)
        editor_frame.grid(row=1, column=0, sticky="nsew", pady=6)
        self.editor = named(ttk.Notebook(editor_frame.body), "Разделы профиля")
        self.editor.pack(fill="both", expand=True)
        bar = ttk.Frame(self.page)
        bar.grid(row=2, column=0, sticky="ew")
        self.action_buttons = []
        for title, fn in (
            ("Сохранить", self.save),
            ("Настроить узлы по SSH", self.install),
            ("Подключить", self.start),
        ):
            button = ttk.Button(
                bar,
                text=title,
                command=fn,
                style="Primary.TButton" if title == "Подключить" else "TButton",
            )
            button.pack(side="left", padx=2)
            self.action_buttons.append(button)
        self.connect_button = self.action_buttons[-1]
        self.stop_button = ttk.Button(bar, text="Остановить", command=self.stop, state="disabled")
        self.stop_button.pack(side="left", padx=2)
        unlock = ttk.Button(bar, text="Снять блокировку сети", command=self.unlock)
        unlock.pack(side="left", padx=2)
        self.action_buttons.append(unlock)
        self.footer = ttk.Frame(self.page)
        self.footer.grid(row=3, column=0, sticky="ew")
        self.footer.columnconfigure(0, weight=1)
        self.status_label = ttk.Label(self.footer, textvariable=self.status, wraplength=570)
        self.status_label.grid(row=0, column=0, sticky="ew")
        self.status_label.bind(
            "<Configure>", lambda ev: self.status_label.configure(wraplength=max(100, ev.width - 4))
        )
        self.exit_button = ttk.Button(self.footer, text="Выходной IP…", command=self.choose_exit)
        self.exit_button.grid(row=0, column=3, sticky="e", padx=3)
        if admin:
            self.exit_button.grid_remove()
            restore = ttk.Button(self.footer, text="Вернуть DNS", command=self.restore_dns)
            restore.grid(row=0, column=3, sticky="e", padx=3)
            self.action_buttons.append(restore)
        self.mesh_status = tk.StringVar(value="Нажмите «Обновить», чтобы загрузить список узлов.")
        self.mesh_buttons: list[ttk.Button] = []
        self.disabled_fields: list[ttk.Widget] = []
        self.mesh_page = ttk.Frame(tabs, padding=10)
        tabs.add(self.mesh_page, text="Mesh")
        mesh = ttk.Frame(self.mesh_page)
        if not admin:
            mesh.pack(fill="both", expand=True)
        ttk.Label(mesh, text="Узлы Tailscale", style="Section.TLabel").pack(anchor="w")
        peer_frame = NeonFrame(mesh, gold=False)
        peer_frame.pack(fill="both", expand=True, pady=6)
        self.peers = ttk.Treeview(
            peer_frame.body, columns=("ip", "state", "exit"), show="tree headings", height=8
        )
        named(self.peers, "Узлы Tailscale")
        self.peers.heading("#0", text="Узел")
        for col, title in (("ip", "Адрес"), ("state", "Доступность"), ("exit", "Выход в интернет")):
            self.peers.heading(col, text=title)
            self.peers.column(col, width=110)
        self.peers.pack(fill="both", expand=True)
        actions = ttk.Frame(mesh)
        actions.pack(fill="x")
        for title, fn in (
            ("Обновить", self.refresh_mesh),
            ("Проверить путь", self.ping_mesh),
            ("Выбрать выход", self.use_exit),
            ("Отключить выход", self.clear_exit),
        ):
            button = ttk.Button(actions, text=title, command=fn)
            button.pack(side="left", padx=2)
            self.mesh_buttons.append(button)
        ttk.Label(mesh, textvariable=self.mesh_status, wraplength=790).pack(anchor="w")
        self.peers.bind("<<TreeviewSelect>>", lambda _: self._mesh_controls())
        self._mesh_controls()
        self.refresh_names()
        self.edit(copy.deepcopy(self.saved[0]) if self.saved else template(self.modes[0]))
        self.root.after(100, self.poll)
        if admin and (self.cache / JOURNAL).is_file():
            self.restore_dns()

    def refresh_names(self) -> None:
        """Refresh the list of saved profiles."""
        self.pick.configure(values=[p["name"] for p in self.saved])

    def new(self) -> None:
        """Open a fresh profile of the selected type."""
        if not self.busy and not self.closing and self._can_leave():
            self.pick.set("")
            self.edit(template(self.modes[self.kind.current()]))

    def choose(self, event: object = None) -> None:
        """Load one saved profile into the editor."""
        index = self.pick.current()
        if not self.busy and not self.closing and index >= 0 and self._can_leave():
            self.edit(copy.deepcopy(self.saved[index]))

    def _can_leave(self) -> bool:
        for node, key, var in self.bindings:
            node[key] = var.get()
        if self.current == self.baseline or messagebox.askyesno(
            "Несохранённый профиль",
            "Открыть другой профиль и отбросить внесённые изменения?",
            parent=self.root,
        ):
            return True
        self.kind.current(self.modes.index(self.current["kind"]))
        self.pick.set("")
        for i, saved in enumerate(self.saved):
            if saved["id"] == self.current["id"]:
                self.pick.current(i)
        return False

    def edit(self, p: Obj) -> None:
        """Build editable fields appropriate to each endpoint's role."""
        self.current = p
        for key, value in template(p["kind"]).items():
            p.setdefault(key, value)
        self.kind.current(self.modes.index(p["kind"]))
        self.bindings.clear()
        for child in self.editor.winfo_children():
            child.destroy()
        first = FormView(self.editor, "Профиль")
        main = first.body
        pages = [first]
        adapter_mode = self.admin and p["kind"] == "dns_catalog"
        self.adapter_choice = None
        self.adapter_choices.clear()
        self.connect_button.configure(text="Включить DNS IPv4" if adapter_mode else "Подключить")
        if adapter_mode:
            ttk.Label(main, text="Адаптер IPv4").grid(row=2, column=0, sticky="w")
            self.adapter_choice = named(ttk.Combobox(main, state="readonly"), "Адаптер IPv4")
            self.adapter_choice.grid(row=2, column=1, sticky="ew")
            ttk.Button(main, text="Обновить", command=self.refresh_adapters).grid(
                row=2, column=2, padx=4
            )
            self.refresh_adapters()
        else:
            ttk.Button(main, text="Настройки шума…", command=self.edit_noise).grid(
                row=11, column=0, columnspan=3, sticky="w", pady=3
            )
        if p["kind"] == "dns_catalog":
            resolver = Resolver.read(p.get("resolver", {}))
            ttk.Button(main, text="База DNS…", command=self.open_dns).grid(
                row=4, column=0, sticky="w"
            )
            ttk.Label(main, text=resolver.name + " · " + (resolver.address or "Windows")).grid(
                row=4, column=1, sticky="w"
            )
        self.field(main, 0, p, "name", "Название")
        if supports(dict(p, system_tun=False)):
            self.field(main, 13, p, "exit_group", "Группа выходов (для подбора IP)")
        if engine_name(p["kind"]) != "python":
            self.field(main, 1, p, "engine_path", engine_name(p["kind"]) + ".exe", file=True)
        if not adapter_mode and p["kind"] not in ("ech", "awg", "mesh_exit", "mesh_relay"):
            self.field(main, 2, p, "local_port", "Локальный порт")
        if p["nodes"]:
            sync = tk.BooleanVar(value=p.get("sync_on_connect", True))
            self.bindings.append((p, "sync_on_connect", sync))
            ttk.Checkbutton(
                main,
                variable=sync,
                text="Сверять публичные ключи своих узлов по SSH при подключении",
            ).grid(row=6, column=0, columnspan=3, sticky="w")
        if p["kind"] in ("ech", "dns_tls", "dns_https"):
            self.field(main, 4, p, "access_cidr", "Разрешённая сеть CIDR для своего DNS")
        if p["kind"] in ("psiphon", "awg", "ssh", "ssh_single", "ech"):
            self.field(
                main,
                10,
                p,
                "engine_sha256",
                "SHA-256 из доверенного источника (для неподписанного EXE)",
            )
        if p["kind"] == "psiphon":
            self.field(main, 4, p, "psiphon_config", "Конфигурация Tunnel Core (JSON)", file=True)
            self.field(main, 5, p, "psiphon_servers", "Список серверов (необязательно)", file=True)
        if engine_name(p["kind"]) == "sing-box" and not p["kind"].startswith(("relay_", "dns_")):
            dns_name = p.get("tunnel_dns", {}).get("name", "По умолчанию")
            choices = ttk.Frame(main)
            choices.grid(row=12, columnspan=3, sticky="w")
            btn = ttk.Button(
                choices, text="DNS туннеля…", command=lambda: self.open_dns(tunneled=True)
            )
            btn.pack(side="left")
            ttk.Label(choices, text=dns_name).pack(side="left", padx=4)
            if p.get("tunnel_dns"):

                def reset_dns() -> None:
                    draft = self.collect()
                    draft.pop("tunnel_dns", None)
                    previous = self.baseline
                    self.edit(draft)
                    self.baseline = previous

                ttk.Button(choices, text="Сбросить", command=reset_dns).pack(side="left")
            flag = tk.BooleanVar(value=p["system_tun"])

            def toggle_dns(*args: str) -> None:
                p["system_tun"] = flag.get()
                self.refresh_exit()
                btn.state(["!disabled" if flag.get() else "disabled"])

            toggle_dns()
            flag.trace_add("write", toggle_dns)
            self.bindings.append((p, "system_tun", flag))
            ttk.Checkbutton(
                main,
                variable=flag,
                text="Системный TUN для приложений Windows (нужны права администратора)",
            ).grid(row=3, column=0, columnspan=3, sticky="w")
            lock = tk.BooleanVar(value=p.get("network_lock", False))
            self.bindings.append((p, "network_lock", lock))
            ttk.Checkbutton(
                main,
                variable=lock,
                text="Блокировать интернет вне TUN, в том числе после остановки",
            ).grid(row=4, column=0, columnspan=3, sticky="w")

        if p["kind"] in {"relay_tcp", "relay_udp", "masque_udp"}:
            self.field(main, 4, p, "target_host", "Фиксированное назначение")
            self.field(main, 5, p, "target_port", "Порт назначения")
        if p["kind"] in ("chain", "socks_udp", "ovpn_http", "ovpn_socks", "tor_http", "tor_socks"):
            plain = tk.BooleanVar(value=p.get("allow_plain_proxy", False))
            self.bindings.append((p, "allow_plain_proxy", plain))
            ttk.Checkbutton(
                main,
                variable=plain,
                text="Разрешить передачу пароля прокси без шифрования первого участка",
            ).grid(row=9, column=0, columnspan=3, sticky="w")
        if p["kind"] in ("relay_tcp", "relay_udp"):
            self.field(main, 7, p, "access_cidr", "Разрешённая исходная сеть CIDR")
        hints = {
            "dns_catalog": (
                "Выберите внешний DNS и один адаптер. FLURUX назначит ему 127.0.0.1 на время сеанса. "
                "Порт 53 нужен для TCP и UDP. IPv6 и другие адаптеры сохранят свои настройки."
                if adapter_mode
                else "Для приложений используйте 127.0.0.1 и указанный порт. Чтобы изменить DNS адаптера, "
                "сохраните профиль и откройте «Настройки» → «Открыть системный VPN» → «Каскады»."
            ),
            "nested": "Компьютер устанавливает оба VPN. Внутренний туннель достигает выхода через первый.",
            "forwarded": "Входной сервер пересылает трафик во второй VPN. Для своей пары укажите SSH обоих узлов.",
            "mesh_exit": "Укажите адрес или DNS-имя узла Tailscale. После установки подтвердите выход в консоли tailnet.",
            "mesh_relay": "Укажите IP узла Tailscale и адрес SSH. Назначение relay требует разрешения в политике tailnet.",
            "awg": "Системный IPv4-туннель. Клиент AmneziaWG и этот интерфейс запускаются с правами администратора.",
            "ss_ws": "TCP через защищённый WebSocket. На клиенте и сервере используется Xray.",
            "masque_udp": "UDP передаётся внутри HTTPS через HTTP/1.1 Upgrade и капсулы DATAGRAM.",
            "masque_ip": "Для клиента и сервера нужен sing-box с поддержкой CONNECT-IP (1.15).",
        }
        ttk.Label(
            main,
            text=hints.get(
                p["kind"],
                "Для готового узла укажите адрес и реквизиты. Для своего добавьте SSH и нажмите «Настроить узлы по SSH».",
            ),
            wraplength=650,
        ).grid(row=8, column=0, columnspan=3, sticky="w", pady=8)
        for idx, n in enumerate(p["nodes"]):
            page = FormView(self.editor, ("Вход" if idx == 0 else "Выход") + " · " + n["type"])
            pages.append(page)
            frame = page.body
            self.field(frame, 0, n, "host", "Адрес подключения")
            self.field(frame, 1, n, "port", "Порт протокола")
            self.field(frame, 2, n, "ssh", "SSH · user@host или псевдоним")
            if p["kind"] == "chain":
                self.field(frame, 3, n, "type", "Протокол", options=CHAIN_TYPES)
            if p["kind"] == "ovpn_http" and idx == 0:
                self.field(frame, 3, n, "type", "Протокол входа", options=("https", "http"))
            if p["kind"] == "forwarded" and idx == 0:
                self.field(frame, 7, n, "uplink_public", "Публичный ключ шлюза для выхода")
            if n["type"] not in WG_TYPES | {
                "ssh",
                "dot",
                "doh",
                "mesh_exit",
                "mesh_relay",
                "relay_tcp",
                "relay_udp",
            }:
                self.field(frame, 4, n, "username", "Имя пользователя")
                self.field(frame, 5, n, "password", "Пароль / UUID", hidden=True)
            if n["type"] in TLS_TYPES | {"reality"} or p["kind"] in ("chain", "ovpn_http"):
                self.field(frame, 6, n, "tls_name", "Имя TLS / SNI")
            if n["type"] in WG_TYPES:
                self.field(frame, 4, n, "public_key", "Публичный ключ сервера")
            elif n["type"] == "reality":
                self.field(frame, 7, n, "public_key", "Публичный ключ REALITY")
            if n["type"] in WG_TYPES:
                self.field(frame, 5, n, "client_private", "Закрытый ключ клиента", hidden=True)
                self.field(frame, 6, n, "client_public", "Публичный ключ клиента")
            if n["type"] in TLS_TYPES or p["kind"] in ("chain", "ovpn_http"):
                ttk.Button(
                    frame,
                    text="Импорт сертификата PEM",
                    command=partial(self.certificate, n),
                ).grid(row=8, column=1, sticky="w", pady=4)
            for bound_node, key, var in self.bindings:
                if bound_node is n and key == "type":

                    def update_title(
                        *_: str,
                        tab: FormView = page,
                        role: str = "Вход" if idx == 0 else "Выход",
                        protocol: tk.StringVar | tk.BooleanVar = var,
                    ) -> None:
                        self.editor.tab(tab, text=f"{role} · {protocol.get()}")  # type: ignore[no-untyped-call]

                    var.trace_add("write", update_title)
        for page in pages:
            page.enable_navigation()
        for node, key, var in self.bindings:
            node[key] = var.get()
        self.baseline = copy.deepcopy(p)
        self._editing_controls()
        for i, saved in enumerate(self.saved):
            if saved["id"] == p["id"]:
                self.pick.current(i)

    def field(
        self,
        frame: ttk.Frame,
        row: int,
        node: Obj,
        key: str,
        label: str,
        *,
        hidden: bool = False,
        file: bool = False,
        options: tuple[str, ...] = (),
    ) -> None:
        """Bind a single profile field to its editor."""
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 10), pady=2)
        var = tk.StringVar(value=node[key])
        self.bindings.append((node, key, var))
        if options:
            named(
                ttk.Combobox(frame, textvariable=var, values=options, state="readonly"), label
            ).grid(row=row, column=1, sticky="ew")
        else:
            named(ttk.Entry(frame, textvariable=var, show="•" if hidden else ""), label).grid(
                row=row, column=1, sticky="ew", pady=1
            )
        if file:

            def browse() -> None:
                selected = filedialog.askopenfilename(
                    filetypes=[("Программы", "*.exe")]
                    if key == "engine_path"
                    else [("Все файлы", "*")]
                )
                if selected:
                    var.set(selected)

            named(ttk.Button(frame, text="Обзор", command=browse), "Обзор — " + label).grid(
                row=row, column=2
            )

    def choose_exit(self) -> None:
        """Edit the current route's country, or rotate its verified exit."""
        if (
            self.admin
            or self.closing
            or self.diagnosing
            or (self.busy and self.active_profile is None)
        ):
            return
        try:
            p = self.collect()
            if not (p["kind"].startswith("tor_") or supports(p)):
                raise ValueError("Выбор выхода доступен для Tor и профилей с локальным SOCKS5.")
        except ValueError as err:
            self.status.set(str(err))
            return
        active = self.busy

        worker = self.tor_exits or self.exit_pool

        def apply(region: str, remember: bool) -> None:
            if active:
                if (
                    worker is None
                    or worker is not (self.tor_exits or self.exit_pool)
                    or self.active_profile is None
                    or self.stop_event.is_set()
                ):
                    raise ValueError("Сеанс изменился. Откройте выбор IP заново.")
                self.active_profile = None
                self.refresh_exit()
                worker.changes.put(region)
            if remember:
                self.current.update(exit_country=region, exit_select=True)
            self.status.set(
                "Подбор нового выхода…"
                if active
                else "Страна выхода выбрана. Сохраните профиль или подключитесь."
            )

        hint = (
            "IP подтверждает Tor Project, страну определяет GeoIP Tor."
            if p["kind"].startswith("tor_")
            else "Для перебора серверов укажите одинаковую группу выходов в своих SOCKS5-профилях. Публичный IP и страну проверяет Cloudflare через каждый маршрут."
        )
        edit_exit(
            self.root,
            p.get("exit_country", ""),
            current=worker.current if active and worker else None,
            hint=hint,
            apply=apply,
        )

    def edit_noise(self) -> None:
        """Edit the current cascade profile without saving unrelated draft fields."""
        if self.busy or self.closing or self.diagnosing:
            return
        for obj, field, var in self.bindings:
            obj[field] = var.get()
        p = self.current
        edit_noise(
            self.root,
            p["name"],
            Noise.read(p.get("noise", {})),
            https_path(p["kind"], p["system_tun"]),
            tor=p["kind"].startswith("tor_"),
            zapret=False,
            save=lambda value: p.update(noise=asdict(value)),
        )

    def _dns_visible(self, event: "tk.Event[tk.Misc]") -> None:
        if event.widget is self.dns_page:
            tunneled = bool(
                self.dns_context
                and self.dns_context[:2] == (self.current["id"], True)
                and self.current.get("system_tun")
            )
            self._show_dns(tunneled)

    def open_dns(self, *, tunneled: bool = False) -> None:
        """Navigate from a route profile to the shared DNS tab."""
        self._show_dns(tunneled)
        self.tabs.select(self.dns_page)  # type: ignore[no-untyped-call]

    def _show_dns(self, tunneled: bool) -> None:
        profile_id = self.current["id"]

        def apply(item: Resolver) -> None:
            if self.busy or self.closing or self.diagnosing:
                raise ValueError("Завершите текущую операцию перед применением DNS к профилю.")
            if self.current["id"] != profile_id or (
                tunneled and not self.current.get("system_tun")
            ):
                raise ValueError("Профиль изменился. Откройте базу заново для нужного профиля.")
            if tunneled:
                p = self.collect()
                p["tunnel_dns"] = asdict(item)
                baseline = self.baseline
                self.edit(p)
                self.baseline = baseline
                self.tabs.select(self.page)  # type: ignore[no-untyped-call]
                self.status.set("DNS туннеля выбран. Сохраните профиль или подключитесь.")
                return
            if self.current["kind"] == "dns_catalog":
                p = self.collect()
            elif self._can_leave():
                p = template("dns_catalog")
            else:
                return
            p["resolver"] = asdict(item)
            if p["name"] == STRATEGIES["dns_catalog"][0]:
                p["name"] = item.name
            previous = self.baseline if p["id"] == self.current["id"] else template("dns_catalog")
            self.tabs.select(self.page)  # type: ignore[no-untyped-call]
            self.edit(p)
            self.baseline = previous
            self.status.set(
                "Выберите адаптер и нажмите «Включить DNS IPv4». Сохранение профиля не меняет DNS."
                if self.admin
                else f"DNS выбран для профиля. Нажмите «Подключить». Адрес для приложений · "
                f"127.0.0.1:{p['local_port']}. DNS Windows не изменится."
            )

        try:
            if tunneled:
                resolver = (
                    Resolver.read(self.current["tunnel_dns"], tunneled=True)
                    if self.current.get("tunnel_dns")
                    else Resolver(
                        "Cloudflare", "https", "1.1.1.1", 443, "cloudflare-dns.com", "/dns-query"
                    )
                )
            else:
                resolver = Resolver.read(self.current.get("resolver", {}))
            context = (profile_id, tunneled, resolver)
            if self.dns_context == context and self.dns_panel is not None:
                return
            for child in self.dns_page.winfo_children():
                child.destroy()
            self.dns_panel = DnsPanel(
                self.dns_page,
                AddressBook(self.cache / "dns.sqlite3"),
                resolver,
                apply,
                tunneled=tunneled,
                target="DNS туннеля · " + self.current["name"] if tunneled else "Серверы DNS",
            )
            if (
                self.current.get("system_tun")
                and engine_name(self.current["kind"]) == "sing-box"
                and not self.current["kind"].startswith(("relay_", "dns_"))
            ):
                ttk.Button(
                    self.dns_page,
                    text="Выбрать для отдельного DNS-профиля"
                    if tunneled
                    else "Выбрать для текущего туннеля",
                    command=lambda: self._show_dns(not tunneled),
                ).pack(side="bottom", anchor="e", padx=14, pady=4)
            self.dns_panel.pack(fill="both", expand=True)
            self.dns_context = context
        except (ValueError, OSError, sqlite3.Error) as exc:
            self.dns_panel = None
            self.dns_context = None
            for child in self.dns_page.winfo_children():
                child.destroy()
            ttk.Label(
                self.dns_page, text=f"Не удалось открыть базу DNS. {exc}", wraplength=500
            ).pack(anchor="w", padx=14, pady=10)
            ttk.Button(
                self.dns_page, text="Попробовать снова", command=lambda: self._show_dns(tunneled)
            ).pack(anchor="w", padx=14)

    def certificate(self, node: Obj) -> None:
        """Import a trusted public PEM from disk."""
        file = filedialog.askopenfilename(
            filetypes=[("Сертификат PEM", "*.pem *.crt"), ("Все файлы", "*")]
        )
        if file:
            try:
                pem = Path(file).read_text(encoding="ascii")
                if "-----BEGIN CERTIFICATE-----" not in pem or "PRIVATE KEY" in pem:
                    raise ValueError("Нужен публичный сертификат формата PEM.")
                node["certificate"] = pem
                self.status.set("Публичный сертификат добавлен в профиль.")
            except (OSError, ValueError) as err:
                self.status.set(str(err))

    def collect(self) -> Obj:
        """Read a detached snapshot of the displayed settings."""
        for node, key, var in self.bindings:
            node[key] = var.get()
        if not self.current["name"].strip():
            raise ValueError("Введите название профиля.")
        return copy.deepcopy(self.current)

    def store(self, p: Obj) -> None:
        """Persist a profile without changing other entries."""
        if self.read_error:
            raise ValueError(self.read_error)
        stored = update_profile(self.path, p)
        ids = {item["id"] for item in stored}
        inherited = [item for item in self.saved if item["id"] not in ids] if self.admin else []
        self.saved = inherited + stored

    def save(self) -> None:
        """Save the current profile for this Windows user."""
        if self.busy or self.closing or self.diagnosing:
            return
        try:
            p = self.collect()
            self.store(p)
            self.refresh_names()
            self.pick.current(len(self.saved) - 1)
            self.baseline = copy.deepcopy(p)
            self.status.set("Профиль сохранён.")
        except (OSError, ValueError) as err:
            self.status.set(str(err))

    def notify(self, message: str) -> None:
        """Post a status message from a worker."""
        self.queue.put(("status", message))

    def refresh_exit(self) -> None:
        """Expose the picker only for a compatible editable or running route."""
        p = self.current
        enabled = (
            not self.admin
            and not self.closing
            and not self.diagnosing
            and bool(p)
            and (
                bool(self.active_profile and (self.exit_pool or self.tor_exits))
                if self.busy
                else p["kind"].startswith("tor_") or supports(p)
            )
        )
        self.exit_button.state(["!disabled" if enabled else "disabled"])

    def _editing_controls(self) -> None:
        self.refresh_exit()
        widgets: list[ttk.Widget] = [self.kind, self.pick, self.new_button, *self.action_buttons]
        if self.busy:
            for page in self.editor.winfo_children():
                if isinstance(page, FormView):
                    widgets.extend(
                        w
                        for w in page.body.winfo_children()
                        if isinstance(w, (ttk.Entry, ttk.Button, ttk.Checkbutton))
                    )
            for widget in widgets:
                if not widget.instate(["disabled"]):
                    widget.state(["disabled"])
                    self.disabled_fields.append(widget)
        else:
            for widget in self.disabled_fields:
                if widget.winfo_exists():
                    widget.state(["!disabled"])
            self.disabled_fields.clear()

    def _mesh_controls(self) -> None:
        selected = self.selected()
        enabled = (True, bool(selected), selected in self.available_exits, True)
        for button, available in zip(self.mesh_buttons, enabled, strict=True):
            button.configure(state="normal" if available and not self.mesh_busy else "disabled")

    def stop(self) -> None:
        """Request cancellation of the active route and give immediate feedback."""
        self.stop_event.set()
        self.stop_button.state(["disabled"])
        self.status.set("Остановка маршрута…")

    def task(
        self,
        fn: Callable[[], None],
        *,
        mesh: bool = False,
        stoppable: bool = False,
        action: str = "",
        purpose: str = "live",
    ) -> None:
        """Run one network operation outside the Tk thread."""
        if (
            self.diagnosing
            or (mesh and self.admin)
            or (self.mesh_busy if mesh else self.busy)
            or self.closing
        ):
            return
        if mesh:
            self.mesh_busy = True
            self._mesh_controls()
        else:
            self.busy = True
            self.stop_event = route_trace.StopSignal()
            self._editing_controls()
            if stoppable:
                self.stop_button.state(["!disabled"])

        def work() -> None:
            try:
                if action:
                    attempt = route_trace.Attempt(
                        self.history,
                        action,
                        purpose,
                        operation=self.stop_event.operation if stoppable and not mesh else "",
                        family="ipv4" if purpose == "adapter" else "none",
                    )
                    with attempt.watch(self.stop_event if stoppable else None):
                        if mesh:
                            attempt.update(Stage.CHECK)
                        fn()
                        if mesh or purpose == "restore":
                            attempt.update(Stage.READY, ready=True)
                else:
                    fn()
            except Exception as err:
                self.queue.put(("mesh_status" if mesh else "status", str(err)))
            finally:
                self.queue.put(("mesh_done" if mesh else "done", None))

        threading.Thread(target=work, daemon=True).start()

    def unlock(self) -> None:
        """Release a persistent FLURUX lock, including when the tunnel is offline."""
        if self.busy or self.closing or self.diagnosing:
            self.status.set("Остановите активный маршрут перед снятием блокировки.")
            return

        def release() -> None:
            unlock_network()
            self.notify("Сетевая блокировка FLURUX снята.")

        self.task(release)

    def install(self) -> None:
        """Provision only nodes named in the current profile."""
        if self.busy or self.closing or self.diagnosing:
            return
        try:
            p = self.collect()
        except ValueError as err:
            self.status.set(str(err))
            return
        if self.admin:
            self.status.set("Для настройки узлов по SSH запустите FLURUX с обычными правами.")
            return
        hosts = [n["ssh"] + " · " + n["type"] for n in p["nodes"] if n["ssh"]]
        if not hosts:
            self.status.set("Укажите SSH в настройках собственного узла.")
            return
        if not messagebox.askokcancel(
            "Настройка серверов",
            "Установить компоненты и применить конфигурацию на выбранных узлах?\n\n"
            + "\n".join(hosts),
            parent=self.root,
        ):
            return

        def apply() -> None:
            def checkpoint() -> None:
                self.store(copy.deepcopy(p))

            try:
                provision(p, self.notify, checkpoint)
            finally:
                self.queue.put(("edit", p))

        self.status.set("Подключение по SSH…")
        self.task(apply)

    def refresh_adapters(self) -> None:
        """Clear the old selection even when the new adapter list has the same order."""
        widget = self.adapter_choice
        if widget is None:
            return
        self.adapter_choices = []
        widget.set("")
        widget.configure(values=())
        try:
            self.adapter_choices = adapters()
        except OSError as exc:
            self.status.set(f"Не удалось получить список адаптеров. {exc}")
            return
        widget.configure(values=[item.label for item in self.adapter_choices])
        if not self.adapter_choices:
            self.status.set(
                "Нет активных адаптеров IPv4. Подключитесь к сети и нажмите «Обновить»."
            )

    def restore_dns(self) -> None:
        """Retry a pending rollback in the privileged window."""
        if self.admin and not self.busy and not self.closing and not self.diagnosing:
            self.status.set("Проверка прежних настроек DNS…")
            self.task(lambda: self.notify(recover_dns()), action="dns", purpose="restore")

    def _start_dns(self, profile: Obj) -> None:
        resolver = Resolver.read(profile.get("resolver", {}))
        validate_upstream(resolver)
        index = self.adapter_choice.current() if self.adapter_choice is not None else -1
        if not self.admin or not 0 <= index < len(self.adapter_choices):
            raise ValueError("Выберите адаптер IPv4.")
        adapter = self.adapter_choices[index]
        if not messagebox.askyesno(
            "FLURUX · DNS адаптера",
            f"Назначить 127.0.0.1 для DNS IPv4 на «{adapter.label}»?\n\n"
            f"Сервер · {resolver.name} · {resolver.protocol.upper()} · {resolver.address} "
            f"(порт {resolver.port}).\n"
            "FLURUX проверит example.com по UDP и TCP. Затем Windows запросит тестовое имя. "
            "При остановке программа вернёт прежний DNS. "
            "Другие адаптеры и IPv6 останутся без изменений.",
            default="no",
            parent=self.root,
        ):
            self.status.set("Настройки DNS не изменены.")
            return
        # No saved profile, imported flag or diagnostic run grants adapter consent.
        session = template("dns_catalog")
        session.update(resolver=asdict(resolver), engine_path=profile["engine_path"], local_port=53)
        self.status.set("Подготовка локального DNS на порту 53…")
        self.task(
            lambda: start_route(
                session,
                self.stop_event,
                self.notify,
                self.cache,
                dns_adapter=adapter,
                ready=lambda: self.queue.put(("route-ready", session)),
            ),
            action="dns",
            purpose="adapter",
            stoppable=True,
        )

    def start(self) -> None:
        """Start the selected route or select a mesh exit."""
        if self.busy or self.closing or self.diagnosing:
            return
        try:
            p = self.collect()
            validate(p)
            if self.admin and p["kind"] == "dns_catalog":
                self._start_dns(p)
                return
            self.store(p)
            self.refresh_names()
        except (OSError, ValueError) as err:
            self.status.set(str(err))
            return

        tor_exit = TorExits(p.get("exit_country", "")) if p["kind"].startswith("tor_") else None
        pool = (
            ProxyPool(self.saved, p)
            if supports(p) and (p.get("exit_group", "").strip() or p.get("exit_select"))
            else None
        )
        self.tor_exits, self.exit_pool = tor_exit, pool

        def ready(chosen: Obj) -> None:
            route_trace.step(Stage.READY, ready=True)
            self.queue.put(("route-ready", copy.deepcopy(chosen)))

        def work() -> None:
            if self.admin:
                if not (
                    (engine_name(p["kind"]) == "sing-box" and p["system_tun"]) or p["kind"] == "awg"
                ):
                    raise ValueError("Этот режим доступен при запуске с обычными правами.")
            else:
                synchronize(p)
            if self.stop_event.is_set():
                self.notify("Маршрут остановлен.")
                return
            self.store(copy.deepcopy(p))
            self.queue.put(("edit", p))
            if p["kind"] == "mesh_exit":
                if not p["nodes"][0]["host"]:
                    raise ValueError("Укажите Mesh-адрес выходного узла.")
                mesh_select(p["nodes"][0]["host"], p["engine_path"])
                self.notify("Выход Tailscale выбран. Отключение доступно на вкладке Mesh.")
            elif p["kind"] == "mesh_relay":
                self.notify(self.mesh_ping(p["nodes"][0]["host"], p["engine_path"]))
            if p["kind"].startswith("mesh_"):
                route_trace.step(Stage.READY, ready=True)
                options = Noise.read(p.get("noise", {}))
                if options.path != "off":
                    cover = CoverTraffic(options, self.notify)
                    try:
                        cover.start(None)
                        self.stop_event.wait()
                    finally:
                        cover.close()
            elif pool:
                pool.run(self.cache, self.stop_event, self.notify, ready)
            else:
                start_route(
                    p,
                    self.stop_event,
                    self.notify,
                    self.cache,
                    ready=lambda: ready(p),
                    background=True,
                    exits=tor_exit,
                )
                self.notify("Маршрут остановлен.")

        self.status.set("Подключение…")
        self.task(
            work,
            action=route_trace.profile_action(p),
            stoppable=not p["kind"].startswith("mesh_")
            or Noise.read(p.get("noise", {})).path != "off",
        )

    def mesh_exe(self) -> str:
        """Reuse a configured Mesh engine path if available."""
        if self.current["kind"].startswith("mesh_"):
            return next(
                (
                    str(var.get())
                    for node, key, var in self.bindings
                    if node is self.current and key == "engine_path"
                ),
                "",
            )
        return next(
            (
                str(p["engine_path"])
                for p in self.saved
                if p["kind"].startswith("mesh_") and p["engine_path"]
            ),
            "",
        )

    def refresh_mesh(self) -> None:
        """Refresh the local peer list."""
        exe = self.mesh_exe()
        self.task(
            lambda: self.queue.put(("peers", mesh_peers(exe))),
            mesh=True,
            action="mesh",
            purpose="peers",
        )

    def selected(self) -> str:
        """Read the selected peer address."""
        items = self.peers.selection()
        return items[0] if items else ""

    def mesh_ping(self, address: str, exe: str) -> str:
        """Show the transport actually observed by Tailscale."""
        if not address or not any(address in (n["ip"], n["name"]) for n in mesh_peers(exe)):
            raise ValueError("Выберите известный узел tailnet.")
        return command([binary("tailscale", exe), "ping", "--c=1", "--timeout=5s", address])

    def ping_mesh(self) -> None:
        """Probe the selected peer."""
        ip, exe = self.selected(), self.mesh_exe()
        self.task(
            lambda: self.queue.put(("mesh_status", self.mesh_ping(ip, exe))),
            mesh=True,
            action="mesh",
            purpose="ping",
        )

    def use_exit(self) -> None:
        """Route the Windows host through the selected peer."""
        ip = self.selected()
        if ip:
            self.change_exit(ip)

    def clear_exit(self) -> None:
        """Explicitly clear the persistent Tailscale exit preference."""
        self.change_exit("")

    def change_exit(self, ip: str) -> None:
        """Change and refresh the daemon preference."""
        exe = self.mesh_exe()

        def apply() -> None:
            mesh_select(ip, exe)
            self.queue.put(("peers", mesh_peers(exe)))
            self.queue.put(
                ("mesh_status", "Выход Tailscale выбран." if ip else "Выход Tailscale отключён.")
            )

        self.task(apply, mesh=True, action="mesh", purpose="select" if ip else "disconnect")

    def poll(self) -> None:
        """Apply background results on the main thread."""
        while True:
            try:
                kind, value = self.queue.get_nowait()
            except Empty:
                break
            if kind == "mesh_done":
                self.mesh_busy = False
                self._mesh_controls()
            elif kind == "route-ready" and isinstance(value, dict):
                self.active_profile = value
                self.refresh_exit()
            elif kind == "done":
                self.tor_exits, self.exit_pool = None, None
                self.active_profile = None
                self.busy = False
                self.stop_button.state(["disabled"])
                self._editing_controls()
            elif kind == "mesh_status":
                self.mesh_status.set(str(value))
            elif kind == "status":
                self.status.set(str(value))
            elif kind == "edit" and isinstance(value, dict):
                self.refresh_names()
                self.edit(value)
            elif kind == "peers" and isinstance(value, list):
                selected = self.selected()
                self.available_exits = {n["ip"] for n in value if n["online"] and n["exit"]}
                self.peers.delete(*self.peers.get_children())
                for n in value:
                    self.peers.insert(
                        "",
                        "end",
                        iid=n["ip"],
                        text=n["name"],
                        values=(
                            n["ip"],
                            "В сети" if n["online"] else "Офлайн",
                            "Выбран" if n["selected"] else "Доступен" if n["exit"] else "—",
                        ),
                    )
                if selected and self.peers.exists(selected):
                    self.peers.selection_set(selected)
                self.mesh_status.set(f"Узлов в tailnet: {len(value)}")
                self._mesh_controls()
        self.root.after(100, self.poll)
