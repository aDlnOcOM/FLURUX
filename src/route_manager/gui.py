import os
import subprocess
import threading
import tkinter as tk
import webbrowser
from collections.abc import Callable, Mapping
from dataclasses import replace
from datetime import datetime
from functools import partial
from pathlib import Path
from queue import Empty, SimpleQueue
from tkinter import filedialog, messagebox, ttk

from route_manager import ADMIN_PROFILE, FOLDER, PROFILE, flowseal, offline, readiness, startup
from route_manager.accessibility import AccessibleControls, named
from route_manager.advanced_gui import AdvancedPanel
from route_manager.chrome import WindowBar
from route_manager.component_status import Stage
from route_manager.config import (
    MODES,
    STRATEGIES,
    TOR_CHECK,
    TRANSPORTS,
    Settings,
    load_settings,
    prepare_tor,
    prepare_zapret,
    read_settings_file,
    save_settings,
    socks_port,
    validated_url,
    webtunnel_domains,
    zapret_options,
)
from route_manager.countries import REGIONS
from route_manager.desktop_instance import WindowRequests
from route_manager.desktop_layout import DesktopLayout
from route_manager.diagnostics_gui import DiagnosticsPanel
from route_manager.exit_gui import edit_exit
from route_manager.flurux_checks_gui import ServicePanel
from route_manager.flurux_gui import FluruxPanel
from route_manager.flurux_policy import LABEL as FLURUX_LABEL
from route_manager.flurux_policy import MODE as FLURUX_MODE
from route_manager.flurux_runtime import check_service
from route_manager.help_gui import HelpPanel
from route_manager.incident_gui import IncidentDialog
from route_manager.incident_history import IncidentHistory
from route_manager.noise import CoverTraffic, Noise, https_path, with_noise
from route_manager.noise_gui import edit_noise
from route_manager.private_files import clean_sessions, private_directory
from route_manager.recovery import MODES as RECOVERY_MODES
from route_manager.recovery import RestartRequest
from route_manager.route_motion import RouteMotion
from route_manager.route_trace import Attempt, StopSignal
from route_manager.runtime import Session, Update, check_route
from route_manager.security import program_files, protected_path
from route_manager.session_log import SessionLog
from route_manager.setup_gui import SetupPanel, recover_settings
from route_manager.setup_guide import validate_preferences
from route_manager.simple_gui import ModeSwitch, SimplePanel
from route_manager.task_policy import IPSETS, TASK_MODE
from route_manager.theme import (
    ACCENT,
    HERO,
    INK,
    INPUT,
    PANEL,
    TEXT,
    VERSION,
    NeonFrame,
    apply_style,
    text_navigation,
)
from route_manager.tor_access import TorAccessError, tor_file_access
from route_manager.tor_bundle import cached_tor, install_bundle, installed_tor, preferred_tor
from route_manager.tor_exits import TorExits
from route_manager.tor_scope import TorScope
from route_manager.tor_scope_gui import ScopeDialog
from route_manager.tor_tun import preflight as tun_preflight
from route_manager.tor_video import TorVideo
from route_manager.tor_video_gui import PerformanceDialog
from route_manager.youtube_backup import BackupError, edge_args, edge_path
from route_manager.youtube_backup_gui import BackupPanel
from route_manager.zapret_gui import ZapretPanel
from route_manager.zapret_presets import FAMILIES

TOR_LINK = "https://www.torproject.org/download/tor/"
BRIDGE_LINK = "https://support.torproject.org/ru/tor-browser/circumvention/getting-bridges/"
MODE_HELP = {
    "zapret": "Прямой доступ по списку доменов. Пакеты обрабатывает локальный winws2.",
    "tor": "Доступ через Tor для приложений с SOCKS5. Можно открыть отдельное окно Edge.",
    "both": "Обычный браузер использует Zapret. Клиенты SOCKS5 одновременно работают через Tor.",
    "cascade": "Zapret обрабатывает TLS к мостам WebTunnel на 443. Затем трафик идёт через Tor.",
}


def select_key(values: Mapping[str, str], display: str) -> str:
    """Resolve a combobox label to its configuration key."""
    return next(key for key, label in values.items() if label == display)


class SettingsReadError(Exception):
    """Stop before an unreadable profile can be overwritten by a default one."""

    def __init__(self, path: Path) -> None:
        super().__init__("Не удалось прочитать настройки FLURUX.")
        self.path = path


class App:
    """Tkinter window for selecting, starting and checking routes."""

    def __init__(self, root: tk.Tk, data: Path, entry: Path, *, admin: bool = False) -> None:
        self.root = root
        self.admin = admin
        legacy_settings = data / "settings.json"
        if admin:
            app_dir = program_files() / FOLDER
            protected_path(app_dir)
            data = private_directory(app_dir / ADMIN_PROFILE, admin=True)
        else:
            data = private_directory(Path(os.environ["LOCALAPPDATA"]) / PROFILE)
            # An abandoned browser cache can be large. Keep it off the UI thread.
            threading.Thread(
                target=clean_sessions, args=(data / "youtube-sessions",), daemon=True
            ).start()
        self.data = data
        self.entry = entry
        self.settings_path = data / "settings.json"
        try:
            source = self.settings_path
            if PROFILE == FOLDER and not admin and not source.exists() and legacy_settings.exists():
                source = legacy_settings
            if source.exists():
                saved, encrypted = read_settings_file(source)
                validate_preferences(saved)
                if not encrypted or source != self.settings_path:
                    save_settings(self.settings_path, saved)
            else:
                saved = load_settings(source)
        except (OSError, ValueError, TypeError, RecursionError) as exc:
            raise SettingsReadError(self.settings_path) from exc
        startup.advance(startup.Step.WIDGETS)
        self.setup_history = saved.setup_history
        self.desktop_layout = DesktopLayout.read(saved.desktop_layout)
        keep_history = not admin and startup.history_allowed(saved.diagnostic_history == "on")
        self.incidents = IncidentHistory(data, keep=keep_history)
        self.session_log = SessionLog(data, self.incidents.session, keep=keep_history, admin=admin)
        self.prior_count = 0
        self.journal_note = tk.StringVar()
        self.incident_dialog: IncidentDialog | None = None
        self.applying_guide = False
        self.last_journal_warning = ""
        self.events: SimpleQueue[Update] = SimpleQueue()
        self.exit_country = saved.exit_country
        self.video = TorVideo.read(saved.tor_video)
        self.scope_error = ""
        self.tor_recheck = saved.tor_recheck == "on"
        try:
            self.scope = TorScope.read(saved.tor_scope)
        except ValueError:
            self.scope = TorScope()
            self.scope_error = saved.tor_scope
        self.dumb_mode = tk.BooleanVar(value=not admin and saved.dumb_mode != "off")
        self.backup_label = tk.StringVar(value="Резерв YouTube")
        self.recovery_mode = tk.StringVar(
            value=RECOVERY_MODES.get(saved.recovery_mode, RECOVERY_MODES["confirm"])
        )
        self.restart_request: RestartRequest | None = None
        self.return_mode: str | None = None
        self.noise_profiles = saved.noise_profiles
        self.download_stop = threading.Event()
        self.downloading = False
        self.repair_only = False
        self.tor_resume: Callable[[str], None] | None = None
        self.session: Session | None = None
        self.pending: set[str] = set()
        self.tor_ready = False
        self.tor_port: int | None = None
        self.check_running = False
        self.inspecting = False
        self.inspection_label = tk.StringVar(value="Проверить компоненты")
        self.check_stop = StopSignal()
        self.check_engine = ""
        self.closing = False
        self.confirming_close = False
        self.window_requests: WindowRequests | None = None
        self.restart_zapret: Settings | None = None
        self.running_settings: Settings | None = None
        self.log_count = 0
        self.status: dict[str, ttk.Label] = {}
        self.ready_engines: set[str] = set()
        self.expected_engines: set[str] = set()
        self.overview = tk.StringVar(value="Отключено")
        self.mode = tk.StringVar(value=MODES.get(saved.mode, MODES["both"]))
        self.mode_help = tk.StringVar()
        self.winws = tk.StringVar(value=saved.winws)
        self.strategy = tk.StringVar(value=STRATEGIES.get(saved.strategy, STRATEGIES["split"]))
        cached = installed_tor(data)
        cached_path = preferred_tor(data, saved.tor)
        try:
            if not cached_path and cached.is_file():
                cached_path = str(cached)
        except PermissionError:
            # Keep the managed path so the connection can diagnose and repair it.
            cached_path = str(cached)
        self.tor = tk.StringVar(value=cached_path)
        self.transport = tk.StringVar(
            value=TRANSPORTS.get(saved.transport, TRANSPORTS["webtunnel"])
        )
        self.port = tk.StringVar(value=saved.socks_port)
        self.target = tk.StringVar(value=saved.target)
        self.probe_result = tk.StringVar(value="Проверка ещё не запускалась.")
        self.bridge_sets = {
            "webtunnel": saved.webtunnel_bridges,
            "obfs4": saved.obfs4_bridges,
            "snowflake": saved.snowflake_bridges,
            "direct": "",
        }
        self.shown_transport = select_key(TRANSPORTS, self.transport.get())
        self.bridge_hint = tk.StringVar()

        import ctypes

        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(
            "FLURUX.SystemVPN" if admin else "FLURUX.Desktop"
        )
        root.title("FLURUX · Системный VPN" if admin else "FLURUX")
        app_icon = entry.parent / "FLURUX.ico"
        if app_icon.is_file():
            root.iconbitmap(str(app_icon))  # type: ignore[no-untyped-call]  # Tk stubs
        root.geometry(
            f"{min(1080, max(800, root.winfo_screenwidth() - 72))}x{min(690, max(590, root.winfo_screenheight() - 110))}"
        )
        scale = max(1.0, float(root.tk.call("tk", "scaling")) * 0.75)
        root.minsize(
            min(round(800 * scale), max(800, root.winfo_screenwidth() - 16)),
            min(round(590 * scale), max(590, root.winfo_screenheight() - 60)),
        )
        self.hosted = False
        self.editor_request = ""
        self.dashboard_simple = self.dumb_mode.get()
        root.protocol("WM_DELETE_WINDOW", self.dismiss)
        apply_style(root)
        self.motion = RouteMotion(root, saved.motion, self._save_motion, admin=admin)
        shell = ttk.Frame(root, padding=5, borderwidth=0, relief="flat")
        shell.pack(fill="both", expand=True)
        header = ttk.Frame(shell, padding=(6, 0, 2, 0))
        header.pack(fill="x")
        self.chrome = WindowBar(root, header, self.dismiss, VERSION, admin, shell)
        self.mode_switch = ModeSwitch(self.chrome.switch_slot, self)
        if not admin:
            self.mode_switch.pack(side="left", padx=(4, 12))
        outer = ttk.Frame(shell, padding=(5, 4, 5, 3))
        outer.pack(fill="both", expand=True)
        self.workspace = outer
        self.recovery_bar = ttk.Frame(shell, padding=(8, 3))
        self.recovery_bar.columnconfigure(0, weight=1)
        self.recovery_text = named(
            ttk.Label(self.recovery_bar, style="Meta.TLabel", width=1, wraplength=415),
            "Подтверждение восстановления",
        )
        self.recovery_text.grid(row=0, column=0, sticky="ew", padx=(0, 5))
        self.keep_connection = ttk.Button(self.recovery_bar, text="Без перезапуска")
        self.keep_connection.grid(row=0, column=1, padx=(0, 6))
        self.allow_restart = ttk.Button(
            self.recovery_bar, text="Перезапустить", style="Primary.TButton"
        )
        self.allow_restart.grid(row=0, column=2)
        tabs = named(ttk.Notebook(outer, style="Main.TNotebook"), "Разделы FLURUX")
        tabs.pack(fill="both", expand=True)
        connection = ttk.Frame(tabs)
        settings = ttk.Frame(tabs)
        journal = ttk.Frame(tabs)
        tabs.add(connection, text="Подключение")
        tabs.add(settings, text="Настройки")
        tabs.add(journal, text="Журнал")
        connection_controls = ttk.Frame(connection)
        settings_controls = ttk.Frame(settings)
        self._connection(connection_controls)
        self._settings(settings_controls)
        if not admin:
            connection_controls.pack(fill="both", expand=True)
            settings_controls.pack(fill="both", expand=True)
        if not admin and (entry.parent / "FLURUX.exe").is_file():
            ttk.Button(
                settings_controls, text="Открыть системный VPN…", command=self.open_system_vpn
            ).grid(row=1, column=0, columnspan=2, sticky="w", pady=(5, 0))
        self._journal(journal)
        self.journal_page = journal
        self.advanced = AdvancedPanel(tabs, data, admin=admin)
        self.advanced.history = self.incidents
        zapret_page = ttk.Frame(tabs)
        tabs.add(zapret_page, text="Zapret")
        self.zapret = ZapretPanel(zapret_page, self, saved)
        flurux_page = ttk.Frame(tabs)
        tabs.add(flurux_page, text=FLURUX_LABEL)
        self.flurux = FluruxPanel(flurux_page, self.zapret, saved)
        self.domains = self.zapret.domains
        if not admin:
            self.zapret.pack(fill="both", expand=True)
            self.flurux.pack(fill="both", expand=True)
        self.user_tabs = {
            "connection": connection,
            "zapret": zapret_page,
            "flurux": flurux_page,
            "settings": settings,
            "mesh": self.advanced.mesh_page,
        }
        tabs.insert(1, self.advanced.page)
        tabs.insert(2, self.advanced.mesh_page)
        tabs.insert(1, zapret_page)
        tabs.insert(2, flurux_page)
        tabs.insert(settings, self.advanced.dns_page)
        tabs.enable_traversal()
        if admin:
            for name, page in self.user_tabs.items():
                ttk.Label(
                    page,
                    text="Откройте раздел в этой же учётной записи. Системный VPN продолжит работу в отдельном окне.",
                    wraplength=530,
                ).pack(anchor="w", padx=14, pady=14)
                ttk.Button(
                    page,
                    text="Открыть раздел",
                    command=partial(self.open_user_tab, name),
                ).pack(anchor="w", padx=14)
            tabs.select(self.advanced.page)  # type: ignore[no-untyped-call]
        self.diagnostics = DiagnosticsPanel(tabs, self)
        self.help = HelpPanel(tabs)
        self.services = ServicePanel(outer, self)
        self.backup = BackupPanel(outer, self, saved)
        self.simple = SimplePanel(outer, self, saved)
        self.guide = SetupPanel(outer, self)
        self.recovery_mode.trace_add("write", self._change_recovery)
        self._show_mode()

        def context_help(event: object = None) -> str:
            if self.guide.winfo_manager():
                (self.guide.report if self.guide.reviewing else self.guide.explanation).focus_set()
                return "break"
            if self.backup.winfo_manager():
                self.backup.status.set(
                    "Загрузите расширение, свяжите нужный профиль и нажмите «Проверить связь». Если прокси занят, выберите отдельное окно Edge."
                    if self.backup.opening == "profile"
                    else "«Открыть YouTube» запускает резерв вручную. Закройте его последнее окно, чтобы освободить маршрут. Esc возвращает назад."
                )
                return "break"
            if self.services.winfo_manager():
                if self.services.long.winfo_manager():
                    self.services.long.notice.set(
                        "Выберите задачи и нажмите «Начать». В таблице выберите строку для подсказки. "
                        "Esc остановит тест и сохранит частичный отчёт."
                    )
                    return "break"
                self.services.detail.set(
                    "Выберите строку для пояснения. Для сравнения нажмите «Закрепить A», затем «Проверить B». "
                    "Разница B − A показывает изменение скорости или задержки. Esc отменяет проверку и возвращает назад."
                )
                return "break"
            if self.dumb_mode.get():
                self.simple.show_settings()
                return "break"
            where = tabs.tab(tabs.select(), "text")  # type: ignore[no-untyped-call]  # Tk stubs
            current = select_key(MODES, self.mode.get())
            key = {
                "Каскады": self.advanced.current["kind"],
                "Zapret": "game_chat"
                if self.zapret.pages.select() == str(self.zapret.chat)  # type: ignore[no-untyped-call]
                else "zapret_tasks"
                if self.zapret.pages.select() == str(self.zapret.tasks)  # type: ignore[no-untyped-call]
                else "zapret",
                "Mesh": "mesh",
                FLURUX_LABEL: "flurux",
                "База DNS": "dns_catalog",
                "Настройки": "settings",
                "Тесты": "diagnostics",
                "Журнал": "journal",
                "Подключение": current if current in ("tor", "zapret") else "both",
            }.get(where, "home")
            self.help.show(key)
            return "break"

        root.bind("<F1>", context_help)
        root.bind(
            "<Escape>",
            lambda e: (
                self.guide.close()
                if self.guide.winfo_manager()
                else self.backup.back()
                if self.backup.winfo_manager()
                else self.services.back()
                if self.services.winfo_manager()
                else None
            ),
            add="+",
        )
        ttk.Button(
            self.advanced.footer,
            text="Справка · F1",
            command=lambda: self.help.show(self.advanced.current["kind"]),
        ).grid(row=0, column=1, sticky="e", padx=(6, 0))
        ttk.Button(
            self.advanced.footer,
            text="Тест профиля",
            command=lambda: self.diagnostics.open("profile"),
        ).grid(row=0, column=2, sticky="e", padx=4)
        self.accessibility = AccessibleControls(root)
        self._mode_changed()
        self._transport_changed()
        self._refresh_controls()
        root.after(100, self._poll)

    def _change_recovery(self, *_: str) -> None:
        if self.applying_guide:
            return
        mode = select_key(RECOVERY_MODES, self.recovery_mode.get())
        switching = self.session.recovery.configure(mode) if self.session else False
        # The diagnostics panel identifies its active route by the snapshot's identity.
        # Live permission changes belong only to the session controller.
        self._show_recovery()
        message = f"Восстановление · {RECOVERY_MODES[mode]}."
        if switching:
            message += " Перезапуск уже начался. Выбор действует со следующей попытки."
        elif mode == "auto":
            message += " При автоповторе перезапуск может прервать звонок."
        try:
            saved = load_settings(self.settings_path)
            save_settings(self.settings_path, replace(saved, recovery_mode=mode))
        except (OSError, ValueError):
            message += " Не удалось сохранить выбор для следующего запуска."
        self.zapret.notice.set(message)
        self.simple.message.set(message)
        self._log("zapret", message)

    def _answer_recovery(self, request: RestartRequest, accept: bool) -> None:
        if self.session and not self.session.stop.is_set() and not self.closing:
            self.session.recovery.answer(request, accept)
        self._show_recovery()

    def _show_recovery(self) -> None:
        session = self.session
        request = (
            session.recovery.pending
            if session
            and not session.stop.is_set()
            and "zapret" in self.pending
            and not self.closing
            else None
        )
        if request is self.restart_request:
            return
        self.restart_request = request
        if request is None:
            self.recovery_bar.pack_forget()
            return
        self.recovery_text.configure(
            text=f"Сбой · {request.services}. Перезапуск может прервать звонок Discord."
        )
        self.keep_connection.configure(command=partial(self._answer_recovery, request, False))
        self.allow_restart.configure(command=partial(self._answer_recovery, request, True))
        self.recovery_bar.pack(before=self.workspace, fill="x")

    def _save_motion(self, preference: str) -> None:
        try:
            saved = load_settings(self.settings_path)
            save_settings(self.settings_path, replace(saved, motion=preference))
        except (OSError, ValueError) as exc:
            self._log("app", str(exc))

    def _show_mode(self) -> None:
        self.backup.pack_forget()
        if self.services.winfo_manager():
            self.services.hide()
        if self.dumb_mode.get():
            self.help.tabs.pack_forget()
            self.simple.pack(fill="both", expand=True)
            self.simple.refresh()
        else:
            self.simple.pack_forget()
            self.help.tabs.pack(fill="both", expand=True)

    def toggle_mode(self) -> None:
        """Keep the session and edits intact when switching desktop workspaces."""
        if self.admin:
            return
        self.dashboard_simple = self.dumb_mode.get()
        self._show_mode()
        self.mode_switch.focus_set()
        try:
            saved = load_settings(self.settings_path)
            save_settings(
                self.settings_path,
                replace(
                    saved,
                    dumb_mode="on" if self.dumb_mode.get() else "off",
                    simple_options=self.simple.options().encode(),
                ),
            )
        except (OSError, ValueError) as exc:
            self.simple.message.set(str(exc))
            self._log("app", str(exc))

    def show_full_tab(self, tab: str) -> None:
        """Honor a direct launcher request without saving a mode preference."""
        if not self.admin and tab in self.user_tabs:
            self.dumb_mode.set(False)
            self._show_mode()
            self.help.tabs.select(self.user_tabs[tab])  # type: ignore[no-untyped-call]

    def open_user_tab(self, tab: str) -> None:
        """Open the selected page with the current account’s ordinary permissions."""
        exe = self.entry.parent / "FLURUX.exe"
        if not exe.is_file():
            messagebox.showinfo(
                "FLURUX", "Откройте FLURUX в обычном режиме через меню «Пуск».", parent=self.root
            )
            return
        try:
            subprocess.Popen([str(exe), "/ordinary", tab], cwd=exe.parent)
        except OSError as error:
            messagebox.showerror("FLURUX", str(error), parent=self.root)

    def open_system_vpn(self) -> None:
        """Open the installed, protected system VPN workspace."""
        if self.hosted and not messagebox.askokcancel(
            "Системный VPN",
            "Для управления системным VPN Windows запросит права администратора. "
            "Защищённое окно откроется отдельно. Текущее подключение сохранится. Продолжить?",
            parent=self.root,
            default="cancel",
        ):
            return
        exe = self.entry.parent / "FLURUX.exe"
        try:
            subprocess.Popen([str(exe), "/system"], cwd=exe.parent)
        except OSError as error:
            messagebox.showerror("Системный VPN", str(error), parent=self.root)

    def _card(
        self,
        parent: ttk.Frame,
        title: str,
        row: int = 0,
        column: int = 0,
        *,
        padding: tuple[int, ...] = (0, 0, 0, 0),
    ) -> ttk.Frame:
        panel = NeonFrame(parent, surface=PANEL, gold=False, cut=15)
        panel.grid(
            row=row,
            column=column,
            sticky="nsew",
            padx=(padding[0], padding[2]),
            pady=(padding[1], padding[3]),
        )
        card = panel.body
        card.configure(padding=(4, 1))
        heading = ttk.Frame(card, style="Card.TFrame")
        heading.pack(anchor="w")
        tk.Frame(heading, bg=ACCENT, width=3, height=15, takefocus=False).pack(
            side="left", padx=(0, 8)
        )
        ttk.Label(heading, text=title, style="CardHeading.TLabel").pack(side="left")
        return card

    def _connection(self, parent: ttk.Frame) -> None:
        parent.columnconfigure((0, 1), weight=1, uniform="routes")
        parent.rowconfigure(0, weight=1)
        parent.rowconfigure(1, weight=0)
        hero_frame = NeonFrame(parent, surface=HERO, cut=18)
        hero_frame.grid(row=0, column=0, columnspan=2, sticky="nsew", pady=(0, 10))
        hero = hero_frame.body
        hero.columnconfigure(0, weight=6, uniform="hero")
        hero.columnconfigure(1, weight=5, uniform="hero")
        hero.rowconfigure(0, weight=1)

        overview = ttk.Frame(hero, style="Hero.TFrame", padding=(20, 10))
        overview.grid(row=0, column=0, sticky="w")
        ttk.Label(overview, text="СОСТОЯНИЕ МАРШРУТА", style="Kicker.TLabel").pack(anchor="w")
        ttk.Label(overview, textvariable=self.overview, style="HeroTitle.TLabel").pack(
            anchor="w", pady=(3, 7)
        )
        engines = ttk.Frame(overview, style="Hero.TFrame")
        engines.pack(anchor="w")
        for column, (engine, title) in enumerate((("tor", "Tor"), ("zapret", "Zapret"))):
            box = ttk.Frame(engines, style="Hero.TFrame")
            box.grid(row=0, column=column, sticky="nw", padx=(0, 18))
            ttk.Label(box, text=title, style="Engine.TLabel").pack(anchor="w")
            label = ttk.Label(box, text="Остановлен", style="EngineState.TLabel", wraplength=144)
            label.pack(anchor="w")
            self.status[engine] = label
        art = self.motion.canvas(hero)
        art.grid(row=0, column=1, sticky="nsew", padx=(0, 4), pady=2)

        profile = self._card(parent, "Маршрут", row=1, column=0, padding=(0, 0, 5, 0))
        self._caption(profile, "Режим подключения")
        self.mode_box = self._choice(profile, self.mode, MODES)
        self.mode_box.pack(fill="x")
        self.mode_box.bind("<<ComboboxSelected>>", self._mode_changed)
        instructions = ttk.Label(
            profile, textvariable=self.mode_help, style="CardMuted.TLabel", wraplength=320
        )
        instructions.pack(anchor="w", pady=(7, 8), fill="x")
        instructions.bind(
            "<Configure>", lambda e: instructions.configure(wraplength=max(120, e.width - 4))
        )
        actions = ttk.Frame(profile, style="Card.TFrame")
        actions.pack(fill="x")
        self.start_button = ttk.Button(
            actions, text="Запустить", style="Primary.TButton", command=self.start
        )
        self.start_button.pack(side="left", padx=(0, 6))
        self.stop_button = ttk.Button(actions, text="Остановить", command=self.stop)
        self.stop_button.pack(side="left")
        ttk.Button(actions, text="Шум…", command=self.edit_noise).pack(side="left", padx=4)
        proxy = ttk.Frame(profile, style="Card.TFrame")
        self.tor_clients = proxy
        self.zapret_link = ttk.Button(profile, text="Управление Zapret", command=self.show_zapret)
        proxy.pack(fill="x", side="bottom", pady=(7, 0))
        ttk.Separator(proxy).pack(fill="x", pady=(0, 6))
        ttk.Label(proxy, text="Клиенты Tor", style="CardMuted.TLabel").pack(anchor="w", pady=(0, 3))
        client_actions = ttk.Frame(proxy, style="Card.TFrame")
        client_actions.pack(anchor="w")
        self.edge_button = ttk.Button(client_actions, text="Edge через Tor", command=self.open_edge)
        self.edge_button.pack(side="left", padx=(0, 5))
        self.copy_button = ttk.Button(
            client_actions, text="Копировать SOCKS5", command=self.copy_proxy
        )
        self.copy_button.pack(side="left")
        self.scope_button = ttk.Button(
            client_actions, text="Маршрутизация TOR…", command=self.routing
        )

        check = self._card(parent, "Проверка доступа", row=1, column=1, padding=(5, 0, 0, 0))
        self._caption(check, "Адрес сайта")
        self.target_field = named(ttk.Entry(check, textvariable=self.target), "Адрес сайта")
        self.target_field.pack(fill="x")
        controls = ttk.Frame(check, style="Card.TFrame")
        controls.pack(fill="x", pady=(8, 5))
        self.direct_check = ttk.Button(
            controls, text="Без SOCKS5", command=lambda: self.check(False)
        )
        self.direct_check.pack(side="left", padx=(0, 6))
        self.tor_check = ttk.Button(controls, text="Через Tor", command=lambda: self.check(True))
        self.tor_check.pack(side="left")
        self.ip_check = ttk.Button(
            check, text="Подтвердить выход Tor", command=lambda: self.check(True, identity=True)
        )
        self.ip_check.pack(anchor="w", pady=(0, 5))
        self.exit_button = ttk.Button(check, text="Выходной IP…", command=self.choose_exit)
        self.exit_button.pack(anchor="w")
        feedback = ttk.Frame(check, style="Card.TFrame")
        feedback.pack(side="bottom", fill="x")
        ttk.Separator(feedback).pack(fill="x", pady=(0, 6))
        ttk.Label(feedback, text="Результат проверки", style="Card.TLabel").pack(
            anchor="w", pady=(0, 3)
        )
        result = ttk.Label(
            feedback, textvariable=self.probe_result, style="CardMuted.TLabel", wraplength=290
        )
        result.pack(anchor="w", fill="x")
        result.bind("<Configure>", lambda e: result.configure(wraplength=max(120, e.width - 4)))

    def _settings(self, parent: ttk.Frame) -> None:
        parent.columnconfigure((0, 1), weight=1, uniform="settings")
        parent.rowconfigure(0, weight=1)
        zapret = self._card(parent, "Zapret", padding=(0, 0, 7, 0))
        tor = self._card(parent, "Tor", column=1, padding=(7, 0, 0, 0))
        ttk.Label(
            zapret,
            text="Установка движка, стратегия, сайты и порты доступны на вкладке Zapret. Эти параметры также используются в комбинированных маршрутах.",
            wraplength=274,
            style="CardMuted.TLabel",
        ).pack(anchor="w", pady=8)
        ttk.Button(zapret, text="Управление Zapret", command=self.show_zapret).pack(
            anchor="w", pady=(0, 9)
        )
        ttk.Button(
            zapret, text="Сохранить настройки", style="Primary.TButton", command=self.save
        ).pack(anchor="w", pady=(5, 0))

        self.settings_feedback = tk.StringVar()
        self.guide_button = ttk.Button(
            zapret, text="Помощник настройки", command=lambda: self.guide.open()
        )
        self.guide_button.pack(anchor="w", pady=(5, 0))
        ttk.Button(zapret, textvariable=self.inspection_label, command=self.inspect_route).pack(
            anchor="w", pady=(5, 0)
        )
        ttk.Button(zapret, text="Диагностика…", command=self.show_incidents).pack(
            anchor="w", pady=(5, 0)
        )
        ttk.Label(
            zapret, textvariable=self.settings_feedback, style="CardMuted.TLabel", wraplength=260
        ).pack(anchor="w")
        self._file_field(tor, "Файл tor.exe", self.tor, "tor.exe", TOR_LINK)
        self._caption(tor, "Транспорт")
        box = self._choice(tor, self.transport, TRANSPORTS)
        box.pack(fill="x")
        box.bind("<<ComboboxSelected>>", self._transport_changed)
        self._caption(tor, "Строки мостов")
        self.bridges = named(self._text(tor, 4), "Строки мостов")
        self.bridges.insert("1.0", self.bridge_sets[self.shown_transport])
        ttk.Label(
            tor, textvariable=self.bridge_hint, style="CardMuted.TLabel", wraplength=304
        ).pack(anchor="w", pady=(5, 6))
        extra = ttk.Frame(tor, style="Card.TFrame")
        extra.pack(fill="x")
        ttk.Label(extra, text="Порт SOCKS5", style="Card.TLabel").pack(side="left", padx=(0, 5))
        named(ttk.Entry(extra, textvariable=self.port, width=6), "Порт SOCKS5").pack(side="left")
        ttk.Button(extra, text="Получить мосты", command=lambda: webbrowser.open(BRIDGE_LINK)).pack(
            side="right"
        )
        tools = ttk.Frame(tor, style="Card.TFrame")
        tools.pack(anchor="w", pady=(6, 0))
        ttk.Button(tools, text="Производительность Tor…", command=self.performance).pack(
            side="left"
        )
        ttk.Button(tools, text="Маршрутизация TOR…", command=self.routing).pack(side="left", padx=4)

    def routing(self) -> None:
        """Edit the isolated TOR mode for the next connection."""
        if not self.closing:
            ScopeDialog(self)

    def performance(self) -> None:
        """Show the shared video panel in a native or hosted window."""
        if not self.closing:
            PerformanceDialog(self)

    def show_incidents(self, operation: str = "") -> None:
        """Open or raise the local component reports for this user."""
        if self.closing:
            return
        if not self.incident_dialog or not self.incident_dialog.winfo_exists():
            self.incident_dialog = IncidentDialog(self)
        self.incident_dialog.select_attempt(operation)
        if not self.hosted:
            self.incident_dialog.deiconify()
            self.incident_dialog.lift()
        self.incident_dialog.picker.focus_set()

    def _journal(self, parent: ttk.Frame) -> None:
        ttk.Label(parent, text="Журнал событий", style="Section.TLabel").pack(
            anchor="w", pady=(0, 6)
        )
        toolbar = ttk.Frame(parent)
        toolbar.pack(fill="x", pady=(0, 7))
        ttk.Button(toolbar, text="Копировать", command=self.copy_log).pack(side="left", padx=(0, 7))
        ttk.Button(toolbar, text="Очистить", command=self.clear_log).pack(side="left")
        ttk.Button(toolbar, text="Диагностика…", command=self.show_incidents).pack(side="right")
        ttk.Label(parent, textvariable=self.journal_note, wraplength=760).pack(
            anchor="w", pady=(0, 6)
        )
        log_border = NeonFrame(parent, gold=False)
        log_border.pack(fill="both", expand=True)
        log_frame = log_border.body
        scrollbar = ttk.Scrollbar(log_frame)
        scrollbar.pack(side="right", fill="y")
        self.journal = named(self._text(log_frame, 12, expand=True), "Журнал событий")
        self.journal.configure(
            yscrollcommand=scrollbar.set, font=("Consolas", 10), state="disabled"
        )
        scrollbar.configure(command=self.journal.yview)
        self.refresh_journal()

    def refresh_journal(self) -> None:
        """Show earlier milestones above the current live log without copying private lines."""
        current = self.log_count - self.prior_count
        previous = self.session_log.previous()
        if previous:
            previous.append(f"—— Текущий сеанс {self.incidents.session[:8].upper()} ——")
        previous = previous[max(0, len(previous) + current - 500) :]
        self.journal.configure(state="normal")
        if self.prior_count:
            self.journal.delete("1.0", f"{self.prior_count + 1}.0")
        if previous:
            self.journal.insert("1.0", "\n".join(previous) + "\n")
        self.prior_count = len(previous)
        self.log_count = current + self.prior_count
        self.journal.configure(state="disabled")
        self.journal.see("end")
        self._journal_status()

    def _journal_status(self) -> None:
        self.last_journal_warning = self.session_log.warning
        self.journal_note.set(
            self.session_log.warning
            or (
                "За 7 дней сохраняются до 300 событий без текста сообщений. Полный вывод доступен в этом сеансе."
                if self.session_log.enabled
                else "Журнал хранится только в памяти до закрытия окна."
            )
        )

    def _file_field(
        self, parent: ttk.Frame, title: str, variable: tk.StringVar, name: str, link: str
    ) -> None:
        self._caption(parent, title)
        row = ttk.Frame(parent, style="Card.TFrame")
        row.pack(fill="x")
        named(ttk.Entry(row, textvariable=variable, width=17), title).pack(
            side="left", fill="x", expand=True
        )
        ttk.Button(row, text="Обзор", command=lambda: self.choose_file(variable, name)).pack(
            side="left", padx=(5, 0)
        )
        actions = ttk.Frame(parent, style="Card.TFrame")
        actions.pack(anchor="w", pady=(5, 0))
        ttk.Button(actions, text="Папка Tor", command=self._tor_folder).pack(side="left")
        ttk.Button(actions, text="Восстановить", command=lambda: self._get_tor(repair=True)).pack(
            side="left", padx=4
        )
        ttk.Button(actions, text="Сайт Tor", command=lambda: webbrowser.open(link)).pack(
            side="left"
        )

    def inspect_route(self) -> None:
        """Inspect the current mode without saving drafts or requesting elevation."""
        if self.admin or self.closing or self.inspecting:
            return
        if (
            self.pending
            or self.downloading
            or self.simple.request
            or self.zapret.busy
            or self.advanced.busy
            or self.diagnostics.busy
        ):
            messagebox.showinfo(
                "Проверка компонентов", "Сначала завершите текущую операцию.", parent=self.root
            )
            return
        try:
            if self.dumb_mode.get():
                options = self.simple.options()
                region = self.simple._region() if options.route != "zapret" else self.exit_country
                draft = options.template(
                    load_settings(self.settings_path), region, self.tor.get().strip()
                )
            else:
                draft = self._settings_snapshot()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Проверка компонентов", str(exc), parent=self.root)
            return
        self.inspecting = True
        self.inspection_label.set("Идёт проверка…")

        def inspect() -> None:
            try:
                result = readiness.report(
                    self.entry.parent, self.data, draft, compare_core=self.hosted and not self.admin
                )
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as exc:
                result = f"Не удалось завершить проверку. {exc}"
            self.events.put(Update("app", "inspection", result))

        threading.Thread(target=inspect, daemon=True).start()

    def _tor_folder(self) -> None:
        exe = Path(self.tor.get().strip()) if self.tor.get().strip() else installed_tor(self.data)
        try:
            with tor_file_access("tor_files"):
                if (
                    not exe.is_absolute()
                    or exe.name.lower() != "tor.exe"
                    or not exe.parent.is_dir()
                ):
                    self.settings_feedback.set(
                        "Папка Tor не найдена. Выберите файл или нажмите «Восстановить»."
                    )
                    return
                os.startfile(exe.parent)
        except OSError as exc:
            self.settings_feedback.set(str(exc))

    @staticmethod
    def _choice(parent: ttk.Frame, value: tk.StringVar, values: Mapping[str, str]) -> ttk.Combobox:
        label = (
            "Режим подключения"
            if values is MODES
            else "Стратегия"
            if values is STRATEGIES
            else "Транспорт"
        )
        return named(
            ttk.Combobox(
                parent, textvariable=value, values=tuple(values.values()), state="readonly"
            ),
            label,
        )

    @staticmethod
    def _caption(parent: ttk.Frame, text: str) -> None:
        ttk.Label(parent, text=text, style="Card.TLabel").pack(anchor="w", pady=(8, 3))

    @staticmethod
    def _text(parent: ttk.Frame, height: int, *, expand: bool = False) -> tk.Text:
        text = tk.Text(
            parent,
            font=("Segoe UI", 10),
            height=height,
            width=1,
            wrap="word",
            background=INPUT,
            foreground=TEXT,
            insertbackground=TEXT,
            selectbackground=ACCENT,
            selectforeground=INK,
            highlightthickness=1,
            highlightbackground=INPUT,
            highlightcolor=ACCENT,
            borderwidth=0,
            padx=7,
            pady=6,
            undo=True,
        )
        text.pack(fill="both" if expand else "x", expand=expand)
        text_navigation(text)
        return text

    def _mode_changed(self, event: "tk.Event[tk.Misc] | None" = None) -> None:
        mode = select_key(MODES, self.mode.get())
        if mode == "tor":
            self.scope_button.pack(side="left", padx=(5, 0))
            scope = self.session.scope if self.session and self.pending else self.scope
            video = (
                TorVideo.read(self.running_settings.tor_video)
                if self.pending and self.running_settings
                else self.video
            )
            self.mode_help.set(scope.summary() + " " + video.paths_label + ".")
        else:
            self.scope_button.pack_forget()
            self.mode_help.set(MODE_HELP[mode])
        if mode == "zapret":
            self.tor_clients.pack_forget()
            self.zapret_link.pack(side="bottom", anchor="w", pady=(7, 0))
        else:
            self.zapret_link.pack_forget()
            self.tor_clients.pack(fill="x", side="bottom", pady=(7, 0))
        self._refresh_controls()

    def _transport_changed(self, event: "tk.Event[tk.Misc] | None" = None) -> None:
        self.bridge_sets[self.shown_transport] = self.bridges.get("1.0", "end-1c")
        self.shown_transport = select_key(TRANSPORTS, self.transport.get())
        self.bridges.configure(state="normal")
        self.bridges.delete("1.0", "end")
        self.bridges.insert("1.0", self.bridge_sets[self.shown_transport])
        if self.shown_transport == "direct":
            self.bridges.configure(state="disabled")
        hints = {
            "direct": "Прямое подключение к сети Tor.",
            "snowflake": "Пустое поле: мосты из сборки Tor.",
        }
        self.bridge_hint.set(
            hints.get(self.shown_transport, "Вставьте полные строки, по одной на строку.")
        )

    def _settings_snapshot(self) -> Settings:
        self.bridge_sets[self.shown_transport] = self.bridges.get("1.0", "end-1c")
        return Settings(
            mode=select_key(MODES, self.mode.get()),
            dumb_mode="on"
            if (self.dashboard_simple if self.hosted else self.dumb_mode.get())
            else "off",
            simple_options=self.simple.options().encode(),
            setup_history=self.setup_history,
            recovery_mode=select_key(RECOVERY_MODES, self.recovery_mode.get()),
            youtube_backup=self.backup.mode,
            youtube_route=self.backup.route,
            youtube_opening=self.backup.opening,
            youtube_pair=self.backup.pair,
            youtube_browser_exe=self.backup.exe,
            youtube_quality=self.backup.quality,
            tor_video=self.video.encode(),
            tor_scope=self.scope_error or self.scope.encode(),
            tor_recheck="on" if self.tor_recheck else "off",
            youtube_feedback="on" if self.backup.use_video.get() else "off",
            motion=self.motion.preference,
            desktop_layout=self.desktop_layout.encode(),
            diagnostic_history="on" if self.incidents.persistent else "off",
            noise_profiles=self.noise_profiles,
            exit_country=self.exit_country,
            flow_profile=self.zapret.selected_profile(),
            flurux_options=self.flurux.policy().encode(),
            game_filter=select_key(flowseal.GAME, self.zapret.game.get()),
            youtube_ws=select_key(flowseal.YOUTUBE, self.zapret.youtube.get()),
            task_rules=self.zapret.tasks.rules(),
            task_checks=self.zapret.tasks.options().encode(),
            task_good=self.zapret.tasks.good,
            **self.zapret.chat.values(),
            flow_ipset=select_key(IPSETS, self.zapret.tasks.ipset.get()),
            auto_flow="on" if self.zapret.auto.get() else "off",
            winws=self.winws.get().strip(),
            strategy=select_key(STRATEGIES, self.strategy.get()),
            domains=self.domains.get("1.0", "end-1c"),
            exclude_domains=self.zapret.excluded.get("1.0", "end-1c"),
            ips=self.zapret.ips.get("1.0", "end-1c"),
            exclude_ips=self.zapret.excluded_ips.get("1.0", "end-1c"),
            ip_family=select_key(FAMILIES, self.zapret.family.get()),
            tcp_ports=self.zapret.tcp.get(),
            udp_ports=self.zapret.udp.get(),
            tor=self.tor.get().strip(),
            transport=self.shown_transport,
            socks_port=self.port.get().strip(),
            target=self.target.get().strip(),
            webtunnel_bridges=self.bridge_sets["webtunnel"],
            obfs4_bridges=self.bridge_sets["obfs4"],
            snowflake_bridges=self.bridge_sets["snowflake"],
        )

    def choose_exit(self) -> None:
        """Save an exit preference or request a new verified IP from the active Tor session."""
        session = self.session if self.tor_ready else None
        exits = session.exits if session else None

        def apply(region: str, remember: bool) -> None:
            if session and (
                session is not self.session or session.stop.is_set() or not self.tor_ready
            ):
                raise ValueError("Сеанс изменился. Откройте выбор IP заново.")
            self.apply_exit(region, remember)

        edit_exit(
            self.root,
            self.exit_country,
            current=exits.current if exits else None,
            apply=apply,
            hint="Страна относится к выходу Tor. WebTunnel и другие мосты сохраняются. IP подтверждает Tor Project, страну определяет GeoIP Tor.",
        )

    def apply_exit(self, region: str, remember: bool) -> None:
        """Apply the same verified Tor exit change in either interface."""
        session = self.session if self.tor_ready else None
        exits = session.exits if session and not session.stop.is_set() else None
        if exits and session and session.scope.mode != "local":
            raise ValueError(
                "Для смены выхода остановите системный TOR и выберите страну до подключения."
            )
        if exits and self.video.stable and self.backup.watching():
            if not self.video.allow_change:
                raise ValueError("Просмотр защищён. Разрешите смену IP в «Производительности Tor».")
            if not messagebox.askyesno(
                "Смена выхода Tor",
                "Смена IP может прервать просмотр. Сменить выход сейчас?",
                parent=self.root,
                default="no",
            ):
                return
            if (
                session is not self.session
                or not self.tor_ready
                or not session
                or session.stop.is_set()
            ):
                raise ValueError("Сеанс Tor изменился. Выберите выход ещё раз.")
        if remember:
            saved = load_settings(self.settings_path)
            save_settings(self.settings_path, replace(saved, exit_country=region))
            self.exit_country = region
            self.simple.region.set(REGIONS.get(region, region))
        if exits:
            if self.check_engine == "tor":
                self.check_stop.dependency_lost()
            self.tor_ready = False
            self.ready_engines.discard("tor")
            self.status["tor"].configure(
                text="Подбор нового выхода Tor…", style="EngineState.TLabel"
            )
            exits.changes.put(region)
            self.probe_result.set("Подбор нового выхода Tor…")
            self._refresh_controls()

    def edit_noise(self, *, standalone: bool = False) -> None:
        """Edit noise for this exact mode or the standalone Zapret selection."""
        try:
            draft = self._settings_snapshot()
            if standalone:
                draft = replace(draft, mode="zapret")
            value = draft.noise()
        except (OSError, ValueError) as exc:
            messagebox.showerror("Настройки шума", str(exc), parent=self.root)
            return

        def persist(options: Noise) -> None:
            saved = load_settings(self.settings_path)
            updated = with_noise(saved.noise_profiles, draft.noise_key(), options)
            save_settings(self.settings_path, replace(saved, noise_profiles=updated))
            self.noise_profiles = updated

        labels = [MODES[draft.mode]]
        if draft.mode != "zapret":
            labels.append(TRANSPORTS[draft.transport])
        if draft.mode != "tor":
            labels.append(
                self.zapret.profile.get()
                if draft.flow_profile
                else f"{STRATEGIES[draft.strategy]} · {FAMILIES[draft.ip_family]} · {draft.tcp_ports}/{draft.udp_ports}"
            )
        edit_noise(
            self.root,
            " · ".join(labels),
            value,
            https_path(draft.mode),
            tor=draft.mode != "zapret",
            zapret=draft.has_fake(),
            save=persist,
        )

    def choose_file(self, variable: tk.StringVar, name: str) -> None:
        """Select an executable from an extracted distribution."""
        path = filedialog.askopenfilename(
            parent=self.root,
            title=f"Выберите {name}",
            filetypes=[(name, name), ("Исполняемые файлы", "*.exe")],
        )
        if path:
            variable.set(path)

    def save(self) -> None:
        """Save the editable fields, including independent bridge lists."""
        try:
            settings = self._settings_snapshot()
            if settings.mode != "zapret":
                socks_port(settings.socks_port)
            zapret_options(settings, require_domains=False)
            save_settings(self.settings_path, settings)
        except (ValueError, OSError) as exc:
            messagebox.showerror("Настройки", str(exc), parent=self.root)
            return
        self.settings_feedback.set(f"Сохранено в {datetime.now():%H:%M:%S}")
        self.session_log.record("save")
        self._log(
            "app",
            "Настройки сохранены. При активном подключении изменения вступят в силу после перезапуска маршрута.",
        )

    def show_zapret(self) -> None:
        """Open the standalone workspace without interrupting any active session."""
        self.help.tabs.select(self.user_tabs["zapret"])  # type: ignore[no-untyped-call]

    def save_zapret(self) -> None:
        """Persist just the zapret2 fields, independently of unsaved Tor settings."""
        try:
            draft = self._settings_snapshot()
            zapret_options(draft, require_domains=False)
            old = load_settings(self.settings_path)
            save_settings(
                self.settings_path,
                replace(
                    old,
                    flow_profile=draft.flow_profile,
                    flurux_options=draft.flurux_options,
                    recovery_mode=draft.recovery_mode,
                    game_filter=draft.game_filter,
                    youtube_ws=draft.youtube_ws,
                    auto_flow=draft.auto_flow,
                    task_rules=draft.task_rules,
                    task_good=draft.task_good,
                    **self.zapret.chat.values(),
                    task_checks=draft.task_checks,
                    flow_ipset=draft.flow_ipset,
                    strategy=draft.strategy,
                    domains=draft.domains,
                    exclude_domains=draft.exclude_domains,
                    ips=draft.ips,
                    exclude_ips=draft.exclude_ips,
                    ip_family=draft.ip_family,
                    tcp_ports=draft.tcp_ports,
                    udp_ports=draft.udp_ports,
                ),
            )
            self.zapret.notice.set(
                "Настройки сохранены."
                + (
                    " Нажмите «Перезапустить», чтобы применить их."
                    if "zapret" in self.pending
                    else ""
                )
            )
        except (OSError, ValueError) as exc:
            self.zapret.notice.set(str(exc))

    def start_zapret(self) -> None:
        """Start only winws2, or apply validated settings after the current worker has exited."""
        if self.admin or self.closing or self.downloading or self.zapret.busy:
            return
        if self.advanced.busy:
            self.zapret.notice.set("Сначала завершите операцию на вкладке «Каскады».")
            return
        if self.pending and self.expected_engines != {"zapret"}:
            return
        try:
            draft = replace(self._settings_snapshot(), mode="zapret")
            prepare_zapret(draft)
        except (OSError, ValueError) as exc:
            self.zapret.notice.set(str(exc))
            return
        if self.pending:
            self.stop()
            self.restart_zapret = draft
            self.zapret.notice.set("Останавливаем предыдущий сеанс перед перезапуском…")
        else:
            self.start(draft)

    def _get_tor(
        self, *, repair: bool = False, resume: Callable[[str], None] | None = None
    ) -> bool:
        if (
            self.admin
            or self.closing
            or self.downloading
            or self.pending
            or self.diagnostics.busy
            or self.advanced.busy
            or self.zapret.busy
            or self.backup.run
        ):
            if repair:
                self.settings_feedback.set("Сначала завершите активную операцию.")
            return False
        if repair and self.simple.request:
            return False
        if resume:
            if not offline.enabled() and not messagebox.askokcancel(
                "Восстановление Tor",
                "Windows отказала в доступе к файлам Tor. Скачать проверенный комплект (23 МБ) "
                "и повторить подключение один раз? Старая папка останется в резервной копии.",
                parent=self.root,
            ):
                return False
        elif not messagebox.askokcancel(
            "Восстановление Tor" if repair else "Первое подключение через Tor",
            (
                "Проверить и выбрать Tor из папки программы? При повреждении файлов запустите восстановление через установщик."
                if repair
                else "Проверить встроенный Tor и подключиться?"
            )
            if offline.enabled()
            else "Проверить и выбрать комплект FLURUX? При необходимости приложение скачает 23 МБ. "
            "Прежняя папка останется в резервной копии. Файлы из выбранной вручную папки не изменятся."
            if repair
            else "Скачать Tor (23 МБ) с сайта Tor Project и подключиться? FLURUX проверит файл и сохранит его для следующих запусков.",
            parent=self.root,
        ):
            return False
        self.downloading = True
        self.repair_only = repair
        self.tor_resume = resume
        if repair:
            self.settings_feedback.set("Проверяем файлы Tor…")
        self.download_stop.clear()
        self.status["tor"].configure(
            text="Восстановление Tor…"
            if resume
            else "Проверка Tor…"
            if offline.enabled()
            else "Загрузка Tor…"
        )
        self._refresh_controls()
        attempt = Attempt(self.incidents, "tor", "download", simple=self.dumb_mode.get())

        def download() -> None:
            try:
                with attempt.watch(self.download_stop), tor_file_access("tor_repair"):
                    exe = install_bundle(
                        self.data,
                        self.download_stop,
                        lambda n: self.events.put(
                            Update(
                                "tor",
                                "progress",
                                "Проверка Tor…" if offline.enabled() else f"Загрузка Tor · {n}%",
                            )
                        ),
                    )
                    attempt.update(Stage.READY, ready=True)
                event = Update("tor", "downloaded", str(exe))
            except (OSError, ValueError) as exc:
                event = Update(
                    "tor",
                    "download-error",
                    str(exc),
                    operation=attempt.item.operation
                    if attempt.item and attempt.item.result == "failed"
                    else "",
                )
            self.events.put(event)

        threading.Thread(target=download, daemon=True).start()
        return True

    def start(
        self,
        prepared: Settings | None = None,
        *,
        simple: bool = False,
        temporary: bool = False,
        tor_retried: bool = False,
    ) -> None:
        """Validate and launch the chosen session."""
        if (
            self.admin
            or self.simple.request is not None
            or self.closing
            or self.pending
            or self.downloading
            or self.zapret.busy
            or self.diagnostics.busy
        ):
            return
        settings = prepared
        self.simple.failed_operation = ""
        try:
            settings = prepared or self._settings_snapshot()
            scope = (
                TorScope.read(settings.tor_scope)
                if settings.mode == "tor" and not temporary
                else TorScope()
            )
            if scope.mode != "local":
                if self.advanced.busy:
                    raise ValueError("Остановите каскад перед запуском системного TOR.")
                tun_preflight(self.entry)
            if settings.mode == "zapret" and self.advanced.busy:
                raise ValueError("Сначала завершите операцию на вкладке «Каскады».")
            if settings.mode != "zapret":
                socks_port(settings.socks_port)
            if settings.mode != "zapret" and not settings.tor:
                self._get_tor()
                return
            exits = TorExits(settings.exit_country) if settings.mode != "zapret" else None
            cascade = settings.mode == "cascade"
            tor = prepare_tor(settings) if settings.mode != "zapret" else None
            bridge_domains = webtunnel_domains(tor) if cascade and tor else ()
            zapret = prepare_zapret(settings, bridge_domains) if settings.mode != "tor" else None
            if not simple and not temporary:
                save_settings(self.settings_path, settings)
        except (OSError, ValueError) as exc:
            if tor_retried and isinstance(exc, TorAccessError) and exc.can_repair:
                exc = TorAccessError(exc.stage, "tor_retry_denied", exc)
            if settings is not None:
                attempt = Attempt(
                    self.incidents,
                    "flurux"
                    if settings.mode == "zapret" and settings.flow_profile == FLURUX_MODE
                    else settings.mode,
                    "live",
                    simple=self.dumb_mode.get(),
                    transport=settings.transport if settings.mode != "zapret" else "none",
                    family=settings.ip_family if settings.mode != "tor" else "none",
                )
                attempt.fail(exc)
                attempt.finish()
                self.session_log.record("failed", settings.mode, attempt.item)
                if attempt.item:
                    self.simple.failed_operation = attempt.item.operation
                if (
                    not tor_retried
                    and isinstance(exc, TorAccessError)
                    and exc.can_repair
                    and Path(settings.tor) == cached_tor(self.data)
                ):
                    self._log("tor", str(exc))

                    def resume(path: str, draft: Settings = settings) -> None:
                        self.start(
                            replace(draft, tor=path),
                            simple=simple,
                            temporary=temporary,
                            tor_retried=True,
                        )

                    if self._get_tor(resume=resume):
                        return
            if simple:
                self.simple.message.set(str(exc))
                self._log("app", str(exc))
                self._refresh_controls()
                return
            if (
                not temporary
                and not isinstance(exc, TorAccessError)
                and (prepared is not None or self.mode.get() == MODES["zapret"])
            ):
                self.show_zapret()
                if not self.zapret.present:
                    self.zapret.show_setup_for_profile()
                self.zapret.notice.set(str(exc))
            else:
                messagebox.showerror("Проверьте настройки", str(exc), parent=self.root)
            return
        self.return_mode = self.mode.get() if simple or temporary else None
        self.mode.set(MODES[settings.mode])
        self._mode_changed()
        if settings.mode == "zapret":
            self.zapret.notice.set("Подтвердите запуск в окне Windows.")
        self.tor_ready = False
        self.tor_port = tor.port if tor else None
        self.pending = {name for name, enabled in (("zapret", zapret), ("tor", tor)) if enabled}
        self.ready_engines.clear()
        self.expected_engines = set(self.pending)
        for engine, label in self.status.items():
            label.configure(
                text="Запуск…" if engine in self.pending else "Остановлен",
                style="EngineState.TLabel",
            )
        self._log("app", f"Выбран режим {MODES[settings.mode]}.")
        self.session_log.record("start", settings.mode)
        self.running_settings = settings
        if zapret and zapret.adaptive:
            self.flurux.engine.reset()
            self.flurux.history.show_report(None)
        self.session = Session(self.data, self.entry, self.events)
        self.session.history = self.incidents
        self.session.simple = self.dumb_mode.get()
        self.session.video_feedback = self.backup.feedback
        self.session.recovery.configure(select_key(RECOVERY_MODES, self.recovery_mode.get()))
        self.session.exits = exits
        self.session.scope = scope
        self.session.tor_recheck = settings.tor_recheck == "on"
        self._mode_changed()
        self.session.cover_engine = "tor" if tor else "zapret"
        self.session.cover = CoverTraffic(
            settings.noise(), lambda msg: self.events.put(Update("app", "log", msg))
        )
        self.session.start(zapret, tor, cascade)
        self._refresh_controls()

    def stop(self) -> None:
        """Request the stop of both managed engines."""
        if self.check_engine:
            self.check_stop.set()
        if self.session:
            self.session.stop.set()
        if self.closing or not (self.backup.run and self.backup.run.windows):
            self.backup.shutdown()
        self.simple.cancel()
        self.restart_zapret = None
        if self.diagnostics.uses_active:
            self.diagnostics.cancel.set()
        if self.downloading:
            self.download_stop.set()
            self.status["tor"].configure(text="Отмена загрузки…")
        if self.session:
            self.tor_ready = False
            self.ready_engines.clear()
        self._refresh_controls()

    def check(
        self, via_tor: bool, *, identity: bool = False, site: str = "", service: str = ""
    ) -> None:
        """Probe a URL or verify that the public endpoint sees a Tor exit."""
        if (
            self.admin
            or self.closing
            or self.check_running
            or self.diagnostics.busy
            or (via_tor and not self.tor_ready)
        ):
            return
        try:
            url = TOR_CHECK if identity else validated_url(site or self.target.get())
        except ValueError as exc:
            self.probe_result.set(str(exc))
            return
        session, settings = self.session, self.running_settings
        if service and (
            via_tor or not session or not settings or "zapret" not in self.ready_engines
        ):
            return
        self.check_running = True
        self.check_engine = "tor" if via_tor else "zapret" if service else ""
        stop = self.check_stop = StopSignal()
        self.probe_result.set("Проверка…")
        self._refresh_controls()
        port = self.tor_port if via_tor else None
        route = "Tor" if via_tor else service or "Без SOCKS5"
        attempt = Attempt(
            self.incidents,
            "tor" if via_tor else "flurux" if service else "direct",
            "check",
            simple=self.dumb_mode.get(),
            transport=settings.transport if via_tor and settings else "none",
            family=settings.ip_family if service and settings else "none",
        )

        def run() -> None:
            try:
                with attempt.watch(stop):
                    attempt.update(Stage.CHECK)
                    if service and session and settings:
                        result = check_service(url, settings, stop)
                    else:
                        result = check_route(url, port, tor_check=identity, stop=stop)
                    if stop.is_set():
                        raise InterruptedError("Проверка остановлена.")
            except (OSError, ValueError, subprocess.SubprocessError) as exc:
                result = f"Ошибка · {exc}"
            operation = (
                attempt.item.operation if attempt.item and attempt.item.result == "failed" else ""
            )
            self.events.put(
                Update("check", "check", f"{route} · {result}"[:450], operation=operation)
            )

        threading.Thread(target=run, daemon=True).start()

    def copy_proxy(self) -> None:
        """Copy the active proxy address."""
        if self.tor_ready and self.tor_port:
            self._copy(f"socks5h://127.0.0.1:{self.tor_port}")
            self.probe_result.set(f"SOCKS5 · 127.0.0.1:{self.tor_port} · адрес скопирован")

    def open_edge(self, *, simple: bool = False) -> None:
        """Open a separate Edge profile configured to use only the Tor SOCKS proxy for browsing."""
        if not self.tor_ready or not self.tor_port:
            return
        try:
            edge = edge_path()
            url = (
                validated_url(self.target.get())
                if not simple and self.target.get().strip()
                else "https://check.torproject.org/"
            )
            subprocess.Popen(
                edge_args(edge, self.data / f"edge-{self.tor_port}", self.tor_port, url),
                cwd=edge.parent,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        except (OSError, ValueError, BackupError) as exc:
            messagebox.showerror("Microsoft Edge", str(exc), parent=self.root)

    def remaining_connection(self) -> tuple[str, str] | None:
        """Describe an independent survivor without claiming that a cascade still works."""
        if (
            not self.running_settings
            or self.running_settings.mode != "both"
            or self.expected_engines != {"tor", "zapret"}
            or len(self.pending) != 1
            or not self.session
            or self.session.stop.is_set()
        ):
            return None
        if "zapret" in self.pending:
            if "zapret" in self.ready_engines:
                return "Частично", "Zapret работает. Tor остановлен. Смена IP через Tor недоступна."
            return "Подключение", "Tor остановлен. Zapret · " + str(
                self.status["zapret"].cget("text")
            )
        if self.tor_ready:
            return (
                "Частично",
                "Tor подключён. Zapret остановлен. Откройте Edge для работы через Tor.",
            )
        return "Подключение", "Zapret остановлен. Tor · " + str(self.status["tor"].cget("text"))

    def _refresh_controls(self) -> None:
        self.zapret.controls()
        self.flurux.controls()
        self.services.refresh()
        self.advanced.refresh_exit()
        self.exit_button.state(
            [
                "disabled"
                if self.closing
                or self.diagnostics.busy
                or self.downloading
                or (self.pending and not self.tor_ready)
                or self.mode.get() == MODES["zapret"]
                else "!disabled"
            ]
        )
        active = bool(self.pending) or self.downloading
        stopping = (
            self.download_stop.is_set()
            if self.downloading
            else self.session is not None and self.session.stop.is_set()
        )
        if active and stopping:
            summary = "Остановка"
        elif not active and stopping and self.session and self.session.stop.origin == "user_stop":
            summary = "Отключено"
        elif self.downloading:
            summary = "Загрузка Tor"
        elif remaining := self.remaining_connection():
            summary = remaining[0]
        elif self.pending and self.expected_engines == self.ready_engines:
            summary = "Маршрут активен"
        elif any(str(label.cget("text")).startswith("Ошибка") for label in self.status.values()):
            summary = "Ошибка маршрута"
        elif self.pending:
            summary = "Подключение"
        else:
            summary = "Отключено"
        if self.overview.get() != summary:
            self.overview.set(summary)
        self.motion.connected = bool(
            self.pending and self.expected_engines == self.ready_engines and not stopping
        )
        if self.hosted or self.dumb_mode.get():
            self.simple.refresh()
        self.start_button.configure(
            state="disabled"
            if active or self.closing or self.zapret.busy or self.diagnostics.busy
            else "normal"
        )
        self.stop_button.configure(state="normal" if active and not stopping else "disabled")
        self.mode_box.configure(state="disabled" if active else "readonly")
        for button in (self.copy_button, self.edge_button):
            button.configure(state="normal" if self.tor_ready else "disabled")
        self.direct_check.configure(
            state="disabled" if self.check_running or self.diagnostics.busy else "normal"
        )
        for button in (self.tor_check, self.ip_check):
            button.configure(
                state="normal" if self.tor_ready and not self.check_running else "disabled"
            )

    def _activate_window(self, tab: str) -> None:
        if self.closing:
            return
        if self.hosted:
            if tab in self.user_tabs:
                self.editor_request = tab
            return
        dialog = self.root.grab_current()  # type: ignore[no-untyped-call]  # Tk stubs
        if self.root.state() in ("iconic", "withdrawn"):
            self.root.deiconify()
        if dialog is not None:
            dialog.winfo_toplevel().lift()
            return
        if tab and not self.admin:
            self.show_full_tab(tab)
        self.root.lift()
        self.root.focus_force()

    def _poll(self) -> None:
        self.chrome.dispatch()
        if self.window_requests and not self.closing:
            tab = self.window_requests.poll()
            if tab is not None:
                self._activate_window(tab)
        for _ in range(80):
            try:
                event = self.events.get_nowait()
            except Empty:
                break
            if self.check_engine == event.engine and (
                event.kind == "done" or (event.kind == "status" and not event.ready)
            ):
                self.check_stop.dependency_lost()
            if event.kind.startswith("component-"):
                self.zapret.update_job(event)
            elif event.kind == "inspection":
                self.inspecting = False
                self.inspection_label.set("Проверить компоненты")
                if not self.closing:
                    messagebox.showinfo("Проверка компонентов", event.message, parent=self.root)
                continue
            elif event.kind == "review" and event.review is not None:
                self.flurux.history.show_report(event.review, event.scope)
                continue
            elif event.kind == "performance" and event.measurement is not None:
                self.flurux.engine.record(event.measurement)
                self._log(event.engine, event.message)
                continue
            elif event.kind == "progress":
                if not self.download_stop.is_set():
                    self.status["tor"].configure(text=event.message)
                    if self.repair_only:
                        self.settings_feedback.set(event.message)
            elif event.kind in ("downloaded", "download-error"):
                repair, self.repair_only = self.repair_only, False
                resume, self.tor_resume = self.tor_resume, None
                self.downloading = False
                if repair:
                    self.settings_feedback.set("Восстановление отменено.")
                self._refresh_controls()
                self.status["tor"].configure(text="Остановлен")
                if not self.closing and not self.download_stop.is_set():
                    self.session_log.record(
                        "installed" if event.kind == "downloaded" else "failed", "tor"
                    )
                    if event.kind == "downloaded":
                        self.tor.set(event.message)
                        if resume:
                            self.simple.failed_operation = ""
                            resume(event.message)
                        elif repair:
                            try:
                                saved = load_settings(self.settings_path)
                                save_settings(self.settings_path, replace(saved, tor=event.message))
                                self.settings_feedback.set("Комплект Tor проверен. Путь сохранён.")
                            except (OSError, ValueError) as exc:
                                self.settings_feedback.set(f"Не удалось сохранить путь. {exc}")
                        elif self.simple.request:
                            self.simple.request = replace(self.simple.request, tor=event.message)
                            self.simple.advance()
                        else:
                            self.start()
                    elif repair:
                        self.settings_feedback.set(event.message)
                    elif self.simple.request:
                        self.simple.cancel()
                    elif resume and self.dumb_mode.get():
                        self._log("tor", event.message)
                    else:
                        messagebox.showerror(
                            "Восстановление Tor" if resume else "Загрузка Tor",
                            event.message,
                            parent=self.root,
                        )
            elif event.kind == "status":
                if event.engine not in self.pending or (
                    event.ready and self.session and self.session.stop.is_set()
                ):
                    continue
                trial = self.services.long.run
                if (
                    event.engine == "zapret"
                    and event.engine in self.ready_engines
                    and event.reselecting
                    and self.services.long.monitor
                    and trial
                    and not self.services.long.tor_only
                ):
                    trial.restart()
                if self.services.busy and event.engine == "zapret" and not event.ready:
                    self.diagnostics.cancel.set()
                if event.ready:
                    if event.engine not in self.ready_engines:
                        self.session_log.record("ready", event.engine)
                    self.ready_engines.add(event.engine)
                else:
                    self.ready_engines.discard(event.engine)
                style = "CardReady.TLabel" if event.ready else "EngineState.TLabel"
                if event.message.startswith("Ошибка"):
                    failed = next(
                        (i for i in self.incidents.items() if i.operation == event.operation), None
                    )
                    self.session_log.record("failed", event.engine, failed)
                    style = "CardError.TLabel"
                elif event.message.startswith("Запуск отменён"):
                    self.session_log.record("cancel", event.engine)
                self.status[event.engine].configure(text=event.message, style=style)
                if event.engine == "zapret" and event.ready:
                    if (
                        self.zapret.tasks.verify_next
                        and self.running_settings
                        and self.running_settings.flow_profile == TASK_MODE
                        and self.session
                        and not self.session.stop.is_set()
                    ):
                        self.zapret.tasks.verify_next = False
                        self.diagnostics.open("tasks_live")
                    self.zapret.notice.set(
                        "Движок запущен. Проверьте доступ к одному из сайтов списка."
                    )
                if event.engine == "tor":
                    self.tor_ready = (
                        event.ready and self.session is not None and not self.session.stop.is_set()
                    )
                self._refresh_controls()
            elif event.kind == "selection":
                prefix = "Подбор завершён" if event.ready else "Частично"
                summary = f"{prefix} · {event.message}"
                self.zapret.notice.set(summary)
                self._log(event.engine, summary)
            elif event.kind == "log":
                self._log(event.engine, event.message)
                if event.engine == "zapret":
                    self.zapret.notice.set(event.message)
                elif event.engine == "tor" and str(self.status["tor"].cget("text")).startswith(
                    "Ошибка"
                ):
                    self.probe_result.set(event.message)
            elif event.kind == "done":
                if event.engine not in self.pending:
                    continue
                self.session_log.record("stop", event.engine)
                # A service trial only depends on its own engine.
                long_test = self.services.long
                if self.diagnostics.uses_active and not (
                    event.engine == "tor"
                    and (self.services.busy or (long_test.monitor and not long_test.tor_only))
                ):
                    self.diagnostics.cancel.set()
                if event.engine == "zapret" and self.restart_zapret is None:
                    self.zapret.tasks.verify_next = False
                self.ready_engines.discard(event.engine)
                if self.session and self.session.stop.is_set():
                    self.ready_engines.clear()
                    self.tor_ready = False
                if event.engine == "tor":
                    self.tor_ready = False
                    self.tor_port = None
                label = self.status[event.engine]
                if not str(label.cget("text")).startswith(("Ошибка", "Запуск отменён")):
                    label.configure(text="Остановлен", style="EngineState.TLabel")
                self.pending.discard(event.engine)
                if not self.pending and self.return_mode is not None:
                    self.mode.set(self.return_mode)
                    self.return_mode = None
                if not self.pending:
                    self._mode_changed()
                else:
                    self._refresh_controls()
            elif event.kind == "exit":
                self.probe_result.set(event.message)
                self._log("tor", event.message)
            elif event.kind == "check":
                self.check_running = False
                self.check_engine = ""
                if self.check_stop.is_set():
                    if self.probe_result.get() == "Проверка…":
                        self.probe_result.set("Проверка остановлена.")
                    if self.simple.message.get() == "Проверяем подключение…":
                        self.simple.message.set("Проверка остановлена.")
                    self._refresh_controls()
                    continue
                self.probe_result.set(event.message)
                self.session_log.record("tested", "check")
                self._log(event.engine, event.message)
                self._refresh_controls()
            self.simple.event(event)
        self.diagnostics.poll()
        if self.last_journal_warning != self.session_log.warning:
            self._journal_status()
        self.services.poll()
        self._show_recovery()
        self.backup.poll()
        if (
            self.hosted or self.dumb_mode.get()
        ) and self.simple.advanced_busy != self.advanced.busy:
            self.simple.refresh()
        if not self.closing and not self.pending and self.restart_zapret is not None:
            draft, self.restart_zapret = self.restart_zapret, None
            self.start(draft)
        if (
            self.closing
            and self.backup.run is None
            and not self.zapret.busy
            and not self.diagnostics.busy
            and not self.pending
            and not self.downloading
            and not self.check_running
            and not (self.advanced.busy or self.advanced.mesh_busy)
        ):
            self.root.destroy()
        else:
            self.root.after(100, self._poll)

    def _log(self, engine: str, message: str) -> None:
        name = {"zapret": "Zapret", "tor": "Tor", "check": "Проверка"}.get(engine, "FLURUX")
        self.journal.configure(state="normal")
        for line in message.splitlines():
            self.journal.insert("end", f"{datetime.now():%H:%M:%S}  {name}  {line}\n")
            self.log_count += 1
        if self.log_count > 500:
            self.prior_count = max(0, self.prior_count - (self.log_count - 500))
            self.journal.delete("1.0", f"{self.log_count - 499}.0")
            self.log_count = 500
        self.journal.see("end")
        self.journal.configure(state="disabled")

    def _copy(self, text: str) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(text)

    def copy_log(self) -> None:
        """Copy the visible log to the clipboard."""
        self._copy(self.journal.get("1.0", "end-1c"))

    def clear_log(self) -> None:
        """Erase the live log and stored milestones independently of incident reports."""
        self.session_log.clear(keep=self.incidents.persistent)
        self.journal.configure(state="normal")
        self.journal.delete("1.0", "end")
        self.journal.configure(state="disabled")
        self.log_count = 0
        self.prior_count = 0
        self._journal_status()

    def dismiss(self) -> None:
        """Return from the editors without ending the shared connection."""
        if self.hosted:
            if self.guide.winfo_manager():
                self.guide.close()
            self.root.withdraw()
        else:
            self.close()

    def close(self) -> None:
        """Stop managed processes before closing the window."""
        if self.closing or self.confirming_close:
            return
        if self.admin and self.advanced.busy and not self.advanced.stop_event.is_set():
            self.confirming_close = True
            try:
                if not messagebox.askyesno(
                    "FLURUX · Системный VPN",
                    "Закрытие окна остановит текущую операцию и разорвёт активное соединение. "
                    "Остановить и закрыть системный VPN?",
                    default="no",
                    parent=self.root,
                ):
                    return
            finally:
                self.confirming_close = False
        self.closing = True
        self.incidents.stop_extended()
        self.motion.playing = False
        self.motion.stop()
        self.check_stop.set()
        self.zapret.cancel.set()
        self.zapret.update_stop.set()
        self.zapret.schedule_updates()
        self.diagnostics.cancel.set()
        self.advanced.closing = True
        self.advanced.stop_event.set()
        self.stop()


def run_window(
    data: Path,
    entry: Path,
    admin: bool,
    tab: str,
    requests: WindowRequests,
    *,
    hosted: bool = False,
) -> None:
    """Create the main Tk window after claiming the desktop session."""
    startup.advance(startup.Step.TK)
    root = tk.Tk()
    startup.attach(root)
    if hosted:
        from route_manager.workspace import DesktopChannel, offer_import

        root.withdraw()
        channel = DesktopChannel(root)
        offer_import(root)
    while True:
        startup.advance(startup.Step.SETTINGS)
        try:
            app = App(root, data, entry, admin=admin)
            break
        except SettingsReadError as exc:
            startup.settings_error(exc)
            if admin:
                messagebox.showerror(
                    "FLURUX",
                    "Не удалось прочитать настройки системного VPN. Исходный файл сохранён.",
                    parent=root,
                )
                root.destroy()
                return
            if hosted:
                from route_manager.setup_guide import restore_copy

                if messagebox.askyesno(
                    "Не удалось прочитать настройки",
                    "Выбрать сохранённую копию? FLURUX сохранит исходный файл рядом. "
                    "Чтобы повторить чтение без замены, нажмите «Нет».",
                    parent=root,
                    default="no",
                ):
                    source = filedialog.askopenfilename(
                        parent=root,
                        title="Выберите копию настроек FLURUX",
                        filetypes=[("Настройки", "*.json *.bak"), ("Все файлы", "*.*")],
                    )
                    if source:
                        try:
                            restore_copy(exc.path, Path(source))
                        except (ValueError, OSError, TypeError, RecursionError):
                            messagebox.showerror(
                                "Восстановление",
                                "Проверьте файл и учётную запись Windows.",
                                parent=root,
                            )
                    continue
                if not messagebox.askokcancel(
                    "Настройки", "Повторить чтение настроек?", parent=root, default="cancel"
                ):
                    root.destroy()
                    return
                continue
            apply_style(root)
            root.deiconify()
            if not recover_settings(root, exc.path):
                root.destroy()
                return
    app.hosted = hosted
    app.window_requests = requests
    app.show_full_tab(tab)
    if not admin and tab not in app.user_tabs:
        app.guide.open(automatic=True)
    if hosted:
        from route_manager.workspace import Workspace

        Workspace(app, channel).start()
    app.zapret.schedule_updates()

    def ready() -> None:
        if hosted or root.winfo_viewable():
            startup.advance(startup.Step.READY)
        else:
            root.after(100, ready)

    root.after_idle(ready)
    root.mainloop()
    app.session_log.record("close")
    app.incidents.flush()
