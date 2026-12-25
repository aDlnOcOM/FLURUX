"""Shared YouTube backup controls and single-use consent for a local failure."""

import os
import tkinter as tk
from dataclasses import replace
from functools import partial
from queue import Empty
from time import monotonic
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.browser_bridge import OPENINGS, BrowserError, pairing_key
from route_manager.browser_extension import export_extension, launch_browser, local_browser
from route_manager.config import Settings, load_settings, save_settings
from route_manager.playback import QUALITY, Playback
from route_manager.profiles import Obj, load_profiles, port
from route_manager.recovery import RESPONSE_SECONDS
from route_manager.route_trace import Attempt
from route_manager.theme import PANEL, NeonFrame
from route_manager.video_feedback import VideoFeedback
from route_manager.youtube_backup import (
    MODES,
    TOR,
    BackupError,
    BackupRun,
    Borrowed,
    Recheck,
    eligible,
    selected_profile,
)

if TYPE_CHECKING:
    from route_manager.gui import App


class BackupPanel(ttk.Frame):
    """Keep browser routing separate from decisions to restart the shared engine."""

    def __init__(self, parent: ttk.Frame, app: "App", saved: Settings) -> None:
        super().__init__(parent, padding=(6, 4))
        self.app = app
        self.mode = saved.youtube_backup if saved.youtube_backup in MODES else "off"
        self.route = saved.youtube_route
        self.opening = saved.youtube_opening if saved.youtube_opening in OPENINGS else "edge"
        self.pair = saved.youtube_pair
        self.exe = saved.youtube_browser_exe
        self.quality = saved.youtube_quality if saved.youtube_quality in QUALITY else "0"
        self.use_video = tk.BooleanVar(value=saved.youtube_feedback == "on")
        self.feedback = VideoFeedback(int(self.quality), self.use_video.get())
        self.video_hint = tk.StringVar()
        self.measurement = Playback()
        self.show_player = False
        self.routes: dict[str, str] = {}
        self.run: BackupRun | None = None
        self.seen: Recheck | None = None
        self.prompt: Recheck | None = None
        self.proposed: Obj | None = None
        self.deadline = 0.0
        self.waiting: Recheck | None = None
        self.wait_until = 0.0
        self.previous: tk.Misc | None = None
        self.status = tk.StringVar(value="Резерв не подключён.")
        heading = ttk.Frame(self)
        heading.pack(fill="x", pady=(0, 10))
        ttk.Button(heading, text="← Назад", command=self.back).pack(side="left")
        ttk.Label(heading, text="Резерв YouTube", style="Section.TLabel").pack(side="left", padx=12)
        card = NeonFrame(self, surface=PANEL, gold=False, cut=12)
        card.pack(fill="x")
        body = card.body
        body.columnconfigure(1, weight=1)
        self.mode_box = named(ttk.Combobox(body, values=tuple(MODES.values())), "Запуск резерва")
        self.route_box = named(ttk.Combobox(body), "Маршрут YouTube")
        self.opening_box = named(
            ttk.Combobox(body, values=tuple(OPENINGS.values())), "Где открыть YouTube"
        )
        for row, (title, box) in enumerate(
            (
                ("При сбое YouTube", self.mode_box),
                ("Маршрут", self.route_box),
                ("Где открыть", self.opening_box),
            )
        ):
            ttk.Label(body, text=title, style="Card.TLabel").grid(
                row=row, column=0, sticky="w", padx=(0, 12)
            )
            box.grid(row=row, column=1, sticky="ew", pady=4)
            box.bind("<<ComboboxSelected>>", self._change)
        self.edge_info = ttk.Frame(body, style="Card.TFrame")
        self.extension_info = ttk.Frame(body, style="Card.TFrame")
        for row, label in enumerate(
            (
                "После неудачного подбора FLURUX перепроверит YouTube. На подтверждение даётся 30 секунд. Выбор сохраняется сразу.",
                "Через резерв пойдут все сайты в отдельном временном профиле Edge. Обычный браузер и системный прокси останутся без изменений.",
                "Можно использовать настроенный Tor или сохранённый каскад SOCKS5. Отключение резерва закроет его окна. Уже работавший туннель останется подключён.",
            ),
            start=0,
        ):
            ttk.Label(
                self.edge_info, text=label, style="CardMuted.TLabel", wraplength=640, justify="left"
            ).grid(row=row, column=0, columnspan=2, sticky="w", pady=5)
        info = self.extension_info
        ttk.Label(
            info,
            text="1. Установите расширение в нужный профиль. Через резерв пойдут YouTube и его ресурсы. При конфликте прокси выберите отдельное окно Edge.",
            style="CardMuted.TLabel",
            wraplength=645,
        ).pack(anchor="w", pady=(5, 3))
        packages = ttk.Frame(info, style="Card.TFrame")
        packages.pack(anchor="w")
        for title, firefox in (("Папка Chromium", False), ("Папка Firefox", True)):
            ttk.Button(packages, text=title, command=partial(self._export, firefox)).pack(
                side="left", padx=(0, 5)
            )
        ttk.Label(
            info,
            text="2. Скопируйте код из расширения, вставьте его сюда и проверьте связь.",
            style="CardMuted.TLabel",
            wraplength=645,
        ).pack(anchor="w", pady=(5, 3))
        link = ttk.Frame(info, style="Card.TFrame")
        link.pack(fill="x")
        self.code = named(
            ttk.Entry(link, show="•", exportselection=False, width=18), "Код связи из расширения"
        )
        self.code.pack(side="left", fill="x", expand=True)
        self.bind_profile = ttk.Button(link, text="Связать", command=self._pair)
        self.test_link = ttk.Button(link, text="Проверить связь", command=self._test_link)
        self.unlink = ttk.Button(link, text="Отвязать", command=partial(self._persist, pair=""))
        for button in (self.bind_profile, self.test_link, self.unlink):
            button.pack(side="left", padx=(5, 0))
        custom = ttk.Frame(info, style="Card.TFrame")
        custom.pack(fill="x", pady=(6, 0))
        self.choose = ttk.Button(custom, text="Добавить браузер…", command=self._choose)
        self.choose.pack(side="left")
        self.start_exe = ttk.Button(custom, text="Запустить EXE", command=self._launch_exe)
        self.start_exe.pack(side="left", padx=5)
        self.link_info = ttk.Label(custom, style="CardMuted.TLabel")
        self.link_info.pack(side="left")
        self.player = ttk.Frame(body, style="Card.TFrame")
        target = ttk.Frame(self.player, style="Card.TFrame")
        target.pack(fill="x", pady=(5, 3))
        ttk.Label(target, text="Цель качества", style="Card.TLabel").pack(side="left")
        self.quality_box = named(
            ttk.Combobox(
                target, values=(*QUALITY.values(), "Максимальное"), state="readonly", width=23
            ),
            "Цель качества YouTube",
        )
        self.quality_box.pack(side="left", padx=10)
        self.quality_box.set("Максимальное" if app.video.maximum else QUALITY[self.quality])
        self.quality_box.bind("<<ComboboxSelected>>", self._quality_changed)
        self.observe_button = ttk.Button(target, text="Замер без резерва", command=self._observe)
        self.live_hint = ttk.Label(
            target, text="Можно менять во время просмотра", style="CardMuted.TLabel"
        )
        self.readings = [
            named(
                ttk.Label(
                    self.player,
                    style="Card.TLabel" if i == 0 else "CardMuted.TLabel",
                    wraplength=640,
                ),
                label,
            )
            for i, label in enumerate(
                (
                    "Кадр и результат",
                    "Форматы плеера",
                    "Старт и пропуски кадров",
                    "Остановки и перемотки",
                )
            )
        ]
        for reading in self.readings:
            reading.pack(anchor="w", pady=(4, 0))
        self._render_player()
        use = ttk.Frame(self.player, style="Card.TFrame")
        use.pack(fill="x", pady=(6, 0))
        self.video_toggle = ttk.Checkbutton(
            use,
            text="Учитывать при подборе",
            variable=self.use_video,
            style="Simple.TCheckbutton",
            command=self._toggle_feedback,
        )
        self.video_toggle.pack(side="left", padx=(0, 10))
        named(
            ttk.Label(use, textvariable=self.video_hint, style="CardMuted.TLabel", wraplength=400),
            "Влияние видео на автоподбор",
        ).pack(side="left")
        actions = ttk.Frame(self)
        actions.pack(fill="x", pady=10)
        self.launch = ttk.Button(
            actions, text="Открыть YouTube", style="Primary.TButton", command=self._manual
        )
        self.launch.pack(side="left")
        self.disconnect = ttk.Button(actions, text="Отключить резерв", command=self.shutdown)
        self.disconnect.pack(side="left", padx=8)
        self.player_button = ttk.Button(actions, command=self._toggle_player)
        named(
            ttk.Label(self, textvariable=self.status, style="Meta.TLabel", wraplength=680),
            "Состояние резерва",
        ).pack(anchor="w")
        self.bar = ttk.Frame(parent.master, padding=(8, 3))
        self.bar.columnconfigure(0, weight=1)
        self.question = named(
            ttk.Label(self.bar, style="Meta.TLabel", width=1, wraplength=435),
            "Подтверждение резерва YouTube",
        )
        self.question.grid(row=0, column=0, sticky="ew")
        self.reject = ttk.Button(self.bar, text="Отказаться")
        self.reject.grid(row=0, column=1, padx=6)
        self.accept = ttk.Button(self.bar, text="Открыть Edge", style="Primary.TButton")
        self.accept.grid(row=0, column=2)

    def _render_player(self) -> None:
        for label, text in zip(
            self.readings, self.measurement.summary(int(self.quality)), strict=True
        ):
            label.configure(text=text)

    def _toggle_player(self) -> None:
        self.show_player = not self.show_player
        self._controls()
        if self.show_player:
            self.quality_box.focus_set()
        else:
            self.code.focus_set()

    def _quality_changed(self, event: object) -> None:
        index = self.quality_box.current()
        if index < 0 or self.app.closing:
            return
        maximum = index == len(QUALITY)
        selected = "0" if maximum else tuple(QUALITY)[index]
        if selected == self.quality and maximum == self.app.video.maximum:
            return
        options = replace(self.app.video, maximum=maximum)
        try:
            saved = load_settings(self.app.settings_path)
            save_settings(
                self.app.settings_path,
                replace(saved, youtube_quality=selected, tor_video=options.encode()),
            )
        except (OSError, ValueError):
            self.quality_box.set(
                "Максимальное" if self.app.video.maximum else QUALITY[self.quality]
            )
            self.status.set("Не удалось сохранить цель качества. Остался прежний выбор.")
            return
        self.app.video = options
        self.set_target(selected)
        self.status.set("Цель сохранена. Фактическое качество зависит от ролика и подключения.")

    def set_target(self, selected: str) -> None:
        """Synchronize the two quality pickers and update the live extension session."""
        self.quality = selected
        self.quality_box.set("Максимальное" if self.app.video.maximum else QUALITY[selected])
        self.feedback.configure(int(selected), self.use_video.get())
        if self.run:
            self.run.video = self.app.video
            self.run.quality = int(selected)
            self.run.video_note = ""
        self.measurement = Playback()
        self._render_player()

    def watching(self) -> bool:
        """Protect an observed player or a borrowed Tor browser window."""
        run = self.run
        if not run or run.stop.is_set():
            return False
        if run.windows and run.borrowed and run.borrowed.owner is self.app.session:
            return True
        player = run.last_player
        return bool(
            player
            and monotonic() - player.seen <= 6
            and player.playback.state in ("playing", "waiting", "seeking")
        )

    def _toggle_feedback(self) -> None:
        enabled = self.use_video.get()
        try:
            saved = load_settings(self.app.settings_path)
            save_settings(
                self.app.settings_path, replace(saved, youtube_feedback="on" if enabled else "off")
            )
        except (OSError, ValueError):
            self.use_video.set(not enabled)
            self.status.set("Не удалось сохранить настройку. Остался прежний выбор.")
            return
        self.feedback.configure(int(self.quality), enabled)
        if self.run:
            self.run.video_note = ""
        self._video_note()

    def _video_note(self) -> None:
        if not self.use_video.get():
            note = "Только отчёт. Замеры для подбора удалены."
        elif self.run and self.run.player_only:
            note = self.run.video_note or "Ждём воспроизведения в активной вкладке."
        elif self.run and self.run.windows:
            note = "Видео через резерв не влияет на основной маршрут."
        else:
            note = "Только для замера без резерва. Ваш выбор в YouTube имеет приоритет."
        if self.video_hint.get() != note:
            self.video_hint.set(note)

    def _export(self, firefox: bool) -> None:
        try:
            folder = export_extension(self.app.data, firefox=firefox)
            os.startfile(folder)
            self.status.set(
                "В about:debugging → Этот Firefox загрузите manifest.json как временное дополнение."
                if firefox
                else "В разделе расширений включите режим разработчика и загрузите распакованную папку FLURUX-Chromium."
            )
        except OSError:
            self.status.set("Не удалось подготовить папку расширения. Проверьте установку FLURUX.")

    def _pair(self) -> None:
        code = self.code.get().strip()
        self.code.delete(0, "end")
        try:
            pairing_key(code)
            self._persist(pair=code)
        except BrowserError as error:
            self.status.set(str(error))

    def _test_link(self) -> None:
        if self.run or self.waiting or self.app.closing or self.app.admin:
            return
        self._dismiss()
        self.run = BackupRun(self.app.data, Settings(youtube_pair=self.pair), check_only=True)
        self.run.trace = Attempt(
            self.app.incidents, "browser", "check", simple=self.app.dumb_mode.get()
        )
        self.run.thread.start()
        self._controls()

    def _observe(self) -> None:
        if self.observe_player():
            self.disconnect.focus_set()

    def observe_player(self) -> BackupRun | None:
        """Start a local player-only session and return ownership to its caller."""
        if (
            self.run
            or self.waiting
            or self.app.closing
            or self.app.admin
            or not self.pair
            or self.prompt
        ):
            return None
        cfg = Settings(
            youtube_pair=self.pair, youtube_quality=self.quality, tor_video=self.app.video.encode()
        )
        self.run = BackupRun(self.app.data, cfg, player_only=True, feedback=self.feedback)
        self.run.thread.start()
        self._controls()
        return self.run

    def _choose(self) -> None:
        raw = filedialog.askopenfilename(
            parent=self, title="Выберите браузер", filetypes=[("Браузер Windows", "*.exe")]
        )
        if raw:
            try:
                path = str(local_browser(raw))
                self._persist(exe=path)
                if self.exe == path:
                    self.status.set(
                        "Для этой сборки доступна проверка через расширение. Изоляция профиля не подтверждена."
                    )
            except (OSError, ValueError):
                self.status.set("Выберите существующий локальный EXE браузера.")

    def _launch_exe(self) -> None:
        if self.app.admin or self.app.closing:
            return
        try:
            exe = local_browser(self.exe)
            if messagebox.askokcancel(
                "Открыть браузер",
                f"Запустить {exe.name} без изменения настроек?\n{exe}\n\nДля работы в этом профиле установите расширение.",
                parent=self,
            ):
                launch_browser(str(exe))
        except (OSError, ValueError):
            self.status.set("Браузер недоступен. Выберите EXE ещё раз.")

    def open(self) -> None:
        """Refresh the profile choices locally, without starting any probes."""
        if self.app.admin:
            return
        self.previous = self.focus_get()
        self.routes = {TOR: "Встроенный Tor"}
        try:
            for p in load_profiles(self.app.advanced.path):
                if eligible(p):
                    self.routes[p["id"]] = self._profile_label(p)
        except (OSError, ValueError, TypeError):
            self.status.set("Не удалось прочитать профили. Проверьте раздел «Каскады».")
        if self.route not in self.routes:
            self.routes[self.route] = "Сохранённый профиль недоступен"
        self.route_box.configure(values=tuple(self.routes.values()))
        self._controls()
        self.app.simple.pack_forget()
        self.app.help.tabs.pack_forget()
        self.pack(fill="both", expand=True)
        self.mode_box.focus_set()

    def back(self) -> None:
        """Return to the original page without interrupting the tunnel."""
        self.code.delete(0, "end")
        self.app._show_mode()
        if self.previous and self.previous.winfo_exists():
            self.previous.focus_set()

    @staticmethod
    def _profile_label(profile: Obj | None) -> str:
        if profile is None:
            return "Встроенный Tor"
        name = " ".join(profile["name"].split())[:42]
        return f"{name} · {profile['id'][:8]}"

    def _controls(self) -> None:
        self._video_note()
        active = self.run is not None or self.waiting is not None
        live = bool(self.run and self.run.windows and not self.run.stop.is_set())
        regular = self.opening == "profile"
        observing = bool(self.run and self.run.player_only)
        if active:
            self.observe_button.pack_forget()
            self.live_hint.pack(side="left")
        else:
            self.live_hint.pack_forget()
            self.observe_button.configure(
                state="normal" if self.pair and not self.app.admin else "disabled"
            )
            self.observe_button.pack(side="left")
        self.opening_box.current(tuple(OPENINGS).index(self.opening))
        if regular:
            self.player_button.configure(
                text="Настройка связи" if self.show_player else "Качество видео"
            )
            self.player_button.pack(side="right")
        else:
            self.player_button.pack_forget()
        visible = (
            self.edge_info
            if not regular
            else self.player
            if self.show_player
            else self.extension_info
        )
        for frame in (self.edge_info, self.extension_info, self.player):
            if frame is visible:
                frame.grid(row=3, column=0, columnspan=2, sticky="ew")
            else:
                frame.grid_forget()
        self.link_info.configure(text="Код сохранён" if self.pair else "Нет кода")
        for widget, enabled in (
            (self.code, True),
            (self.bind_profile, True),
            (self.unlink, bool(self.pair)),
            (self.test_link, bool(self.pair)),
            (self.choose, True),
            (self.start_exe, bool(self.exe)),
        ):
            widget.configure(state="normal" if enabled and not active else "disabled")
        self.app.backup_label.set(
            "Плеер YouTube" if observing else "YouTube через резерв" if live else "Резерв YouTube"
        )
        if self.routes:
            self.mode_box.current(tuple(MODES).index(self.mode))
            self.route_box.current(tuple(self.routes).index(self.route))
        for box in (self.mode_box, self.route_box, self.opening_box):
            box.configure(state="disabled" if active else "readonly")
        self.launch.configure(
            text="Ещё окно Edge" if live and not regular else "Открыть YouTube",
            state="normal"
            if (live and not regular)
            or (not active and self.mode != "off" and (not regular or self.pair))
            else "disabled",
        )
        self.disconnect.configure(
            state="normal" if active else "disabled",
            text="Остановить замер"
            if observing
            else "Отменить проверку"
            if self.run and self.run.check_only
            else "Отключить резерв",
        )

    def _change(self, event: object) -> None:
        self._persist()

    def _persist(self, *, pair: str | None = None, exe: str | None = None) -> None:
        if self.run or self.waiting or self.app.closing:
            return
        if (
            self.mode_box.current() < 0
            or self.route_box.current() < 0
            or self.opening_box.current() < 0
        ):
            self._controls()
            return
        mode = tuple(MODES)[self.mode_box.current()]
        route = tuple(self.routes)[self.route_box.current()]
        opening = tuple(OPENINGS)[self.opening_box.current()]
        if (
            (mode, route, opening) == (self.mode, self.route, self.opening)
            and pair is None
            and exe is None
        ):
            return
        code = self.pair if pair is None else pair
        path = self.exe if exe is None else exe
        try:
            saved = load_settings(self.app.settings_path)
            save_settings(
                self.app.settings_path,
                replace(
                    saved,
                    youtube_backup=mode,
                    youtube_route=route,
                    youtube_opening=opening,
                    youtube_pair=code,
                    youtube_browser_exe=path,
                ),
            )
        except (OSError, ValueError):
            self.status.set("Не удалось сохранить параметры. Остался прежний выбор.")
        else:
            self._dismiss()
            self.mode, self.route, self.opening = mode, route, opening
            if self.pair != code:
                self.feedback.clear()
            self.pair, self.exe = code, path
            self.show_player = False
            self.measurement = Playback()
            self._render_player()
            self.status.set(
                "Резерв выключен."
                if mode == "off"
                else "Выбор сохранён. Вставьте код связи."
                if opening == "profile" and not code
                else "Выбор сохранён. Можно открыть YouTube вручную."
            )
        self._controls()

    def _report(self, text: str) -> None:
        self.status.set(text)
        self.app.simple.message.set(text)
        self.app._log("app", text)

    def _outage(self) -> Recheck | None:
        app = self.app
        if app.admin or app.closing or not app.session or app.session.stop.is_set():
            return None
        if app.session.zapret_finished.is_set():
            return app.session.recovery.youtube_outage(failed_start=True)
        if "zapret" in app.pending and "zapret" in app.ready_engines:
            return app.session.recovery.youtube_outage()
        return None

    def _dismiss(self) -> None:
        self.prompt = None
        self.proposed = None
        self.bar.pack_forget()

    def _answer(self, token: Recheck, accepted: bool) -> None:
        if token is not self.prompt:
            return
        expected = self.proposed
        self._dismiss()
        if not accepted or monotonic() >= self.deadline or self._outage() is not token:
            self._report("Запуск резерва отменён. Основной маршрут сохранён.")
            return
        self._begin(token, expected, approved=True)

    def _manual(self) -> None:
        if self.run:
            if self.run.windows and not self.run.stop.is_set():
                self.run.more.set()
            return
        self._dismiss()
        self._begin(None)

    def _borrow(self, profile: Obj | None) -> Borrowed | None:
        app = self.app
        if profile is None:
            if "tor" in app.pending:
                if not app.session or not app.tor_ready or not app.tor_port:
                    raise BackupError("Дождитесь подключения Tor.")
                return Borrowed(app.session, app.tor_port, app.session.stop)
        else:
            panel = app.advanced
            active = panel.active_profile
            if active and active["id"] == self.route:
                if active != profile or panel.exit_pool or panel.stop_event.is_set():
                    raise BackupError("Активный каскад изменился. Проверьте выбранный профиль.")
                return Borrowed(active, port(active["local_port"]), panel.stop_event)
        return None

    def _begin(
        self, token: Recheck | None, expected: Obj | None = None, *, approved: bool = False
    ) -> None:
        app = self.app
        if self.mode == "off" or app.admin or app.closing or self.run or self.waiting:
            return
        try:
            profile = None if self.route == TOR else selected_profile(app.advanced.path, self.route)
            if approved and expected != profile:
                raise BackupError("Профиль изменился после запроса. Запуск отменён.")
            if self.opening == "profile":
                pairing_key(self.pair)
            if token and self.mode == "confirm" and not approved:
                self.prompt, self.proposed = token, profile
                self.deadline = monotonic() + RESPONSE_SECONDS
                scope = (
                    "Только YouTube в своём браузере"
                    if self.opening == "profile"
                    else "Весь профиль Edge"
                )
                self.question.configure(
                    text=f"YouTube недоступен. {scope} через «{self._profile_label(profile)}»? 30 с"
                )
                self.accept.configure(
                    text="Включить" if self.opening == "profile" else "Открыть Edge"
                )
                self.accept.configure(command=partial(self._answer, token, True))
                self.reject.configure(command=partial(self._answer, token, False))
                self.bar.pack(before=app.workspace, fill="x")
                return
            if token and self.route == TOR and "tor" in app.pending and not app.tor_ready:
                self.waiting = token
                self.wait_until = monotonic() + 90
                self._report("Ждём подключения Tor для резерва YouTube…")
                self._controls()
                return
            settings = (app.running_settings if app.pending else None) or load_settings(
                app.settings_path
            )
            settings = replace(
                settings,
                tor=settings.tor or app.tor.get().strip(),
                youtube_backup=self.mode,
                youtube_route=self.route,
                youtube_opening=self.opening,
                youtube_pair=self.pair,
                youtube_quality=self.quality,
                tor_video=app.video.encode(),
            )
            self.run = BackupRun(
                app.data, settings, borrowed=self._borrow(profile), recheck=token, expected=profile
            )
            self.run.trace = Attempt(
                app.incidents,
                "browser",
                self.opening,
                simple=app.dumb_mode.get(),
                transport=settings.transport if self.route == TOR else "socks",
                owner=self.run.borrowed.operation if self.run.borrowed else "",
            )
            self.run.thread.start()
            self.show_player = self.opening == "profile"
            self.measurement = Playback()
            self._render_player()
            self._report("Проверяем маршрут для YouTube…")
            self._controls()
        except (BackupError, BrowserError) as exc:
            self._report(str(exc))
        except (OSError, ValueError, KeyError, TypeError):
            self._report("Проверьте настройки Tor или сохранённого профиля SOCKS5.")

    def shutdown(self) -> None:
        """Stop only this panel's browser jobs and any tunnel created for them."""
        self._dismiss()
        if self.waiting:
            self.waiting = None
            self._report("Ожидание Tor отменено.")
            self._controls()
        if self.run:
            self.run.stop.set()
            self._controls()

    def poll(self) -> None:
        """Consume one decision per failure and supervise borrowed route ownership."""
        token = self._outage()
        if self.prompt and (token is not self.prompt or monotonic() >= self.deadline):
            self._answer(self.prompt, False)
        if self.waiting:
            if (
                token is not self.waiting
                or "tor" not in self.app.pending
                or monotonic() >= self.wait_until
            ):
                self.shutdown()
            elif self.app.tor_ready:
                self.waiting = None
                self._controls()
                self._begin(token, approved=True)
        run = self.run
        if run:
            if run.recheck and not run.windows and token is not run.recheck:
                run.stop.set()
            if borrowed := run.borrowed:
                app = self.app
                if self.route == TOR:
                    valid = (
                        app.session is borrowed.owner
                        and app.tor_ready
                        and app.tor_port == borrowed.local
                    )
                else:
                    valid = (
                        app.advanced.active_profile is borrowed.owner
                        and app.advanced.exit_pool is None
                    )
                if not valid:
                    run.lost.set()
            done = not run.thread.is_alive()
            if run.player_only:
                self._video_note()
            current = run.playback if not done and (run.windows or run.player_only) else Playback()
            if current != self.measurement:
                self.measurement = current
                self._render_player()
            changed = done
            while True:
                try:
                    self._report(run.messages.get_nowait())
                    changed = True
                except Empty:
                    break
            if done:
                self.run = None
            if changed:
                self._controls()
        if run and run.player_only and token and token is not self.seen and self.mode != "off":
            run.stop.set()
            return
        if token is not self.seen and not (run and run.check_only):
            self.seen = token
            if token and not run:
                self._begin(token)
