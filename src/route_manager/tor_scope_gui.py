"""Tor scope editor shared by the WPF workspace and the native settings window."""

import tkinter as tk
from dataclasses import replace
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import load_settings, save_settings
from route_manager.editor_view import EditorDialog
from route_manager.security import unlock_network
from route_manager.theme import BG
from route_manager.tor_scope import SCOPES, Targets, TorScope, ru_networks

if TYPE_CHECKING:
    from route_manager.gui import App

_HINTS = {
    "local": "Укажите SOCKS5 в программе или откройте Edge через FLURUX. Системные маршруты Windows остаются прежними.",
    "device": "Весь перехваченный TCP идёт через Tor. Списки программ, сайтов и сетей РФ отключены.",
    "include": "Совпадает программа ИЛИ адрес — через Tor. Остальной трафик идёт напрямую.",
    "exclude": "Совпадает программа ИЛИ адрес — напрямую, с вашим IP. Остальной TCP идёт через Tor.",
}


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
        self.changed = False
        self.paths = ttk.Checkbutton(
            left,
            text="Несколько путей · Conflux",
            variable=self.multiple,
            command=self._paths,
            style="Simple.TCheckbutton",
        )
        self.paths.pack(anchor="w", pady=(7, 0))
        self.info = label(left, app.video.paths_label + " · число цепочек определяет Tor.")
        self.domains = tk.BooleanVar(self, self.policy.ru_domains)
        self.nets = tk.BooleanVar(self, self.policy.ru_ips)
        label(left, "Напрямую в режиме исключений")
        self.ru = []
        for title, flag in (
            ("Домены РФ и российские сервисы", self.domains),
            ("Сети РФ · IPv4 и IPv6", self.nets),
        ):
            check = ttk.Checkbutton(left, text=title, variable=flag, style="Simple.TCheckbutton")
            check.pack(anchor="w", pady=(3, 0))
            self.ru.append(check)
        label(
            left,
            "Если несколько сайтов используют общий IP, исключение сети действует для всех этих сайтов.",
        )
        label(right, "Программы · имя.exe или полный путь, по одной на строку")
        self.programs = named(app._text(right, 3), "Программы TOR")
        self.programs.pack(fill="both", expand=True)
        self.add = ttk.Button(right, text="Добавить EXE…", command=self._file)
        self.add.pack(anchor="w", pady=(5, 0))
        label(
            right,
            "Домены, IP и сети · например, example.org или 192.0.2.0/24",
        )
        self.sites = named(app._text(right, 3), "Сайты и сети TOR")
        self.sites.pack(fill="both", expand=True)
        label(
            right,
            "Домен включает поддомены. Если браузер скрывает имя сайта, выберите программу.",
        )
        self.note = ttk.Label(body, style="Meta.TLabel", wraplength=748)
        self.note.grid(row=1, column=0, columnspan=2, sticky="w", pady=8)
        actions = ttk.Frame(body)
        actions.grid(row=2, column=0, columnspan=2, sticky="ew")
        ttk.Button(actions, text="Сохранить", command=self.save, style="Primary.TButton").pack(
            side="left"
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
        self.changed = True
        choice = self.app.video.with_paths(self.multiple.get())
        self.info.configure(text=choice.paths_label + " · применяется при следующем подключении.")

    def _capture(self) -> None:
        if self.shown in self.drafts:
            self.drafts[self.shown] = Targets(
                self.programs.get("1.0", "end-1c"), self.sites.get("1.0", "end-1c")
            )

    def _switch(self, event: "tk.Event[tk.Misc] | None" = None) -> None:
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
        for check in self.ru:
            check.configure(state="normal" if self.shown == "exclude" else "disabled")
        self.hint.configure(text=_HINTS[self.shown])
        self.note.configure(
            text="Для чистого TOR. Другие маршруты используют свои настройки."
            if self.shown == "local"
            else "Full-STANDALONE · DNS через Tor · проверка через Tor Project. При сбое прямые подключения останутся заблокированы."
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

    def save(self) -> None:
        """Atomically commit the routing lists and the same Conflux preference as the video panel."""
        self._capture()
        value = TorScope(
            self.shown,
            self.drafts["include"],
            self.drafts["exclude"],
            self.domains.get(),
            self.nets.get(),
        )
        video = self.app.video
        if self.changed:
            video = video.with_paths(self.multiple.get())
        try:
            value.validate()
            if value.mode == "exclude" and value.ru_ips:
                ru_networks()
            path = self.app.settings_path
            saved = load_settings(path)
            save_settings(path, replace(saved, tor_scope=value.encode(), tor_video=video.encode()))
        except (ValueError, OSError) as exc:
            self.note.configure(text=str(exc)[:240])
            return
        self.app.scope = value
        self.app.scope_error = ""
        self.app.video = video
        self.app._mode_changed()
        self.note.configure(text="Сохранено. Параметры применятся при следующем подключении TOR.")
