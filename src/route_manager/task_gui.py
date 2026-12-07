"""Accessible workload editor for the independent Zapret FLURUX mode."""

import json
import tkinter as tk
from dataclasses import fields, replace
from tkinter import ttk
from typing import TYPE_CHECKING

from route_manager.accessibility import named
from route_manager.config import Settings, load_settings, save_settings, zapret_options
from route_manager.task_checks import CHECKS, PRESET_CHECKS, TaskChecks
from route_manager.task_policy import (
    DEFAULT_RULES,
    IPSETS,
    PRESETS,
    ROLES,
    TASK_LABEL,
    TASK_MODE,
    validate_rules,
)
from route_manager.zapret_presets import FAMILIES

if TYPE_CHECKING:
    from route_manager.zapret_gui import ZapretPanel


class TaskPanel(ttk.Frame):
    """Edit four independent service policies and the probes used to compare them."""

    def __init__(self, parent: ttk.Notebook, panel: "ZapretPanel", saved: Settings) -> None:
        super().__init__(parent)
        self.panel = panel
        self.app = panel.app
        self.good = saved.task_good
        self.network = tk.StringVar(value="Основная")
        self.verify_next = False
        self.ipset = tk.StringVar(value=IPSETS.get(saved.flow_ipset, IPSETS["package"]))
        try:
            rules = validate_rules(saved.task_rules)
            checks = TaskChecks.load(saved.task_checks)
        except (ValueError, TypeError):
            rules, checks = DEFAULT_RULES, TaskChecks()
        self.method_vars: list[tk.StringVar] = []
        self.methods: list[ttk.Combobox] = []
        self.flags: dict[str, tk.BooleanVar] = {}
        self.values = {
            f.name: tk.StringVar(value=getattr(checks, f.name))
            for f in fields(checks)
            if f.name not in ("enabled", "scope")
        }
        self.saved_scope = tk.BooleanVar(value=checks.scope == "saved")
        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True)
        home, methods, probes, targets = [ttk.Frame(self.tabs, padding=5) for _ in range(4)]
        for frame, title in zip(
            (home, methods, probes, targets), ("Задача", "Методы", "Проверки", "Цели")
        ):
            self.tabs.add(frame, text=title)
            frame.columnconfigure(1, weight=1)
        ttk.Label(home, text="Сеть для сохранения").grid(row=4, column=0, sticky="w")
        self.network_box = named(
            ttk.Combobox(home, textvariable=self.network), "Сеть для сохранения"
        )
        self.network_box.grid(row=4, column=1, sticky="ew")
        try:
            self.network_box.configure(values=tuple(json.loads(self.good)) if self.good else ())
        except (TypeError, ValueError):
            self.good = ""
        self.preset = tk.StringVar(
            value=next((k for k, v in PRESETS.items() if v == rules), "Свой набор")
        )
        picker = self._choice(home, 0, "Что настроить", self.preset, tuple(PRESETS))
        picker.bind("<<ComboboxSelected>>", self.choose_preset)
        actions = ttk.Frame(home)
        actions.grid(row=1, column=0, columnspan=2, sticky="w", pady=7)
        ttk.Button(actions, text="Сравнить с прямым", command=self.compare).pack(side="left")
        ttk.Button(
            actions, text="Применить и проверить", style="Primary.TButton", command=self.apply
        ).pack(side="left", padx=4)
        history = ttk.Frame(home)
        history.grid(row=2, column=0, columnspan=2, sticky="w")
        ttk.Button(history, text="Запомнить рабочие настройки", command=self.remember).pack(
            side="left"
        )
        ttk.Button(history, text="Вернуть настройки", command=self.restore).pack(
            side="left", padx=4
        )
        support = ttk.Frame(home)
        support.grid(row=3, column=0, columnspan=2, sticky="w", pady=5)
        ttk.Button(
            support,
            text="Как выбрать метод · F1",
            command=lambda: self.app.help.show("zapret_tasks"),
        ).pack(side="left")
        self.base_menu = panel.base_menu(support)
        self.base_menu.pack(side="left", padx=4)
        for index, (role, options) in enumerate(ROLES.items()):
            value = tk.StringVar(value=options[int(rules[index])])
            self.method_vars.append(value)
            box = self._choice(methods, index, role, value, options)
            box.bind("<<ComboboxSelected>>", self.changed)
            self.methods.append(box)
        for i, (key, label) in enumerate(CHECKS.items()):
            flag = tk.BooleanVar(value=key in checks.enabled.split())
            self.flags[key] = flag
            ttk.Checkbutton(probes, text=label, variable=flag).grid(
                row=i // 2, column=i % 2, sticky="w"
            )
        self._choice(
            probes,
            6,
            "Допустимое снижение скорости, %",
            self.values["speed_drop"],
            ("10", "20", "30", "50"),
        )
        self._choice(probes, 4, "Повторов на маршрут", self.values["repeats"], ("1", "2", "3"))
        ttk.Checkbutton(
            probes,
            text="Мои списки (снимите для временного добавления целей)",
            variable=self.saved_scope,
        ).grid(row=5, column=0, columnspan=2, sticky="w")
        for i, (key, label) in enumerate(
            (
                ("web", "Страница / DNS / HTTP/3"),
                ("image", "URL изображения"),
                ("media", "2–6 URL сегментов через пробел"),
                ("speed", "Файл для замера скорости"),
                ("udp", "STUN-сервер"),
                ("control", "Контрольный сайт"),
            )
        ):
            ttk.Label(targets, text=label).grid(row=i, column=0, sticky="w", padx=(0, 6))
            named(ttk.Entry(targets, textvariable=self.values[key]), label).grid(
                row=i, column=1, sticky="ew"
            )

    @staticmethod
    def _choice(
        frame: ttk.Frame, row: int, label: str, var: tk.StringVar, choices: tuple[str, ...]
    ) -> ttk.Combobox:
        ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 6))
        box = named(ttk.Combobox(frame, textvariable=var, values=choices, state="readonly"), label)
        box.grid(row=row, column=1, sticky="ew", pady=1)
        return box

    def rules(self) -> str:
        """Encode only the menu indices validated by the helper."""
        return validate_rules("".join(str(box.current()) for box in self.methods))

    def options(self) -> TaskChecks:
        """Capture mutable Tk state before a worker starts."""
        return TaskChecks(
            **{k: v.get() for k, v in self.values.items()},
            enabled=" ".join(k for k, v in self.flags.items() if v.get()),
            scope="saved" if self.saved_scope.get() else "probe",
        )

    def activate(self) -> None:
        """Select this backend explicitly when the user applies or edits a method."""
        self.panel.profile.set(TASK_LABEL)
        self.panel._sync_present()
        self.app._refresh_controls()

    def changed(self, event: object = None) -> None:
        """Mark manually edited methods as a custom combination."""
        self.preset.set("Свой набор")
        self.activate()

    def choose_preset(self, event: object = None) -> None:
        """Set a starting policy and suggested tests for a named workload."""
        key = self.preset.get()
        for box, digit in zip(self.methods, PRESETS[key]):
            box.current(int(digit))
        enabled, url = PRESET_CHECKS[key]
        for k, flag in self.flags.items():
            flag.set(k in enabled.split())
        self.values["web"].set(url)
        self.activate()

    def compare(self) -> None:
        """Run controlled direct and temporary sessions with the same targets."""
        self.activate()
        self.app.diagnostics.open("tasks")

    def apply(self) -> None:
        """Test the applied session once the helper reports readiness."""
        self.activate()
        try:
            self.options().validate()
        except ValueError as exc:
            self.panel.notice.set(str(exc))
            return
        if self.app.diagnostics.busy or self.app.advanced.busy or self.app.admin or self.panel.busy:
            self.panel.notice.set("Завершите текущую операцию и откройте обычное окно FLURUX.")
            return
        if not self.panel.present:
            self.panel.notice.set("Нажмите «Установить базу 2.0.0», затем примените задачи.")
            return
        self.app.start_zapret()
        self.verify_next = bool(
            self.app.restart_zapret
            or (
                self.app.pending
                and self.app.running_settings
                and self.app.running_settings.flow_profile == TASK_MODE
                and self.app.expected_engines == {"zapret"}
                and not self.app.ready_engines
            )
        )

    def remember(self) -> None:
        """Keep an explicit user-confirmed checkpoint of the live workload configuration."""
        live = self.app.running_settings
        if not (
            live
            and live.flow_profile == TASK_MODE
            and self.app.pending
            and self.app.expected_engines == self.app.ready_engines == {"zapret"}
        ):
            self.panel.notice.set("Сначала примените профиль и проверьте его в работающем сеансе.")
            return
        try:
            state = {
                k: getattr(live, k)
                for k in (
                    "task_rules",
                    "task_checks",
                    "tcp_ports",
                    "udp_ports",
                    "ip_family",
                    "domains",
                    "exclude_domains",
                    "ips",
                    "exclude_ips",
                )
            }
            old = load_settings(self.app.settings_path)
            profiles = json.loads(old.task_good or "{}")
            key = self.network.get().strip()
            if not key or len(key) > 64 or (key not in profiles and len(profiles) >= 10):
                raise ValueError(
                    "Укажите название сети до 64 символов. Можно сохранить до десяти сетей."
                )
            profiles[key] = {"version": "2.0.0", "settings": state}
            snapshot = json.dumps(profiles, ensure_ascii=False)
            self.network_box.configure(values=tuple(profiles))
            save_settings(self.app.settings_path, replace(old, task_good=snapshot))
            self.good = snapshot
            self.panel.notice.set("Рабочие настройки запомнены для Flowseal 2.0.0.")
        except (OSError, ValueError) as exc:
            self.panel.notice.set(str(exc))

    def restore(self) -> None:
        """Restore a checkpoint into the editor without disturbing a running connection."""
        try:
            if not self.good:
                raise ValueError("Пока нет сохранённых рабочих настроек.")
            data = json.loads(self.good).get(self.network.get().strip())
            if not data:
                raise ValueError("Для выбранной сети пока нет рабочих настроек.")
            state = Settings(**data["settings"], flow_profile=TASK_MODE)
            zapret_options(state)
            opts = TaskChecks.load(state.task_checks)
            opts.validate()
            for box, digit in zip(self.methods, state.task_rules):
                box.current(int(digit))
            for key, var in self.values.items():
                var.set(getattr(opts, key))
            for key, flag in self.flags.items():
                flag.set(key in opts.enabled.split())
            self.saved_scope.set(opts.scope == "saved")
            self.panel.tcp.set(state.tcp_ports)
            self.panel.udp.set(state.udp_ports)
            self.panel.family.set(FAMILIES[state.ip_family])
            for editor, raw in zip(
                (self.panel.domains, self.panel.excluded, self.panel.ips, self.panel.excluded_ips),
                (state.domains, state.exclude_domains, state.ips, state.exclude_ips),
            ):
                editor.delete("1.0", "end")
                editor.insert("1.0", raw)
            self.changed()
            self.panel.notice.set(
                f"Настройки из Flowseal {data['version']} загружены. Нажмите «Применить и проверить»."
            )
        except (OSError, ValueError, KeyError, TypeError) as exc:
            self.panel.notice.set(str(exc))
