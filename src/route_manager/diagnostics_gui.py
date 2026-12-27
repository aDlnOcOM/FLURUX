"""Interactive comparison of application routes with measured results and CSV export."""

import copy
import csv
import threading
import tkinter as tk
from contextlib import ExitStack
from dataclasses import replace
from datetime import datetime
from pathlib import Path
from queue import SimpleQueue
from tkinter import filedialog, messagebox, ttk
from typing import TYPE_CHECKING

from route_manager import flurux_policy
from route_manager.accessibility import named
from route_manager.benchmark import Benchmark
from route_manager.config import TRANSPORTS, Settings
from route_manager.diagnostic_routes import Case, TorBootstrapTimeout, catalogue, run_case
from route_manager.diagnostics import DEFAULT_UDP, DEFAULT_VIDEO, Result, Targets
from route_manager.route_trace import Attempt, profile_action
from route_manager.runtime import Update
from route_manager.security import GUARD_FAILURES
from route_manager.task_checks import comparison_summary
from route_manager.task_policy import TASK_MODE
from route_manager.theme import PANEL, NeonFrame
from route_manager.zapret_lists import entries

if TYPE_CHECKING:
    from route_manager.gui import App

SCOPES = {
    "flurux": "Zapret-FLURUX · сравнить TLS",
    "system": "Системное подключение",
    "chat": "Сравнить игровой чат с прямым",
    "tasks": "Сравнить Zapret FLURUX с прямым",
    "tasks_live": "Проверить работающий Zapret FLURUX",
    "active": "Активный маршрут",
    "selected": "Выбранный профиль Zapret",
    "zapret": "60 профилей FLURUX",
    "flow": "Профили Flowseal",
    "profile": "Профиль из «Каскадов»",
    "all": "Глобальный тест FLURUX",
}


def suggested_tor(results: dict[str, Result], cases: dict[str, Settings]) -> str | None:
    """Find a measured alternative in this comparison after a direct Tor timeout."""
    if not any(
        cfg.transport == "direct" and key in results and results[key].status == "Тайм-аут Tor"
        for key, cfg in cases.items()
    ):
        return None
    return next(
        (
            key
            for key, cfg in cases.items()
            if cfg.transport != "direct"
            and (row := results.get(key))
            and row.via == "Tor SOCKS5"
            and row.http is not None
            and 200 <= row.http < 300
        ),
        None,
    )


class DiagnosticsPanel(ttk.Frame):
    """Run one cancellable comparison at a time and retain its evidence until the next run."""

    def __init__(self, tabs: ttk.Notebook, app: "App") -> None:
        super().__init__(tabs, padding=(5, 5))
        self.app = app
        self.tabs = tabs
        tabs.add(self, text="Тесты")
        self.busy = False
        self.uses_active = False
        self.active_advanced = False
        self.cancel = threading.Event()
        self.queue: SimpleQueue[tuple[int, list[Result], str]] = SimpleQueue()
        self.results: dict[str, Result] = {}
        self.tor_cases: dict[str, Settings] = {}
        self.targets: Targets | None = None
        self.stamp = ""
        self.scope = tk.StringVar(value=SCOPES["system"])
        self.web = tk.StringVar(value=app.target.get() or "https://example.org")
        self.video = tk.StringVar(value=DEFAULT_VIDEO)
        self.udp = tk.StringVar(value=DEFAULT_UDP)
        self.summary = tk.StringVar(value="Выберите маршрут и запустите проверку.")
        self.saved_lists = tk.BooleanVar(value=True)
        self.detail = tk.StringVar(value="Выберите строку результата, чтобы посмотреть измерения.")
        self.columnconfigure(0, weight=1)
        self.rowconfigure(3, weight=1)
        header = ttk.Frame(self)
        header.grid(row=0, column=0, sticky="ew")
        ttk.Label(header, text="Проверка соединения", style="Section.TLabel").pack(side="left")
        ttk.Button(
            header, text="Как читать результаты", command=lambda: app.help.show("diagnostics")
        ).pack(side="right")
        ttk.Checkbutton(header, text="Мои списки", variable=self.saved_lists).pack(side="right")
        self.try_tor = ttk.Button(header, text="Запустить Tor один раз", command=self._try_tor)
        form = ttk.Frame(self)
        form.grid(row=1, column=0, sticky="ew", pady=(5, 4))
        form.columnconfigure((0, 1, 2), weight=1, uniform="targets")
        self.inputs = []
        for col, (label, var) in enumerate(
            (
                ("WEB · адрес сайта", self.web),
                ("VIDEO · тестовый файл", self.video),
                ("GAME · сервер STUN", self.udp),
            )
        ):
            ttk.Label(form, text=label, style="Muted.TLabel").grid(row=0, column=col, sticky="w")
            field = named(ttk.Entry(form, textvariable=var, width=14), label)
            field.grid(row=1, column=col, sticky="ew", padx=(0, 5))
            self.inputs.append(field)
        bar = ttk.Frame(self)
        bar.grid(row=2, column=0, sticky="ew", pady=(2, 6))
        self.pick = named(
            ttk.Combobox(
                bar,
                textvariable=self.scope,
                values=tuple(SCOPES.values()),
                state="readonly",
                width=25,
            ),
            "Что проверить",
        )
        self.pick.pack(side="left")
        self.go = ttk.Button(bar, text="Проверить", style="Primary.TButton", command=self.begin)
        self.go.pack(side="left", padx=4)
        self.every = ttk.Button(bar, text="Глобальный тест", command=lambda: self.open("all"))
        self.every.pack(side="left")
        self.abort = ttk.Button(bar, text="Отменить", command=self.cancel.set, state="disabled")
        self.abort.pack(side="left", padx=4)
        self.exporter = ttk.Button(bar, text="Экспорт CSV", command=self.export, state="disabled")
        self.exporter.pack(side="right")
        body = ttk.Frame(self)
        body.grid(row=3, column=0, sticky="nsew")
        body.columnconfigure(0, weight=1)
        body.rowconfigure(0, weight=1)
        labels = ("Результат", "Соединение", "Пинг, мс", "WEB", "VIDEO, Мбит/с", "GAME")
        self.table = named(
            ttk.Treeview(body, columns=labels, show="tree headings", selectmode="browse", height=5),
            "Сводка тестов маршрутов",
        )
        self.table.heading("#0", text="Стратегия")
        self.table.column("#0", width=235, minwidth=140)
        for label, width in zip(labels, (110, 91, 78, 46, 111, 59), strict=True):
            self.table.heading(label, text=label)
            self.table.column(label, width=width, minwidth=40, stretch=False)
        self.table.grid(row=0, column=0, sticky="nsew")
        for direction in ("vertical", "horizontal"):
            vertical = direction == "vertical"
            scroll = ttk.Scrollbar(
                body, orient=direction, command=self.table.yview if vertical else self.table.xview
            )
            scroll.grid(
                row=0 if vertical else 1,
                column=1 if vertical else 0,
                sticky="ns" if vertical else "ew",
            )
            if vertical:
                self.table.configure(yscrollcommand=scroll.set)
            else:
                self.table.configure(xscrollcommand=scroll.set)
        self.table.bind("<<TreeviewSelect>>", self.selection)
        cards = ttk.Frame(self)
        cards.grid(row=4, column=0, sticky="ew", pady=(5, 0))
        self.scores: dict[str, tk.StringVar] = {}
        for index, (key, title) in enumerate(
            (
                ("WEB", "WEB · сайт доступен"),
                ("VIDEO", "VIDEO · скорость загрузки"),
                ("GAME", "GAME · проба STUN"),
            )
        ):
            cards.columnconfigure(index, weight=1, uniform="scores")
            card = NeonFrame(cards, surface=PANEL, gold=index == 0, cut=9)
            card.grid(row=0, column=index, sticky="nsew", padx=(0, 4 if index < 2 else 0))
            value = tk.StringVar(value="—")
            self.scores[key] = value
            ttk.Label(card.body, text=title, style="CardMuted.TLabel").pack(anchor="w")
            named(
                ttk.Label(card.body, textvariable=value, style="Score.TLabel"),
                title + " · подошло из оценённых",
            ).pack(anchor="w")
        ttk.Label(self, textvariable=self.summary, style="Meta.TLabel", wraplength=730).grid(
            row=5, column=0, sticky="w", pady=(4, 1)
        )
        details = ttk.Label(self, textvariable=self.detail, style="Muted.TLabel", wraplength=720)
        details.grid(row=6, column=0, sticky="ew")
        details.bind("<Configure>", lambda e: details.configure(wraplength=max(200, e.width - 5)))

    def open(self, scope: str) -> None:
        """Open a contextual test from another page and use the current site list."""
        self.tabs.select(self)  # type: ignore[no-untyped-call]
        if self.busy:
            return
        self.scope.set(SCOPES[scope])
        if scope in ("selected", "zapret", "flow") and self.web.get() == "https://example.org":
            try:
                candidate = next(entries(self.app.domains.get("1.0", "end")), "")
            except ValueError as exc:
                self.summary.set(str(exc))
                return
            self.web.set(self.app.target.get() or candidate or "https://example.org")
        self.begin()

    def begin(self) -> None:
        """Snapshot targets and settings on the Tk thread before launching the worker."""
        app = self.app
        if self.busy or app.closing:
            return
        try:
            scope = next(k for k, v in SCOPES.items() if v == self.scope.get())
            workload = scope in ("tasks", "tasks_live") or (
                scope == "selected" and app.zapret.selected_profile() == TASK_MODE
            )
            targets = (
                Targets.parse("example.org", "", "")
                if workload
                else Targets.parse(self.web.get(), "", "")
                if scope == "flurux"
                else Targets.parse(self.web.get(), self.video.get(), self.udp.get())
            )
            if app.zapret.busy or app.check_running or app.downloading or app.advanced.mesh_busy:
                raise ValueError("Дождитесь окончания текущей операции.")
            active = bool(app.pending or app.advanced.busy)
            settings = app._settings_snapshot()
            if scope == "tasks_live" and not (
                app.pending
                and app.running_settings
                and app.running_settings.flow_profile == TASK_MODE
                and app.expected_engines == {"zapret"}
                and app.ready_engines == app.expected_engines
            ):
                raise ValueError("Сначала запустите режим «Zapret FLURUX» и дождитесь готовности.")
            if active and scope not in ("active", "tasks_live"):
                if (
                    scope == "selected"
                    and app.expected_engines == {"zapret"}
                    and app.running_settings
                    and app.running_settings.strategy == settings.strategy
                    and app.running_settings.ip_family == settings.ip_family
                    and app.running_settings.flow_profile == settings.flow_profile
                    and app.running_settings.flurux_options == settings.flurux_options
                    and app.running_settings.flow_ipset == settings.flow_ipset
                    and app.running_settings.task_rules == settings.task_rules
                    and all(
                        getattr(app.running_settings, key) == getattr(settings, key)
                        for key in app.zapret.chat.values()
                    )
                    and app.running_settings.game_filter == settings.game_filter
                    and app.running_settings.youtube_ws == settings.youtube_ws
                    and app.running_settings.tcp_ports == settings.tcp_ports
                    and app.running_settings.udp_ports == settings.udp_ports
                    and app.running_settings.domains == settings.domains
                    and app.running_settings.exclude_domains == settings.exclude_domains
                    and app.running_settings.ips == settings.ips
                    and app.running_settings.exclude_ips == settings.exclude_ips
                    and app.pending
                ):
                    scope = "tasks_live" if settings.flow_profile == TASK_MODE else "active"
                else:
                    raise ValueError(
                        "Для сравнения остановите текущий маршрут или выберите «Активный маршрут»."
                    )
            if scope == "tasks_live" and app.running_settings:
                settings = replace(app.running_settings, task_checks=settings.task_checks)
            if scope == "active":
                if (
                    app.pending
                    and app.running_settings
                    and app.expected_engines == app.ready_engines
                ):
                    cases = [
                        Case("Активный · " + app.mode.get(), base=app.running_settings, active=True)
                    ]
                elif app.advanced.active_profile:
                    p = copy.deepcopy(app.advanced.active_profile)
                    cases = [Case(p["name"], profile=p, active=True)]
                else:
                    raise ValueError("Сначала запустите маршрут и дождитесь его готовности.")
            else:
                cases = catalogue(
                    settings,
                    copy.deepcopy(app.advanced.saved),
                    scope,
                    app.advanced.collect() if scope == "profile" else None,
                )
            if scope == "active" and cases[0].base and cases[0].base.flow_profile == TASK_MODE:
                if app.expected_engines == {"zapret"}:
                    cases = catalogue(
                        replace(cases[0].base, task_checks=settings.task_checks), [], "tasks_live"
                    )
            if self.saved_lists.get():
                cases = [replace(c, saved_lists=True) if c.checks is None else c for c in cases]
        except (OSError, ValueError) as exc:
            self.summary.set(str(exc))
            return
        if scope in ("all", "zapret", "flow", "flurux", "selected", "profile", "tasks", "chat"):
            msg = f"В плане проверок: {len(cases)}. FLURUX временно запустит подходящие маршруты и остановит их после замеров. Для zapret2 Windows запросит разрешение. Для каждой строки загружается до 1 МиБ видеопробы, если задан файл. Продолжить?"
            if scope != "all" and any(c.checks for c in cases):
                msg = f"Маршрутов в плане: {len(cases)}. FLURUX выполнит выбранные проверки. Временный сеанс потребует разрешения Windows и завершится после измерений. Продолжить?"
            if scope == "flurux":
                msg = f"Сравнить системное подключение и три метода TLS для {targets.web}? Проверяется только сайт. Windows запросит разрешение на временный запуск winws2."
            if scope == "chat":
                msg = "Проверить совпадающие IP и порты сначала напрямую, затем с правилами игрового чата? Windows запросит разрешение на временный сеанс."
            if not messagebox.askokcancel("Проверка маршрутов", msg, parent=self):
                return
        self.report_scope = scope
        self.task_report = next((c.checks for c in cases if c.checks is not None), None)
        self.targets = targets
        self.stamp = datetime.now().astimezone().isoformat(timespec="seconds")
        self.cancel.clear()
        self.busy = True
        self.uses_active = scope in ("active", "tasks_live")
        if not self.uses_active and any(
            case.base and case.base.flow_profile == flurux_policy.MODE for case in cases
        ):
            app.flurux.engine.reset()
        self.active_advanced = self.uses_active and cases[0].profile is not None
        app.advanced.diagnosing = True
        app._refresh_controls()
        self.go.state(["disabled"])
        self.every.state(["disabled"])
        self.abort.state(["!disabled"])
        self.pick.state(["disabled"])
        self.exporter.state(["disabled"])
        for widget in self.inputs:
            widget.state(["disabled"])
        self.table.delete(*self.table.get_children())
        self.results.clear()
        self.try_tor.pack_forget()
        self.tor_cases = {
            str(i): case.base
            for i, case in enumerate(cases)
            if case.base and case.base.mode == "tor" and not case.active
        }
        self._scores()
        for i, case in enumerate(cases):
            self._row(str(i), Result(case.name))
        self.summary.set("Начинается проверка…")
        self.detail.set("Результаты будут появляться по мере измерений.")
        threading.Thread(target=self._work, args=(cases, targets, scope), daemon=True).start()

    def _work(self, cases: list[Case], targets: Targets, scope: str) -> None:
        try:
            with ExitStack() as stack:
                bench = Benchmark(stack) if scope in ("all", "zapret", "flow") else None
                adaptive = Benchmark(stack)
                adaptive.metrics = lambda reading: self.app.events.put(Update.performance(reading))
                guard_block = ""
                for i, case in enumerate(cases):
                    if self.cancel.is_set():
                        break
                    self.queue.put((i, [], f"{i + 1} / {len(cases)} · {case.name}"))
                    try:
                        cfg = case.base
                        action = profile_action(case.profile) if case.profile else "direct"
                        if cfg:
                            action = (
                                "flurux"
                                if cfg.mode == "zapret" and cfg.flow_profile == flurux_policy.MODE
                                else cfg.mode
                            )
                        tor = cfg and cfg.mode in ("tor", "both", "cascade")
                        attempt = Attempt(
                            None if guard_block and case.needs_guard else self.app.incidents,
                            action,
                            "active" if case.active else "temporary",
                            family=cfg.ip_family
                            if cfg and cfg.mode != "tor"
                            else case.family
                            if not tor
                            else "none",
                            transport=cfg.transport if cfg and tor else "none",
                            timeout=65 if tor and not case.active else 0,
                        )
                        with attempt.watch(self.cancel):
                            rows = run_case(
                                case,
                                targets,
                                self.cancel,
                                self.app.data,
                                self.app.entry,
                                self.app.admin,
                                adaptive
                                if case.base and case.base.flow_profile == flurux_policy.MODE
                                else bench,
                                lambda partial: self.queue.put((i, partial, "")),
                                guard_block=guard_block,
                            )
                            if self.cancel.is_set():
                                attempt.outcome = "cancelled"
                            else:
                                attempt.measured(rows)
                    except InterruptedError:
                        break
                    except TorBootstrapTimeout as exc:
                        rows = [Result(case.name, status="Тайм-аут Tor", detail=str(exc))]
                    except GUARD_FAILURES as exc:
                        # The lockout belongs to this comparison only. Never infer it
                        # from an arbitrary driver or network error with the same code.
                        guard_block = f"Помощник недоступен. См. проверку № {i + 1} · {case.name}."
                        rows = [Result(case.name, status="Помощник недоступен", detail=str(exc))]
                    except Exception as exc:
                        if getattr(exc, "winerror", None) == 1223:
                            self.cancel.set()
                            break
                        reason = str(exc)[:390]
                        state = (
                            "Вне фильтра"
                            if reason.startswith("Вне области")
                            else "Нужна настройка"
                            if isinstance(exc, (ValueError, FileNotFoundError))
                            else "Ошибка"
                        )
                        rows = [Result(case.name, status=state, detail=reason)]
                    if self.cancel.is_set():
                        break
                    self.queue.put((i, rows, ""))
        finally:
            self.queue.put((-1, [], ""))

    def _row(self, key: str, row: Result) -> None:
        self.results[key] = row
        if self.table.exists(key):
            self.table.item(key, text=row.name, values=row.cells())
        else:
            self.table.insert("", "end", iid=key, text=row.name, values=row.cells())

    def poll(self) -> None:
        """Update the visible comparison without blocking keyboard navigation."""
        if (
            self.uses_active
            and self.active_advanced
            and (self.app.advanced.stop_event.is_set() or self.app.advanced.active_profile is None)
        ):
            self.cancel.set()
        while not self.queue.empty():
            index, rows, progress = self.queue.get_nowait()
            if index == -1:
                self._finish()
                return
            if progress:
                self.summary.set(progress)
                row = self.results[str(index)]
                row.status = "Проверяется"
                self._row(str(index), row)
            if self.uses_active and self.cancel.is_set():
                continue
            for j, value in enumerate(rows):
                self._row(str(index) if not j else f"{index}-{j}", value)
            if rows:
                self._scores()
            self.selection()

    def _scores(self) -> None:
        rows = self.results.values()
        groups = {
            "WEB": [200 <= r.http < 300 for r in rows if r.http is not None],
            "VIDEO": [r.mbps >= 5 for r in rows if r.mbps is not None],
            "GAME": [r.cells()[5] == "Да*" for r in rows if r.loss is not None],
        }
        for key, items in groups.items():
            self.scores[key].set(f"{sum(items)} из {len(items)}" if items else "—")

    def _finish(self) -> None:
        for key, row in self.results.items():
            if row.status in ("В очереди", "Проверяется"):
                row.status = "Отменено"
                self._row(key, row)
        self.busy = False
        self.uses_active = False
        self.app.advanced.diagnosing = False
        self.app._refresh_controls()
        for w in (self.go, self.every, self.pick, self.exporter, *self.inputs):
            w.state(["!disabled"])
        self.abort.state(["disabled"])
        rows = list(self.results.values())
        count = sum(
            r.status in ("Успешно", "Частично", "Ответ STUN")
            or r.http is not None
            or r.ping_ms is not None
            or r.loss is not None
            or r.status == "Узел доступен"
            for r in rows
        )
        summary = f"{'Остановлено' if self.cancel.is_set() else 'Завершено'} · с измерениями {count} из {len(rows)}"
        blocked = sum(r.status == "Пропущено" for r in rows)
        if any(r.status == "Помощник недоступен" for r in rows):
            summary += f" · помощник недоступен · пропущено зависимых проверок {blocked}"
        else:
            summary += " · в карточках указано, сколько маршрутов подошло из оценённых"
        suggestion = None if self.cancel.is_set() else suggested_tor(self.results, self.tor_cases)
        if suggestion is not None:
            transport = TRANSPORTS[self.tor_cases[suggestion].transport]
            summary += (
                f" · сайт ответил через {transport}. Выберите эту строку для разового запуска Tor."
            )
        if (
            self.task_report
            and self.report_scope != "all"
            and not self.cancel.is_set()
            and not any(r.status == "Помощник недоступен" for r in rows)
        ):
            summary = comparison_summary(rows, self.task_report)
        self.summary.set(summary)
        if rows and not self.table.selection():
            key = suggestion or next(iter(self.results))
            self.table.selection_set(key)
            self.table.see(key)
        self.selection()

    def selection(self, event: object = None) -> None:
        """Show the protocol, latency, packet loss and reasons behind the selected row."""
        selected = self.table.selection()
        self.try_tor.pack_forget()
        if selected and (r := self.results.get(selected[0])):
            detail = r.describe()
            if r.loss is not None:
                detail += " · STUN проверяет UDP. Звонок и игра требуют подтверждения."
            self.detail.set(detail)
            if not self.busy and self._selected_tor() is not None:
                self.try_tor.pack(side="right", padx=5)

    def _selected_tor(self) -> Settings | None:
        selected = self.table.selection()
        if not selected or self.busy:
            return None
        row = self.results.get(selected[0])
        if row and row.via == "Tor SOCKS5" and row.http and 200 <= row.http < 300:
            return self.tor_cases.get(selected[0])
        return None

    def _try_tor(self) -> None:
        tested = self._selected_tor()
        if tested is None:
            return
        app = self.app
        if (
            app.pending
            or app.advanced.busy
            or app.downloading
            or app.zapret.busy
            or app.simple.request
            or app.closing
        ):
            self.detail.set("Сначала завершите текущую операцию.")
            return
        try:
            current = app._settings_snapshot()
        except (OSError, ValueError) as exc:
            self.detail.set(str(exc))
            return
        draft = replace(current, mode="tor", transport=tested.transport)
        if draft != tested:
            self.detail.set("Параметры изменились. Повторите проверку.")
            return
        if messagebox.askokcancel(
            "FLURUX · Tor",
            f"Запустить Tor один раз? Транспорт · {TRANSPORTS[tested.transport]}. "
            "FLURUX проверит выход. Сохранённый транспорт останется прежним.",
            parent=self,
        ):
            app.show_full_tab("connection")
            app.start(draft, temporary=True)

    def export(self) -> None:
        """Export measured and skipped rows, endpoints, timestamp and interpretation."""
        if self.busy or not self.targets:
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            initialfile="FLURUX-тесты.csv",
            defaultextension=".csv",
            filetypes=[("Отчёт CSV", "*.csv")],
        )
        if not path:
            return
        try:
            with Path(path).open("w", encoding="utf-8-sig", newline="") as stream:
                writer = csv.writer(stream, delimiter=";")
                writer.writerow(
                    (
                        "Время",
                        "WEB-цель",
                        "VIDEO-цель",
                        "STUN",
                        "Стратегия",
                        "Результат",
                        "Соединение",
                        "Пинг, мс",
                        "WEB",
                        "VIDEO, Мбит/с",
                        "GAME",
                        "Подробности",
                    )
                )
                for row in self.results.values():
                    workload = (
                        getattr(self, "task_report", None)
                        if row.via in ("Прямое подключение", "Zapret FLURUX · по задачам")
                        else None
                    )
                    vals = (
                        self.stamp,
                        workload.web if workload else self.targets.web,
                        workload.media or workload.speed if workload else self.targets.video,
                        workload.udp
                        if workload
                        else f"{self.targets.udp_host}:{self.targets.udp_port}"
                        if self.targets.udp_host
                        else "",
                        row.name,
                        *row.cells(),
                        row.describe(),
                    )
                    writer.writerow(
                        [
                            "'" + v if v.lstrip().startswith(("=", "+", "-", "@")) else v
                            for v in vals
                        ]
                    )
            self.detail.set("Отчёт сохранён.")
        except OSError as exc:
            self.detail.set(str(exc))
