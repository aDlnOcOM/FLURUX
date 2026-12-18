"""Interaction regressions for the Windows desktop client, using an isolated user data directory."""

import ctypes as ct
import os
import socket
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from collections.abc import Callable
from ctypes import wintypes as wt
from pathlib import Path
from tkinter import ttk
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))

from route_manager.config import TRANSPORTS, load_settings  # noqa: E402
from route_manager.exits import ExitIP  # noqa: E402
from route_manager.form_view import FormView  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.profiles import STRATEGIES, load_profiles, template  # noqa: E402
from route_manager.theme import NeonFrame  # noqa: E402


class DesktopTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.temp)))
        self.root = tk.Tk()
        self.addCleanup(self.cleanup_window)
        self.app = App(self.root, self.temp / "legacy", PROJECT / "run.pyw")
        self.app.show_full_tab("connection")
        self.errors: list[BaseException] = []
        self.root.report_callback_exception = lambda exc, value, tb: self.errors.append(value)
        self.root.update()

    def cleanup_window(self) -> None:
        """Remove timers before releasing the test interpreter."""
        try:
            for task in self.root.tk.call("after", "info"):
                self.root.after_cancel(task)
            self.root.destroy()
        except tk.TclError:
            pass
        self.assertFalse(self.errors, self.errors)

    def pump(self, done: Callable[[], bool], timeout: float = 5) -> None:
        """Dispatch Tk events until an observable condition holds."""
        deadline = time.monotonic() + timeout
        while not done() and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.assertTrue(done(), self.errors)

    def click_top_tab(self, title: str) -> None:
        """Use Tk's pointer bindings and hit testing, including after editing a nested tab."""
        tabs = self.app.help.tabs
        index = next(i for i, page in enumerate(tabs.tabs()) if tabs.tab(page, "text") == title)
        for x in range(2, tabs.winfo_width(), 3):
            try:
                if tabs.index(f"@{x},12") != index:
                    continue
            except tk.TclError:
                continue
            tabs.event_generate("<ButtonPress-1>", x=x, y=12)
            tabs.event_generate("<ButtonRelease-1>", x=x, y=12)
            self.root.update()
            self.assertEqual(tabs.tab(tabs.select(), "text"), title)
            return
        self.fail("Заголовок вкладки недоступен: " + title)

    def test_flurux_controls_save_compare_and_return(self) -> None:
        from route_manager.flurux_policy import CHOICES, LABEL, MODE, Policy

        self.root.geometry("800x590")
        self.root.update()
        f = self.app.flurux
        self.click_top_tab(LABEL)
        for i in range(3):
            f.pages.select(i)
            self.root.update()
            self.assertTrue(f.run.winfo_ismapped())
            page = f.pages.nametowidget(f.pages.select())
            for widget in page.winfo_children():
                self.assertLessEqual(
                    widget.winfo_y() + widget.winfo_height(), page.winfo_height() + 1
                )
                self.assertLessEqual(
                    widget.winfo_x() + widget.winfo_width(), page.winfo_width() + 1
                )
        f.preset("Экономный")
        self.assertEqual(f.policy().tcp_limit, "4")
        f.method.set(CHOICES["auto"])
        f.watch.set(True)
        f.youtube.set(False)
        f.discord.set(False)
        self.assertFalse(f.watch.get())
        self.assertIn("TCP   выкл.", f.driver.get())
        f.youtube.set(True)
        f.save()
        saved = load_settings(self.app.settings_path)
        self.assertEqual(saved.flow_profile, MODE)
        self.assertEqual(Policy.read(saved.flurux_options), f.policy())
        diag = self.app.diagnostics
        other_targets = (diag.video.get(), diag.udp.get())
        with patch.object(self.app.diagnostics, "open") as compare:
            f.compare()
            compare.assert_called_once_with("flurux")
        self.assertEqual(other_targets, (diag.video.get(), diag.udp.get()))
        f.lists()
        self.root.update()
        self.assertEqual(self.app.zapret.pages.select(), str(self.app.zapret.route))
        self.click_top_tab("Каскады")
        self.click_top_tab(LABEL)
        self.click_top_tab("Справка")

    def test_load_panel_collects_phase_events_limits_history_and_resets(self) -> None:
        from route_manager.engine_metrics import EngineReading
        from route_manager.runtime import Update

        self.root.geometry("800x590")
        self.app.show_full_tab("flurux")
        panel = self.app.flurux.engine
        self.app.flurux.pages.select(panel)
        self.root.update()
        self.assertTrue(panel.copy.instate(["disabled"]))
        for i in range(36):
            reading = EngineReading("Перекрытие", i % 2 == 0, 1330, 21.1, 16384, i)
            self.app.events.put(Update.performance(reading))
        self.pump(lambda: len(panel.reports) == 32)
        self.root.update()
        ids = panel.table.get_children()
        self.assertEqual(len(ids), 32)
        self.assertEqual(panel.table.item(ids[0], "values")[1], "Пуск")
        self.assertIn("чтений 35", panel.detail.get())
        panel.table.selection_set(ids[0])
        self.pump(lambda: "чтений 4" in panel.detail.get())
        with patch.object(self.app, "_copy") as copy:
            panel.copy.invoke()
            summary = copy.call_args.args[0]
            self.assertEqual(len(summary.splitlines()), 32)
            self.assertIn("16.0 МиБ", summary)
        for widget in panel.winfo_children():
            self.assertLessEqual(widget.winfo_y() + widget.winfo_height(), panel.winfo_height() + 1)
            self.assertLessEqual(widget.winfo_x() + widget.winfo_width(), panel.winfo_width() + 1)
        panel.reset()
        self.root.update()
        self.assertFalse(panel.table.get_children())
        self.assertTrue(panel.copy.instate(["disabled"]))

    def test_method_memory_and_monitor_controls_use_the_active_profile(self) -> None:
        from route_manager.config import Settings
        from route_manager.flurux_memory import SelectionMemory
        from route_manager.flurux_policy import CHOICES, MODE, Policy
        from route_manager.runtime import Session
        from route_manager.simple_mode import PROFILES, SimpleOptions

        app = self.app
        app.show_full_tab("flurux")
        app.flurux.pages.select(2)
        self.root.geometry("800x590")
        remembered = SelectionMemory(app.data, self.fail)
        remembered.save("b" * 64, "split")
        panel = app.flurux
        panel.method.set(CHOICES["auto"])
        app._refresh_controls()
        panel.remember_box.invoke()
        self.assertFalse(panel.policy().remember)
        panel.save()
        self.assertFalse(Policy.read(load_settings(app.settings_path).flurux_options).remember)
        self.assertFalse(panel.forget_button.instate(["disabled"]))
        panel.forget_button.invoke()
        self.assertFalse(remembered.path.exists())
        self.assertTrue(panel.forget_button.instate(["disabled"]))
        app.session = Session(app.data, app.entry, app.events)
        app.pending = app.expected_engines = app.ready_engines = {"zapret"}
        for enabled in (False, True):
            app.running_settings = Settings(
                mode="zapret", flow_profile=MODE, flurux_options=Policy(watch=enabled).encode()
            )
            panel.watch.set(not enabled)
            app._refresh_controls()
            panel.retry_button.invoke()
            self.assertEqual(app.session.check_now.is_set(), enabled)
        app.zapret.notice.set("Сведения о проверке HTTPS. " * 8)
        self.root.update()
        for box, action in (
            (panel.watch_box, panel.retry_button),
            (panel.remember_box, panel.forget_button),
        ):
            self.assertLessEqual(box.winfo_x() + box.winfo_width(), action.winfo_x())
            self.assertGreaterEqual(action.winfo_width(), action.winfo_reqwidth())
        self.assertTrue(SimpleOptions.read("{}").remember)
        app.simple.profile.set(PROFILES[1])
        self.assertTrue(all(box.instate(["disabled"]) for box in app.simple.memory_boxes))
        app.simple.profile.set(PROFILES[0])
        app.simple.memory_boxes[1].invoke()
        self.assertFalse(app.simple.options().policy().remember)

    def test_service_screen_uses_active_settings_and_copies_only_results(self) -> None:
        from route_manager.config import Settings
        from route_manager.flurux_checks import Reading
        from route_manager.flurux_policy import MODE, Policy
        from route_manager.runtime import Session

        self.root.geometry("800x590")
        app = self.app
        app.show_full_tab("flurux")
        self.assertTrue(app.flurux.service_button.instate(["disabled"]))
        app.session = Session(app.data, app.entry, app.events)
        active = Settings(
            mode="both", flow_profile=MODE, flurux_options=Policy(voice=False).encode()
        )
        app.running_settings = active
        app.pending = {"zapret", "tor"}
        app.ready_engines = {"zapret", "tor"}
        app.expected_engines = {"zapret", "tor"}
        app._refresh_controls()
        panel = app.services
        with patch(
            "route_manager.flurux_checks_gui.service_checks",
            return_value=[
                Reading("Сайт · YouTube", "IPv4", "Успешно", "40 мс", "HTTP/2"),
                Reading("HTTP/3 · YouTube", "IPv4", "Не измерено", "—", "Нет HTTP/3"),
            ],
        ) as run:
            app.flurux.service_button.invoke()
            self.root.update()
            self.assertTrue(panel.winfo_ismapped())
            self.assertTrue(panel.server.instate(["disabled"]))
            self.assertFalse(panel.server.winfo_ismapped())
            self.assertFalse(panel.abort.winfo_ismapped())
            for key in ("web", "video", "quic"):
                panel.boxes[key].invoke()
            self.root.update()
            self.assertFalse(panel.links.winfo_ismapped())
            self.assertTrue(panel.go.instate(["disabled"]))
            for key in ("web", "video", "quic"):
                panel.boxes[key].invoke()
            self.root.update()
            self.assertTrue(panel.links.winfo_ismapped())
            run.assert_not_called()
            panel.media.set("https://a.googlevideo.com/1?secret=value")
            panel.go.invoke()
            run.assert_not_called()
            self.assertNotIn("secret", panel.detail.get())
            panel.media.set(panel.media.get() + " https://a.googlevideo.com/2")
            panel.go.invoke()
            self.assertTrue(app.diagnostics.busy)
            self.pump(lambda: not panel.busy)
            run.assert_called_once()
            self.assertIs(run.call_args.args[0], active)
            self.assertEqual(panel.media.get(), "")
            self.assertIn("1 из 1", panel.summary.get())
            self.assertEqual(len(panel.table.get_children()), 2)
            panel.table.selection_set("1")
            self.pump(lambda: panel.detail.get() == "Нет HTTP/3")
            for child in panel.winfo_children():
                self.assertLessEqual(
                    child.winfo_y() + child.winfo_height(), panel.winfo_height() + 1
                )
                self.assertLessEqual(child.winfo_x() + child.winfo_width(), panel.winfo_width() + 1)
            with patch.object(app, "_copy") as copy:
                panel.copy.invoke()
                report = copy.call_args.args[0]
                self.assertIn("Нет HTTP/3", report)
                self.assertNotIn("secret", report)
                self.assertEqual(panel.copy.cget("text"), "Скопировано")
                panel.table.event_generate("<<Copy>>")
                self.assertEqual(copy.call_count, 2)
            with patch.object(app, "_copy", side_effect=tk.TclError("busy")):
                panel.copy.invoke()
                self.assertIn("Буфер обмена недоступен", panel.detail.get())
                self.assertEqual(panel.copy.cget("text"), "Копировать отчёт")
            panel.back()
            self.root.update()
            self.assertEqual(app.help.tabs.select(), str(app.user_tabs["flurux"]))
            self.assertFalse(app.diagnostics.busy)
            self.assertFalse(app.session.stop.is_set())

    def test_comparison_survives_reconnect_and_cancel_but_resets_on_request(self) -> None:
        from route_manager.config import Settings
        from route_manager.flurux_checks import Measurement, Reading
        from route_manager.flurux_policy import MODE
        from route_manager.runtime import Session

        app = self.app
        self.root.geometry("800x590")
        app.show_full_tab("flurux")
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"zapret"}
        app.ready_engines = {"zapret"}
        app.expected_engines = {"zapret"}
        app.running_settings = Settings(mode="zapret", flow_profile=MODE)
        panel = app.services
        a = Reading(
            "Сайт · YouTube",
            "IPv4",
            "Успешно",
            "80 мс",
            "HTTP/2",
            measurement=Measurement(b"target", b"first", ms=80),
        )
        b = Reading(
            "Сайт · YouTube",
            "IPv4",
            "Успешно",
            "45 мс",
            "HTTP/2",
            measurement=Measurement(b"target", b"second", ms=45),
        )
        with patch(
            "route_manager.flurux_checks_gui.service_checks", side_effect=[[a], [a], [b]]
        ) as run:
            panel.open()
            self.assertTrue(panel.pin.instate(["disabled"]))
            panel.family.set("IPv4")
            panel.boxes["quic"].invoke()
            panel.udp.set("stun.example.org:50001")
            panel.media.set("https://a.googlevideo.com/a?t=private https://a.googlevideo.com/b")
            panel.go.invoke()
            self.pump(lambda: not panel.busy)
            panel.family.set("IPv6")
            panel.boxes["quic"].invoke()
            panel.pin.invoke()
            self.root.update()
            self.assertIn("Проверить B", panel.detail.get())
            self.assertEqual(panel.reference, (a,))
            self.assertIsNotNone(panel.reference_options)
            assert panel.reference_options
            self.assertFalse(panel.reference_options.media)
            self.assertFalse(panel.reference_options.udp)
            panel.back()
            app.mode_switch.invoke()
            app.session = Session(app.data, app.entry, app.events)
            app.running_settings = Settings(mode="zapret", flow_profile=MODE)
            app._refresh_controls()
            app.simple.service_button.invoke()
            self.root.update()
            run.assert_called_once()
            self.assertEqual(panel.go.cget("text"), "Проверить B")
            self.assertEqual(panel.family.get(), "IPv4")
            self.assertFalse(panel.flags["quic"].get())
            self.assertEqual(panel.udp.get(), "")
            self.assertEqual(panel.media.get(), "")
            panel.go.invoke()
            run.assert_called_once()
            self.assertIn("STUN", panel.detail.get())
            panel.udp.set("stun.example.org:50001")
            panel.go.invoke()
            panel.abort.invoke()
            self.pump(lambda: not panel.busy)
            self.assertTrue(panel.toggle.instate(["disabled"]))
            self.assertEqual(panel.reference, (a,))
            panel.go.invoke()
            self.pump(lambda: not panel.busy)
            self.assertEqual(panel.differences[0].change, "−35 мс")
            self.assertIn("A 1/1 → B 1/1", panel.summary.get())
            self.assertEqual(len(panel.table["columns"]), 5)
            for button in (panel.pin, panel.toggle, panel.copy):
                self.assertTrue(button.winfo_ismapped())
                self.assertLessEqual(
                    button.winfo_x() + button.winfo_width(), button.master.winfo_width()
                )
            with patch.object(app, "_copy") as copy:
                panel.copy.invoke()
                report = copy.call_args.args[0]
                self.assertIn("−35 мс", report)
                self.assertNotIn("target", report)
                self.assertNotIn("second", report)
            panel.toggle.invoke()
            self.assertFalse(panel.differences)
            self.assertEqual(len(panel.table["columns"]), 4)
            panel.toggle.invoke()
            panel.pin.invoke()
            self.assertFalse(panel.differences)
            self.assertFalse(panel.reference)
            self.assertIsNone(panel.reference_options)
            self.assertTrue(panel.toggle.instate(["disabled"]))
            self.assertEqual(panel.rows, [b])
            self.assertEqual(run.call_count, 3)

    def test_service_screen_cancels_on_method_change_or_navigation(self) -> None:
        from route_manager.config import Settings
        from route_manager.flurux_checks import Checks, Reading
        from route_manager.flurux_policy import MODE
        from route_manager.runtime import Session, Update

        app = self.app
        app.mode_switch.invoke()
        app.session = Session(app.data, app.entry, app.events)
        app.running_settings = Settings(mode="zapret", flow_profile=MODE)
        app.pending = {"zapret"}
        app.expected_engines = {"zapret"}
        panel = app.services
        for back in (False, True):
            started = threading.Event()

            def slow(cfg: Settings, opts: Checks, stop: threading.Event) -> list[Reading]:
                started.set()
                stop.wait(3)
                return [Reading("Устаревший результат", "IPv4", "Успешно", "1 мс", "")]

            app.ready_engines = {"zapret"}
            app._refresh_controls()
            with patch("route_manager.flurux_checks_gui.service_checks", side_effect=slow):
                app.simple.service_button.invoke()
                panel.go.invoke()
                self.pump(started.is_set)
                self.root.update()
                self.assertTrue(panel.progress.winfo_ismapped())
                self.assertTrue(panel.abort.winfo_ismapped())
                self.assertIn("1 из", panel.summary.get())
                self.assertFalse(panel.copy.winfo_ismapped())
                if back:
                    panel.back()
                else:
                    app.events.put(Update("zapret", "status", "Подбор TLS"))
                self.pump(lambda: not panel.busy)
                self.assertTrue(app.diagnostics.cancel.is_set())
                self.assertFalse(app.diagnostics.busy)
                self.assertFalse(panel.rows)
                self.assertFalse(panel.progress.winfo_manager())
                self.assertFalse(app.session.stop.is_set())
                if not back:
                    self.assertTrue(panel.go.instate(["disabled"]))
                    panel.back()
                self.root.update()
                self.assertTrue(app.simple.winfo_ismapped())

    def test_exit_country_selection_persists_and_updates_a_running_session(self) -> None:
        from route_manager.config import MODES
        from route_manager.runtime import Session
        from route_manager.tor_exits import TorExits

        self.app.mode.set(MODES["tor"])
        self.app._mode_changed()

        def select(label: str, action: str) -> None:
            self.app.exit_button.invoke()
            dialog = next(
                w
                for w in self.root.winfo_children()
                if isinstance(w, tk.Toplevel) and "Выходной IP" in w.title()
            )
            frame = dialog.winfo_children()[0]
            box = next(w for w in frame.winfo_children() if isinstance(w, ttk.Combobox))
            self.assertEqual(len(box["values"]), 250)
            for query, match in (("Ислан", "Исландия"), ("uy", "Уругвай")):
                box.set(query)
                box.tk.call(box["postcommand"])
                self.assertEqual(box["values"], (match,))
            box.set(label)
            bar = next(w for w in frame.winfo_children() if isinstance(w, ttk.Frame))
            next(
                w
                for w in [*frame.winfo_children(), *bar.winfo_children()]
                if isinstance(w, ttk.Button) and w["text"] == action
            ).invoke()

        select("Уругвай", "Применить")
        self.assertEqual(load_settings(self.app.settings_path).exit_country, "UY")
        self.app.session = Session(self.app.data, self.app.entry, self.app.events)
        select("Авто · по задержке", "Применить")
        self.app.session.exits = TorExits("")
        self.app.session.exits.current = ExitIP("1.1.1.1", "DE", 70)
        self.app.tor_ready = True
        self.app.pending = {"tor"}
        self.app._refresh_controls()
        select("США", "Другой IP в этой стране")
        self.assertEqual(self.app.session.exits.pending(), "DE")
        self.assertEqual(load_settings(self.app.settings_path).exit_country, "")
        self.assertEqual(self.app.exit_country, "")
        self.assertTrue(self.app.exit_button.instate(["disabled"]))
        self.app.tor_ready = True
        self.app._refresh_controls()
        select("США", "Сменить IP")
        self.assertEqual(self.app.session.exits.pending(), "US")
        self.assertEqual(load_settings(self.app.settings_path).exit_country, "US")
        self.app.pending.clear()

    def test_cascade_rotates_within_verified_country_after_auto(self) -> None:
        from route_manager.proxy_pool import ProxyPool

        panel = self.app.advanced
        p = template("https")
        p.update(exit_group="home", exit_country="")
        panel.edit(p)
        panel.busy = True
        panel.active_profile = p
        pool = ProxyPool([p], p)
        pool.current = ExitIP("8.8.8.8", "US", 58)
        panel.exit_pool = pool
        panel.refresh_exit()
        panel.exit_button.invoke()
        dialog = next(
            w
            for w in self.root.winfo_children()
            if isinstance(w, tk.Toplevel) and "Выходной IP" in w.title()
        )
        children = dialog.winfo_children()[0].winfo_children()
        self.assertTrue(
            any(isinstance(w, ttk.Label) and "США · 8.8.8.8" in w["text"] for w in children)
        )
        next(w for w in children if isinstance(w, ttk.Combobox)).set("Германия")
        next(
            w
            for w in children
            if isinstance(w, ttk.Button) and w["text"] == "Другой IP в этой стране"
        ).invoke()
        self.assertEqual(pool.changes.get_nowait(), "US")
        self.assertEqual(panel.current["exit_country"], "")
        self.assertTrue(panel.exit_button.instate(["disabled"]))
        panel.queue.put(("route-ready", p))
        self.pump(lambda: panel.exit_button.instate(["!disabled"]))

    def test_dns_tab_applies_to_the_selected_tunnel(self) -> None:
        routes = self.app.advanced
        tunnel = template("ss")
        tunnel["system_tun"] = True
        routes.edit(tunnel)
        routes.open_dns(tunneled=True)
        self.root.update()
        editor = routes.dns_panel
        assert editor is not None
        self.assertTrue(editor.tunneled)
        self.assertEqual(self.app.help.tabs.select(), str(routes.dns_page))
        routes.busy = True
        editor.use()
        self.assertIn("Завершите", editor.message.get())
        self.assertFalse(routes.current.get("tunnel_dns"))
        routes.busy = False
        editor.use()
        self.assertEqual(self.app.help.tabs.select(), str(routes.page))
        self.assertEqual(routes.current["id"], tunnel["id"])
        self.assertEqual(routes.current["tunnel_dns"]["address"], "1.1.1.1")

    def test_dns_picker_and_profile_noise(self) -> None:
        self.click_top_tab("База DNS")
        dialog = self.app.advanced.dns_panel
        assert dialog is not None
        self.assertIsNone(self.root.grab_current())
        idx = next(
            i
            for i, (_, item) in enumerate(dialog.rows)
            if item.name == "Quad9" and item.protocol == "https"
        )
        dialog.selected.current(idx)
        dialog.select()
        dialog.fields["name"].set("Рабочий DNS")
        self.click_top_tab("Настройки")
        self.click_top_tab("База DNS")
        self.assertIs(self.app.advanced.dns_panel, dialog)
        self.assertEqual(dialog.fields["name"].get(), "Рабочий DNS")
        dialog.save(copy=True)
        self.assertIn("сохранена", dialog.message.get())
        dialog.use()
        self.assertEqual(self.app.help.tabs.select(), str(self.app.advanced.page))
        self.app.advanced.save()
        self.assertEqual(load_profiles(self.app.advanced.path)[0]["resolver"]["address"], "9.9.9.9")
        self.app.advanced.edit_noise()
        win = next(
            w
            for w in self.root.winfo_children()
            if isinstance(w, tk.Toplevel) and "Настройки шума" in w.title()
        )
        frame = win.winfo_children()[0]
        toggle = next(w for w in frame.winfo_children() if isinstance(w, ttk.Checkbutton))
        toggle.invoke()
        fields = [
            w
            for w in frame.winfo_children()
            if isinstance(w, ttk.Entry) and not isinstance(w, ttk.Combobox)
        ]
        fields[0].insert(0, "https://example.org/padding")
        actions = next(w for w in frame.winfo_children() if isinstance(w, ttk.Frame))
        next(
            w
            for w in actions.winfo_children()
            if isinstance(w, ttk.Button) and w["text"] == "Применить"
        ).invoke()
        self.app.advanced.save()
        noise = load_profiles(self.app.advanced.path)[0]["noise"]
        self.assertEqual((noise["path"], noise["url"]), ("system", "https://example.org/padding"))

    def test_window_controls_preserve_placement_and_keyboard_access(self) -> None:
        chrome = self.app.chrome
        self.assertTrue(chrome.hwnd)
        minimize, maximize, _ = chrome.controls
        initial = self.root.geometry()
        maximize.focus_force()
        self.root.update()
        self.assertEqual(chrome.tip.get(), "Развернуть")
        maximize.event_generate("<KeyPress-space>")
        maximize.event_generate("<KeyRelease-space>")
        self.pump(lambda: self.root.state() == "zoomed")
        self.assertEqual(chrome.names()[1], "Восстановить размер")
        maximize.invoke()
        self.pump(lambda: self.root.state() == "normal")
        self.pump(lambda: self.root.geometry() == initial)
        minimize.invoke()
        self.pump(lambda: self.root.state() == "iconic")
        self.root.deiconify()
        self.pump(lambda: self.root.state() == "normal")
        self.click_top_tab("Каскады")
        self.click_top_tab("Подключение")

    def test_rectangular_window_has_no_caption_or_clipping_and_keeps_resize_targets(self) -> None:
        """Check native styling, client bounds and resize hits after a placement change."""
        u, g = ct.windll.user32, ct.windll.gdi32
        g.CreateRectRgn.restype = wt.HRGN
        region = wt.HRGN(g.CreateRectRgn(0, 0, 1, 1))
        self.assertTrue(region)
        self.addCleanup(g.DeleteObject, region)
        hwnd = wt.HWND(self.app.chrome.hwnd)
        self.assertIsInstance(self.app.chrome.shell, ttk.Frame)
        self.assertEqual(int(self.app.chrome.shell.cget("borderwidth")), 0)
        # Simulate Tk requesting the caption again during a window style change.
        u.SetWindowLongW(hwnd, -16, u.GetWindowLongW(hwnd, -16) | 0x00C00000)
        self.assertEqual(u.GetWindowLongW(hwnd, -16) & 0x00C00000, 0)
        self.root.state("zoomed")
        self.root.update()
        self.root.state("normal")
        for size in ("840x600", "1024x700"):
            self.root.geometry(size)
            self.root.update()
            self.assertEqual(u.GetWindowRgn(hwnd, region), 0)  # No custom clipping region.
            self.assertEqual(u.GetWindowLongW(hwnd, -16) & 0x00C00000, 0)
            limits = (wt.POINT * 5)()
            u.SendMessageW(hwnd, 0x24, 0, ct.byref(limits))
            self.assertEqual((limits[3].x, limits[3].y), self.root.minsize())
            outer, client = wt.RECT(), wt.RECT()
            self.assertTrue(u.GetWindowRect(hwnd, ct.byref(outer)))
            self.assertTrue(u.GetClientRect(hwnd, ct.byref(client)))
            width, height = outer.right - outer.left, outer.bottom - outer.top
            self.assertEqual((width, height), (client.right, client.bottom))
            for x, y, hit in (
                (1, height // 2, 10),
                (width - 2, height // 2, 11),
                (width // 2, 1, 12),
                (width // 2, height - 2, 15),
                (10, 10, 13),
                (width - 11, 10, 14),
                (10, height - 11, 16),
                (width - 11, height - 11, 17),
            ):
                point = ((outer.left + x) & 0xFFFF) | (((outer.top + y) & 0xFFFF) << 16)
                self.assertEqual(u.SendMessageW(hwnd, 0x84, 0, point), hit)

    def test_switch_away_from_cascades_using_pointer(self) -> None:
        for scale in (1.333, 1.667, 2.0):
            self.root.tk.call("tk", "scaling", scale)
            self.root.update()
            for title in ("Подключение", "Настройки", "Mesh", "Журнал", "Справка"):
                self.click_top_tab("Каскады")
                self.app.advanced.editor.select(1)
                self.root.update()
                self.click_top_tab(title)

        tabs = self.app.help.tabs
        self.click_top_tab("Каскады")
        tabs.focus_force()
        self.root.update()
        tabs.event_generate("<Control-Tab>")
        self.root.update()
        self.assertEqual(tabs.tab(tabs.select(), "text"), "Mesh")

    def test_admin_can_switch_tabs_while_vpn_panel_stays_available(self) -> None:
        self.cleanup_window()
        self.root = tk.Tk()
        (self.temp / "Program Files" / "FLURUX").mkdir(parents=True)
        from route_manager.private_files import private_directory

        def user_directory(path: Path, *, admin: bool = False) -> Path:
            return private_directory(path)

        with (
            patch("route_manager.gui.program_files", return_value=self.temp / "Program Files"),
            patch("route_manager.gui.protected_path"),
            patch("route_manager.gui.private_directory", side_effect=user_directory),
            patch("route_manager.advanced_gui.private_directory", side_effect=user_directory),
        ):
            self.app = App(self.root, self.temp / "legacy", PROJECT / "run.pyw", admin=True)
        self.root.update()
        for title in ("Подключение", "Настройки", "Mesh", "Журнал", "Справка"):
            self.click_top_tab("Каскады")
            self.click_top_tab(title)
        self.click_top_tab("Mesh")
        page = self.app.user_tabs["mesh"]
        button = next(
            w for w in page.winfo_children() if isinstance(w, ttk.Button) and w.winfo_ismapped()
        )
        self.assertFalse(self.app.advanced.peers.winfo_ismapped())
        with (
            patch.object(Path, "is_file", return_value=True),
            patch("route_manager.gui.subprocess.Popen") as start,
        ):
            button.invoke()
            exe = self.app.entry.parent / "FLURUX.exe"
            start.assert_called_once_with([str(exe), "/ordinary", "mesh"], cwd=exe.parent)

    def test_bevel_gaps_and_controls_clear_the_contour(self) -> None:
        def walk(widget: tk.Misc) -> list[tk.Misc]:
            return [widget, *(child for part in widget.winfo_children() for child in walk(part))]

        self.app.show_zapret()
        self.app.zapret.pages.select(self.app.zapret.route)
        for size in ("800x590", "1080x690"):
            self.root.geometry(size)
            self.root.update()
            for frame in walk(self.root):
                if not isinstance(frame, NeonFrame) or not frame.winfo_ismapped():
                    continue
                sides = [
                    frame.coords(i) for i in frame.find_withtag("trace") if frame.type(i) == "line"
                ][-4:]
                self.assertEqual(len(sides), 4)
                for index, side in enumerate(sides):
                    following = sides[(index + 1) % 4]
                    a, b, c, d = side[4:6], side[6:8], following[0:2], following[2:4]
                    first = [b[i] - a[i] for i in range(2)]
                    self.assertEqual(first, [c[i] - b[i] for i in range(2)])
                    self.assertEqual(first, [d[i] - c[i] for i in range(2)])
                    self.assertEqual(abs(first[0]), abs(first[1]))
                    self.assertGreater(abs(first[0]), 0)
                inset = frame.body.winfo_x()
                self.assertGreaterEqual(2 * (inset - 2), frame.cut + 2)
                self.assertEqual(frame.body.winfo_y(), inset)
                self.assertEqual(frame.winfo_width() - frame.body.winfo_width(), 2 * inset)
            for widget in walk(self.app.zapret.route):
                if isinstance(widget, ttk.Button) and widget.winfo_ismapped():
                    self.assertGreaterEqual(
                        widget.winfo_width(), widget.winfo_reqwidth(), widget.cget("text")
                    )
        field = self.app.zapret.domains
        field.focus_force()
        self.root.update()
        field.event_generate("<Tab>")
        self.root.update()
        self.assertIsNot(self.root.focus_get(), field)
        self.root.focus_get().event_generate("<Shift-Tab>")
        self.root.update()
        self.assertIs(self.root.focus_get(), field)

    def test_profile_tabs_fit_and_fields_are_reachable(self) -> None:
        panel = self.app.advanced
        tabs = self.app.help.tabs
        help_button = next(
            w
            for w in panel.footer.winfo_children()
            if isinstance(w, ttk.Button) and w.cget("text") == "Справка · F1"
        )
        for size in ("800x590", "900x620"):
            self.root.geometry(size)
            for kind in STRATEGIES:
                with self.subTest(size=size, kind=kind):
                    tabs.select(panel.page)
                    panel.edit(template(kind))
                    for page in panel.editor.winfo_children():
                        self.assertIsInstance(page, FormView)
                        panel.editor.select(page)
                        self.root.update()
                        for w in (
                            *panel.action_buttons,
                            panel.stop_button,
                            panel.status_label,
                            panel.exit_button,
                            help_button,
                        ):
                            self.assertTrue(w.winfo_ismapped())
                            self.assertLessEqual(
                                w.winfo_rootx() + w.winfo_width(),
                                panel.page.winfo_rootx() + panel.page.winfo_width(),
                            )
                            self.assertLessEqual(
                                w.winfo_rooty() + w.winfo_height(),
                                panel.page.winfo_rooty() + panel.page.winfo_height(),
                            )
                        for field in page.body.winfo_children():
                            if isinstance(field, (ttk.Entry, ttk.Checkbutton, ttk.Button)):
                                self.assertLessEqual(
                                    field.winfo_rootx() + field.winfo_width(),
                                    page.canvas.winfo_rootx() + page.canvas.winfo_width() + 1,
                                    str(field),
                                )
                                field.event_generate("<FocusIn>")
                                self.root.update_idletasks()
                                self.assertGreaterEqual(
                                    field.winfo_rooty(), page.canvas.winfo_rooty() - 1
                                )
                                self.assertLessEqual(
                                    field.winfo_rooty() + field.winfo_height(),
                                    page.canvas.winfo_rooty() + page.canvas.winfo_height() + 1,
                                )
                    help_button.invoke()
                    self.assertEqual(self.app.help.active.key, kind)

    def test_select_edit_save_and_discard(self) -> None:
        p = self.app.advanced
        p.kind.current(p.modes.index("ovpn_http"))
        p.kind.event_generate("<<ComboboxSelected>>")
        self.assertEqual(p.current["kind"], "ovpn_http")
        for _, key, var in p.bindings:
            if key == "type":
                var.set("https")
            if key == "name":
                var.set("Проверка профиля")
        self.assertIn("https", p.editor.tab(1, "text"))
        with patch("route_manager.advanced_gui.messagebox.askyesno", return_value=False) as ask:
            p.kind.current(p.modes.index("ssh"))
            p.kind.event_generate("<<ComboboxSelected>>")
        ask.assert_called_once()
        self.assertEqual(p.collect()["name"], "Проверка профиля")
        self.assertEqual(p.modes[p.kind.current()], "ovpn_http")
        p.action_buttons[0].invoke()
        self.assertEqual(load_profiles(p.path)[0]["name"], "Проверка профиля")
        p.new_button.invoke()
        self.assertEqual(p.pick.get(), "")
        p.action_buttons[2].invoke()
        self.assertFalse(p.busy)
        self.assertEqual(len(load_profiles(p.path)), 1)
        p.pick.current(0)
        p.pick.event_generate("<<ComboboxSelected>>")
        self.assertEqual(p.collect()["name"], "Проверка профиля")

    def test_settings_and_port_validation(self) -> None:
        app = self.app
        app.port.set("1")
        with (
            patch("route_manager.gui.messagebox.showerror") as error,
            patch.object(app, "_get_tor") as download,
        ):
            app.start_button.invoke()
            app.save()
            self.assertEqual(error.call_count, 2)
            download.assert_not_called()
        self.assertFalse(app.settings_path.exists())
        app.port.set("19052")
        for key, value in (("webtunnel", "мост 1"), ("obfs4", "мост 2")):
            app.transport.set(TRANSPORTS[key])
            app._transport_changed()
            app.bridges.insert("end", value)
        app.save()
        saved = load_settings(app.settings_path)
        self.assertEqual(
            (saved.webtunnel_bridges, saved.obfs4_bridges, saved.socks_port),
            ("мост 1", "мост 2", "19052"),
        )
        self.assertIn("Сохранено", app.settings_feedback.get())

    def test_late_download_events_after_stop(self) -> None:
        app = self.app
        late_progress, release = threading.Event(), threading.Event()

        def download(data: Path, stop: threading.Event, progress: Callable[[int], None]) -> Path:
            stop.wait(3)
            progress(99)
            late_progress.set()
            release.wait(3)
            return data / "tor.exe"

        with (
            patch("route_manager.gui.messagebox.askokcancel", return_value=True),
            patch("route_manager.gui.install_bundle", side_effect=download) as install,
        ):
            app.start_button.invoke()
            app.stop_button.invoke()
            self.assertTrue(app.stop_button.instate(["disabled"]))
            self.assertTrue(app.start_button.instate(["disabled"]))
            self.pump(lambda: late_progress.is_set() and app.events.empty())
            self.assertIn("Отмена", app.status["tor"].cget("text"))
            release.set()
            self.pump(lambda: not app.downloading)
            install.assert_called_once()
        self.assertEqual(app.tor.get(), "")
        self.assertEqual(app.status["tor"].cget("text"), "Остановлен")
        self.assertFalse(app.start_button.instate(["disabled"]))

    def test_close_while_downloading_does_not_start_tor(self) -> None:
        app = self.app

        def download(data: Path, stop: threading.Event, progress: Callable[[int], None]) -> Path:
            if not stop.wait(3):
                raise TimeoutError("No cancellation request")
            return data / "tor.exe"

        with (
            patch("route_manager.gui.messagebox.askokcancel", return_value=True),
            patch("route_manager.gui.install_bundle", side_effect=download),
            patch("route_manager.gui.Session") as session,
        ):
            app.start_button.invoke()
            self.assertTrue(app.downloading)
            self.root.tk.call(self.root.protocol("WM_DELETE_WINDOW"))
            self.pump(lambda: not app.downloading)
            session.assert_not_called()
        with self.assertRaises(tk.TclError):
            self.root.winfo_exists()

    def test_close_cancels_live_http_probe(self) -> None:
        app = self.app
        with socket.socket() as server:
            server.bind(("127.0.0.1", 0))
            server.listen()
            server.settimeout(3)
            app.target.set(f"http://127.0.0.1:{server.getsockname()[1]}/")
            app.direct_check.invoke()
            with server.accept()[0] as peer:
                peer.settimeout(4)
                self.assertIn(b"GET /", peer.recv(4096))
                self.assertTrue(app.direct_check.instate(["disabled"]))
                app.chrome.controls[2].invoke()
                self.assertTrue(app.closing)
                self.pump(lambda: not app.check_running)
                try:
                    self.assertEqual(peer.recv(1024), b"")
                except ConnectionResetError:
                    pass  # Windows may send RST when the outstanding request is cancelled.
        with self.assertRaises(tk.TclError):
            self.root.winfo_exists()

    def test_mesh_actions_follow_selected_peer(self) -> None:
        p = self.app.advanced
        peers = [
            dict(ip="100.64.0.1", name="one", online=True, exit=False, selected=False),
            dict(ip="100.64.0.2", name="two", online=True, exit=True, selected=False),
        ]
        refresh, ping, select, _ = p.mesh_buttons
        self.assertTrue(ping.instate(["disabled"]))
        with (
            patch("route_manager.advanced_gui.mesh_peers", return_value=peers),
            patch("route_manager.advanced_gui.mesh_select") as choose,
        ):
            refresh.invoke()
            self.pump(lambda: not p.mesh_busy)
            p.peers.selection_set(peers[0]["ip"])
            self.root.update()
            self.assertFalse(ping.instate(["disabled"]))
            self.assertTrue(select.instate(["disabled"]))
            p.peers.selection_set(peers[1]["ip"])
            self.root.update()
            self.assertFalse(select.instate(["disabled"]))
            select.invoke()
            self.assertTrue(refresh.instate(["disabled"]))
            self.pump(lambda: not p.mesh_busy)
            choose.assert_called_once_with(peers[1]["ip"], "")
            self.assertEqual(p.selected(), peers[1]["ip"])
            self.assertIn("выбран", p.mesh_status.get())
