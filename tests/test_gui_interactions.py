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
from unittest.mock import Mock, patch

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

    def test_video_preserves_the_route_until_explicit_consent(self) -> None:
        """Protect a borrowed viewer even on an account with restricted rights."""
        from dataclasses import replace

        from route_manager.runtime import Session
        from route_manager.tor_exits import TorExits

        self.app.session = Session(self.app.data, self.app.entry, self.app.events)
        exits = TorExits("")
        self.app.session.exits = exits
        self.app.tor_ready = True
        with (
            patch.object(self.app.backup, "watching", return_value=True),
            patch("route_manager.gui.messagebox.askyesno", side_effect=[False, True]) as confirm,
        ):
            with self.assertRaisesRegex(ValueError, "Просмотр защищён"):
                self.app.apply_exit("US", True)
            self.assertIsNone(exits.pending())
            confirm.assert_not_called()
            self.app.video = replace(self.app.video, allow_change=True)
            self.app.apply_exit("US", True)
            self.assertIsNone(exits.pending())
            self.assertEqual(self.app.exit_country, "")
            self.app.apply_exit("DE", True)
            self.assertEqual(exits.pending(), "DE")

    def test_route_comparison_and_zip_freeze_one_attempt(self) -> None:
        """Keep the chosen attempt pinned during a background update."""
        import zipfile

        from route_manager.component_status import Stage
        from route_manager.incident_gui import ReportPreview
        from route_manager.route_trace import Attempt

        history = self.app.incidents
        with Attempt(history, "tor", "temporary", transport="snowflake", timeout=65).watch():
            pass
        test = Attempt(history, "tor", "live", transport="direct", timeout=90)
        with self.assertRaises(TimeoutError), test.watch():
            test.update(Stage.BOOTSTRAP, bootstrap=10)
            raise TimeoutError("secret")
        item = history.items()[0]
        self.app.show_incidents(item.operation)
        dialog = self.app.incident_dialog
        self.root.update()
        dialog.compare.invoke()
        comparison = next(
            child for child in dialog.winfo_children() if isinstance(child, ReportPreview)
        )
        self.assertIn("Snowflake", comparison.body.get("1.0", "end"))
        comparison.destroy()
        dialog.bundle.invoke()
        report = next(
            child for child in dialog.winfo_children() if isinstance(child, ReportPreview)
        )
        self.root.update()
        self.assertEqual(report.body.get("1.0", "end-1c").encode(), report.files["summary.txt"])
        report.options["environment.json"].set(False)
        report.rebuild()
        with Attempt(history, "vpn", "live").watch():
            pass
        dialog._sync()
        self.assertEqual(report.item, item)
        target = self.temp / "Проверка.zip"
        with patch(
            "route_manager.incident_gui.filedialog.asksaveasfilename", return_value=str(target)
        ):
            report.save.invoke()
        with zipfile.ZipFile(target) as archive:
            self.assertNotIn("environment.json", archive.namelist())
            self.assertEqual(
                {name: archive.read(name) for name in archive.namelist()}, report.files
            )
        self.assertTrue(history.flush(5))

    def test_component_report_in_both_modes(self) -> None:
        from route_manager import zapret_bundle
        from route_manager.event_checks import Evidence

        app = self.app
        app.dumb_mode.set(True)
        app.toggle_mode()
        app.simple._switch("zapret")
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=False),
            patch(
                "route_manager.zapret_gui.feed.download", return_value=self.temp / "do-not-log.zip"
            ),
            patch.object(zapret_bundle, "installed_desktop", return_value=self.temp),
            patch.object(zapret_bundle, "protected_path"),
            patch.object(zapret_bundle, "elevated_process", side_effect=ct.WinError(740)),
            patch.object(
                zapret_bundle,
                "install",
                side_effect=lambda *args, **kw: zapret_bundle._maintenance("chat-" + "a" * 32),
            ),
            patch("route_manager.zapret_gui.bundle.verify_installed") as verify,
        ):
            app.simple.action.invoke()
            self.pump(lambda: not app.zapret.busy)
            verify.assert_not_called()
        self.assertTrue(app.incidents.flush(5))
        item = app.incidents.items()[0]
        self.assertTrue(item.simple)
        self.assertIn(item.operation[:8].upper(), app.simple.message.get())
        self.assertTrue(app.simple.why.winfo_manager())
        app.simple.why.invoke()
        self.root.update()
        dialog = app.incident_dialog
        self.assertIsNotNone(dialog)
        self.assertIn("740", dialog.report)
        self.assertIn("Запуск помощника", dialog.report)
        self.assertIn("Последний успешный шаг · Проверка пути к помощнику", dialog.report)
        self.assertTrue(dialog.helper.winfo_manager())
        with (
            patch("route_manager.incident_gui.installed_desktop", return_value=self.temp),
            patch("route_manager.incident_gui.protected_path", side_effect=ValueError),
            patch("route_manager.incident_gui.os.startfile") as explore,
            patch("route_manager.incident_gui.messagebox.showerror") as error,
        ):
            dialog.helper.invoke()
            error.assert_called_once()
            explore.assert_not_called()
        self.assertNotIn("do-not-log", dialog.report)
        self.assertEqual(dialog.report, dialog.body.get("1.0", "end-1c"))
        with (
            patch(
                "route_manager.incident_history.collect",
                return_value=(
                    Evidence("integrity", "ok", (3076,)),
                    Evidence("applocker", "denied"),
                ),
            ) as collect,
            patch("route_manager.incident_history.RETRY_SECONDS", 0),
        ):
            dialog.extended.invoke()
            self.pump(lambda: "3076" in dialog.report)
            self.assertIn("740", dialog.report)
            self.assertIn("нет прав", dialog.report)
            self.assertIn("аудит", dialog.report)
            self.assertTrue(app.incidents.remaining())
            dialog.extended.invoke()
            self.assertEqual(app.incidents.remaining(), 0)
            collect.assert_called_once()
        item = app.incidents.items()[0]
        with patch.object(app, "_copy") as copy:
            dialog.copy.invoke()
            copy.assert_called_once_with(dialog.report)
        dialog.timeline.set(False)
        dialog._preview()
        target = self.temp / "diagnostics.txt"
        with patch(
            "route_manager.incident_gui.filedialog.asksaveasfilename", return_value=str(target)
        ):
            dialog.save.invoke()
        self.assertNotIn("Ход операции", dialog.report)
        self.assertEqual(target.read_text(encoding="utf-8"), dialog.report)
        dialog.toggle.invoke()
        self.assertEqual(load_settings(app.settings_path).diagnostic_history, "off")
        self.assertEqual(app._settings_snapshot().diagnostic_history, "off")
        dialog.destroy()
        app.dumb_mode.set(False)
        app.toggle_mode()
        self.root.update()
        self.click_top_tab("Журнал")
        app.show_incidents()
        app.show_incidents()
        self.assertEqual(app.incident_dialog.report, item.summary())
        with patch("route_manager.incident_gui.messagebox.askyesno", return_value=True):
            app.incident_dialog.clear.invoke()
        self.assertTrue(app.incidents.flush(5))
        self.pump(lambda: not app.incident_dialog.report)
        self.assertTrue(target.exists())
        self.assertTrue(app.settings_path.exists())
        self.root.after_cancel(app.incident_dialog._timer)
        app.incident_dialog.destroy()
        self.assertFalse(app.incident_dialog.winfo_exists())
        # Also cover closing the main window while a report is still open.
        app.show_incidents()

    def test_youtube_backup_link_and_opening_survive_both_modes(self) -> None:
        from route_manager.browser_bridge import OPENINGS
        from route_manager.youtube_backup import MODES

        app = self.app
        panel = app.backup
        self.root.geometry("800x590")
        panel.open()
        self.root.update()
        panel.mode_box.set(MODES["confirm"])
        panel.opening_box.set(OPENINGS["profile"])
        panel.opening_box.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertTrue(panel.extension_info.winfo_ismapped())
        self.assertFalse(panel.edge_info.winfo_ismapped())
        self.assertTrue(panel.launch.instate(["disabled"]))
        self.assertLessEqual(panel.winfo_reqheight(), panel.winfo_height())
        panel.code.insert(0, "unknown")
        panel.bind_profile.invoke()
        self.assertFalse(panel.pair)
        code = "FLX1-" + "a4" * 32
        panel.code.insert(0, code)
        panel.bind_profile.invoke()
        self.assertTrue(panel.launch.instate(["!disabled"]))
        self.assertFalse(panel.code.get())
        panel.back()
        app.dumb_mode.set(True)
        app.toggle_mode()
        panel.open()
        self.root.update()
        saved = load_settings(app.settings_path)
        self.assertEqual(saved.youtube_opening, "profile")
        self.assertEqual(saved.youtube_pair, code)
        self.assertNotIn(code, repr(saved))
        self.assertNotIn(code, app.settings_path.read_text(encoding="utf-8"))
        self.assertEqual(app._settings_snapshot().youtube_pair, code)
        self.assertEqual(panel.opening_box.get(), OPENINGS["profile"])
        panel.unlink.invoke()
        self.assertFalse(load_settings(app.settings_path).youtube_pair)
        self.assertTrue(panel.launch.instate(["disabled"]))

    def test_youtube_backup_player_settings_and_report_fit_compact_window(self) -> None:
        from route_manager.browser_bridge import OPENINGS
        from route_manager.playback import QUALITY, Playback

        app = self.app
        panel = app.backup
        self.root.geometry("800x590")
        panel.open()
        self.root.update()
        panel.opening_box.set(OPENINGS["profile"])
        panel.opening_box.event_generate("<<ComboboxSelected>>")
        panel.player_button.invoke()
        self.root.update()
        self.assertTrue(panel.quality_box.winfo_ismapped())
        self.assertTrue(panel.video_toggle.winfo_ismapped())
        panel.video_toggle.invoke()
        self.assertEqual(load_settings(app.settings_path).youtube_feedback, "off")
        self.assertEqual(app._settings_snapshot().youtube_feedback, "off")
        panel.video_toggle.invoke()
        self.assertEqual(load_settings(app.settings_path).youtube_feedback, "on")
        self.assertEqual(panel.quality_box.get(), QUALITY["0"])
        panel.quality_box.set(QUALITY["2160"])
        panel.quality_box.event_generate("<<ComboboxSelected>>")
        self.assertEqual(load_settings(app.settings_path).youtube_quality, "2160")
        self.assertEqual(app._settings_snapshot().youtube_quality, "2160")
        panel.measurement = Playback.parse("1080:1920:810:1:2100:1:700:5:730:request:720,1080,2160")
        panel._render_player()
        self.root.update()
        self.assertIn("Качество снизилось", panel.readings[0].cget("text"))
        self.assertIn("2160p", panel.readings[1].cget("text"))
        self.assertLessEqual(panel.winfo_reqheight(), panel.winfo_height())
        self.assertLessEqual(panel.winfo_reqwidth(), panel.winfo_width())
        panel.player_button.invoke()
        self.root.update()
        self.assertTrue(panel.extension_info.winfo_ismapped())
        self.assertFalse(panel.player.winfo_ismapped())

    def test_youtube_backup_player_yields_to_confirmed_recovery(self) -> None:
        from route_manager.browser_bridge import OPENINGS
        from route_manager.playback import QUALITY
        from route_manager.youtube_backup import MODES, BackupRun

        panel = self.app.backup
        panel.open()
        panel.mode_box.set(MODES["confirm"])
        panel.opening_box.set(OPENINGS["profile"])
        panel.opening_box.event_generate("<<ComboboxSelected>>")
        self.assertTrue(panel.observe_button.instate(["disabled"]))
        panel.code.insert(0, "FLX1-" + "11" * 32)
        panel.bind_profile.invoke()
        panel.player_button.invoke()
        self.assertTrue(panel.observe_button.instate(["!disabled"]))

        def observe(run: BackupRun) -> None:
            run.stop.wait(4)

        with (
            patch.object(BackupRun, "_observe_player", observe),
            patch.object(BackupRun, "_regular") as start,
            patch.object(panel, "_outage", return_value=None) as outage,
        ):
            panel.observe_button.invoke()
            run = panel.run
            assert run
            self.assertTrue(run.player_only)
            self.assertEqual(panel.disconnect.cget("text"), "Остановить замер")
            self.assertTrue(panel.launch.instate(["disabled"]))
            panel.quality_box.set(QUALITY["1080"])
            panel.quality_box.event_generate("<<ComboboxSelected>>")
            self.assertEqual(run.quality, 1080)
            token = Mock()
            outage.return_value = token
            panel.poll()
            self.assertTrue(run.stop.is_set())
            run.thread.join(2)
            panel.poll()
            panel.poll()
            self.assertIsNone(panel.run)
            self.assertIs(panel.prompt, token)
            start.assert_not_called()
            panel.reject.invoke()
            panel.poll()
            self.assertIsNone(panel.prompt)
            start.assert_not_called()

    def test_youtube_backup_choices_are_independent_of_all_restart_modes(self) -> None:
        from route_manager.recovery import MODES as restart_modes
        from route_manager.runtime import Session
        from route_manager.youtube_backup import MODES as backup_modes

        app = self.app
        panel = app.backup
        self.root.geometry("800x590")
        panel.open()
        self.root.update()
        self.assertEqual(panel.mode, "off")
        self.assertTrue(panel.launch.instate(["disabled"]))
        self.assertTrue(panel.launch.winfo_ismapped())
        self.assertLessEqual(panel.winfo_reqheight(), panel.winfo_height())
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"zapret"}
        app.ready_engines = {"zapret"}
        control = app.session.recovery
        for recovery in restart_modes:
            app.recovery_mode.set(restart_modes[recovery])
            for mode, title in backup_modes.items():
                with (
                    self.subTest(recovery=recovery, backup=mode),
                    patch("route_manager.youtube_backup.BackupRun._run") as launch,
                ):
                    panel.mode_box.set(title)
                    panel.mode_box.event_generate("<<ComboboxSelected>>")
                    self.assertEqual(load_settings(app.settings_path).youtube_backup, mode)
                    self.assertEqual(app._settings_snapshot().youtube_backup, mode)
                    token = Mock()
                    control.youtube_failed(token)
                    panel.poll()
                    self.assertEqual(bool(panel.bar.winfo_manager()), mode == "confirm")
                    if mode == "confirm":
                        launch.assert_not_called()
                        self.assertIn("Встроенный Tor", panel.question.cget("text"))
                        panel.accept.invoke()
                    if mode != "off":
                        self.assertIsNotNone(panel.run)
                        self.assertIs(panel.run.recheck, token)
                        panel.run.thread.join(2)
                    panel.poll()
                    panel.poll()
                    self.assertIsNone(panel.run)
                    self.assertEqual(launch.call_count, int(mode != "off"))
                    token.assert_not_called()
                    self.assertFalse(app.session.stop.is_set())
                    self.assertIsNone(control.pending)
                    control.youtube_recovered()
                    panel.poll()
        panel.back()
        self.assertTrue(app.help.tabs.winfo_manager())
        app.dumb_mode.set(True)
        app.toggle_mode()
        panel.open()
        self.root.update()
        self.assertEqual(panel.mode_box.get(), backup_modes["auto"])
        panel.back()
        self.assertTrue(app.simple.winfo_manager())

    def test_youtube_backup_expires_declines_and_revalidates_the_selected_id(self) -> None:
        from route_manager.profiles import save_profiles
        from route_manager.runtime import Session
        from route_manager.youtube_backup import MODES

        app = self.app
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"zapret"}
        app.ready_engines = {"zapret"}
        control = app.session.recovery
        panel = app.backup
        profile = template("ssh_single")
        profile["name"] = "Мой каскад"
        profile["nodes"][0]["host"] = "server.example"
        save_profiles(app.advanced.path, [profile, template("dns_catalog")])
        panel.open()
        self.root.update()
        self.assertEqual(tuple(panel.routes), ("tor", profile["id"]))
        panel.mode_box.set(MODES["confirm"])
        panel.route_box.current(1)
        panel.route_box.event_generate("<<ComboboxSelected>>")
        self.assertEqual(load_settings(app.settings_path).youtube_route, profile["id"])
        with patch("route_manager.youtube_backup_gui.BackupRun") as worker:
            for action in ("decline", "expire", "recover", "changed", "removed"):
                save_profiles(app.advanced.path, [profile])
                token = Mock()
                control.youtube_failed(token)
                panel.poll()
                self.assertIs(panel.prompt, token)
                self.assertIn(profile["name"], panel.question.cget("text"))
                if action == "decline":
                    panel.reject.invoke()
                elif action == "expire":
                    panel.deadline = 0
                elif action == "recover":
                    control.youtube_recovered()
                elif action == "changed":
                    save_profiles(app.advanced.path, [{**profile, "local_port": 4567}])
                else:
                    save_profiles(app.advanced.path, [])
                panel.accept.invoke()
                panel.poll()
                self.assertIsNone(panel.prompt)
                worker.assert_not_called()
                token.assert_not_called()
                control.youtube_recovered()
                panel.poll()
        panel.back()
        panel.open()
        self.assertIn("недоступен", panel.route_box.get())
        self.assertEqual(panel.route, profile["id"])
        panel.route_box.current(0)
        panel.route_box.event_generate("<<ComboboxSelected>>")
        app.pending.clear()
        app.session.zapret_finished.set()
        control.youtube_failed(Mock())
        panel.poll()
        self.assertIsNone(panel.prompt)
        control.youtube_recovered()
        failed_start = Mock()
        control.youtube_failed(failed_start, failed_start=True)
        panel.poll()
        self.assertIs(panel.prompt, failed_start)
        app.session.stop.set()
        panel.poll()
        self.assertIsNone(panel.prompt)

    def test_youtube_backup_waits_for_main_tor_and_never_replaces_it(self) -> None:
        from route_manager.runtime import Session

        app = self.app
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"zapret", "tor"}
        app.ready_engines = {"zapret"}
        app.tor_port = 19051
        panel = app.backup
        panel.mode = "confirm"
        control = app.session.recovery
        with patch("route_manager.youtube_backup.BackupRun._run") as worker:
            for action in ("recovered", "lost", "timeout", "ready"):
                app.pending.add("tor")
                token = Mock()
                control.youtube_failed(token)
                panel.poll()
                panel.accept.invoke()
                panel.poll()
                self.assertIs(panel.waiting, token)
                worker.assert_not_called()
                if action == "recovered":
                    control.youtube_recovered()
                elif action == "lost":
                    app.pending.remove("tor")
                elif action == "timeout":
                    panel.wait_until = 0
                else:
                    app.tor_ready = True
                panel.poll()
                self.assertIsNone(panel.waiting)
                if action == "ready":
                    if panel.run:
                        self.assertIs(panel.run.borrowed.owner, app.session)
                        self.assertEqual(panel.run.borrowed.local, app.tor_port)
                        panel.run.thread.join(2)
                    worker.assert_called_once()
                else:
                    worker.assert_not_called()
                self.assertIsNone(panel.prompt)
                self.assertFalse(app.session.stop.is_set())
                control.youtube_recovered()
                panel.poll()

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
        self.assertEqual(saved.flow_profile, MODE, self.app.zapret.notice.get())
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

    def test_manual_youtube_method_is_separate_and_survives_automatic_mode(self) -> None:
        from route_manager.flurux_policy import CHOICES, Policy

        app = self.app
        app.show_full_tab("flurux")
        self.root.geometry("800x590")
        panel = app.flurux
        panel.method.set(CHOICES["disorder"])
        panel.youtube.set(True)
        panel.discord.set(True)
        panel.youtube_method.set(CHOICES["split"])
        self.root.update()
        self.assertTrue(panel.youtube_method_box.winfo_ismapped())
        self.assertFalse(panel.youtube_method_box.instate(["disabled"]))
        self.assertEqual(panel.policy().initial_method, "disorder+split")
        panel.method.set(CHOICES["auto"])
        self.assertTrue(panel.youtube_method_box.instate(["disabled"]))
        self.assertEqual(panel.policy().initial_method, "auto")
        panel.method.set(CHOICES["disorder"])
        panel.discord.set(False)
        self.assertTrue(panel.youtube_method_box.instate(["disabled"]))
        self.assertEqual(panel.policy().initial_method, "disorder")
        panel.discord.set(True)
        panel.save()
        saved = Policy.read(load_settings(app.settings_path).flurux_options)
        self.assertEqual(saved.initial_method, "disorder+split")
        self.assertEqual(saved.code(), saved.code("disorder+split"))

    def test_live_recovery_choices_share_one_prompt_across_both_views(self) -> None:
        from route_manager.config import Settings
        from route_manager.recovery import MODES
        from route_manager.runtime import Session

        app = self.app
        self.root.geometry("800x590")
        app.session = Session(app.data, app.entry, app.events)
        active = Settings(mode="zapret")
        app.running_settings = active
        app.pending = {"zapret"}
        app.show_full_tab("flurux")
        app.flurux.pages.select(2)
        control = app.session.recovery
        self.assertEqual(app.recovery_mode.get(), MODES["confirm"])
        first = control.begin("YouTube")
        assert first
        self.pump(lambda: app.keep_connection.winfo_ismapped())
        for widget in (app.keep_connection, app.allow_restart, app.flurux.recovery_box):
            self.assertTrue(widget.winfo_ismapped())
            self.assertLessEqual(
                widget.winfo_rootx() + widget.winfo_width(),
                self.root.winfo_rootx() + self.root.winfo_width(),
            )
            self.assertLessEqual(
                widget.winfo_rooty() + widget.winfo_height(),
                self.root.winfo_rooty() + self.root.winfo_height(),
            )
        app.recovery_mode.set(MODES["protect"])
        self.root.update()
        self.assertIs(app.running_settings, active)
        self.assertFalse(app.recovery_bar.winfo_ismapped())
        self.assertFalse(control.answer(first, True))
        self.assertIsNone(control.begin("YouTube"))
        self.assertEqual(load_settings(app.settings_path).recovery_mode, "protect")
        app.dumb_mode.set(True)
        app.toggle_mode()
        app.simple.show_settings()
        self.root.update()
        self.assertEqual(app.simple.recovery_box.get(), MODES["protect"])
        app.simple.recovery_box.current(0)
        second = control.begin("YouTube")
        assert second
        self.pump(lambda: app.recovery_bar.winfo_ismapped())
        app._answer_recovery(first, True)
        self.assertIs(control.pending, second)
        app.keep_connection.invoke()
        self.assertIsNone(control.pending)
        self.assertFalse(control.commit(second))
        last = control.begin("YouTube")
        assert last
        self.pump(lambda: app.restart_request is last)
        app.allow_restart.invoke()
        self.assertTrue(control.approved(last))
        self.assertFalse(app.session.stop.is_set())
        self.assertEqual(app.flurux.recovery_box.get(), MODES["confirm"])

    def test_service_stability_custom_cancel_and_return(self) -> None:
        from route_manager.config import Settings
        from route_manager.flurux_policy import MODE
        from route_manager.runtime import Session

        self.root.geometry("800x590")
        app = self.app
        app.show_full_tab("flurux")
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"zapret"}
        app.ready_engines = {"zapret"}
        app.expected_engines = {"zapret"}
        app.running_settings = Settings(mode="zapret", flow_profile=MODE)
        app._refresh_controls()
        short = app.services
        short.open()
        short.long_button.invoke()
        panel = short.long
        self.root.update()
        self.assertTrue(panel.form.winfo_ismapped())
        self.assertFalse(short.go.winfo_ismapped())
        self.assertEqual(panel.minutes.get(), "10")
        for key, check in panel.flags.items():
            if check.get() != (key in ("messages", "simulation")):
                panel.boxes[key].invoke()
        self.assertEqual(panel.preset.current(), 3)
        panel.minutes.set("0")
        panel.begin.invoke()
        self.assertIn("240", panel.notice.get())
        self.assertIsNone(panel.monitor)
        panel.minutes.set("1")
        with (
            patch("route_manager.stability_run.service_home") as request,
            patch.object(app.backup, "observe_player") as player,
        ):
            panel.begin.invoke()
            self.root.update()
            self.assertTrue(app.diagnostics.busy)
            self.assertTrue(panel.live.winfo_ismapped())
            self.assertEqual(panel.table.selection(), ("messages",))
            panel.confirm.invoke()
            panel.view.invoke()
            monitor = panel.monitor
            self.assertIn("Сводка по задачам", panel.report.get("1.0", "end"))
            for back in (panel.back.invoke, short.back):
                back()
                self.root.update()
                self.assertTrue(panel.live.winfo_ismapped())
                self.assertIs(panel.monitor, monitor)
                self.assertIsNone(panel.stopping)
                self.assertEqual(panel.table.selection(), ("messages",))
                self.assertTrue(app.diagnostics.busy)
                panel.view.invoke()
            self.assertIn("Подтверждено пользователем", panel.report.get("1.0", "end"))
            self.root.update()
            self.assertTrue(panel.refresh.winfo_ismapped())
            self.assertIn("F5", panel.notice.get())
            assert panel.run and panel.path
            snapshot = panel.report.get("1.0", "end-1c")
            panel.run.events.extend((0.1, "messages", f"Событие {i}") for i in range(80))
            with patch.object(app, "_copy") as copy:
                panel.copy.invoke()
                copy.assert_called_once_with(snapshot)
            exported = self.temp / "снимок.txt"
            with patch("tkinter.filedialog.asksaveasfilename", return_value=str(exported)):
                panel.export.invoke()
            self.assertEqual(exported.read_text("utf-8-sig"), snapshot)
            with patch("tkinter.filedialog.asksaveasfilename", return_value=str(panel.path)):
                panel.export.invoke()
            self.assertIn("Событие 79", panel.path.read_text("utf-8-sig"))
            panel.refresh.invoke()
            self.root.update()
            self.assertIn("Событие 79", panel.report.get("1.0", "end"))
            panel.report.yview("25.0")
            self.root.update()
            anchor = panel.report.index("@0,0")
            panel.run.events.append((0.2, "messages", "Новая отметка"))
            panel.report.focus_force()
            self.root.update()
            panel.report.event_generate("<F5>")
            self.root.update()
            self.assertIn("Новая отметка", panel.report.get("1.0", "end"))
            self.assertEqual(panel.report.index("@0,0"), anchor)
            with patch.object(app, "_copy", side_effect=tk.TclError("busy")):
                panel.copy.invoke()
            self.assertIn("недоступен", panel.snapshot.get())
            panel.abort.invoke()
            short.poll()
            self.assertTrue(panel.refresh.instate(["disabled"]))
            self.assertIn("неполный отчёт", panel.report.get("1.0", "end"))
            self.assertIsNone(panel.monitor)
            self.assertFalse(app.diagnostics.busy or app.advanced.diagnosing)
            self.assertIsNotNone(panel.path)
            assert panel.path is not None
            self.assertIn("неполный отчёт", panel.path.read_text("utf-8-sig"))
            self.assertTrue(panel.path.is_relative_to(self.temp))
            panel.back.invoke()
            self.root.update()
            self.assertTrue(short.go.winfo_ismapped())
            short.long_button.invoke()
            panel.reset.invoke()
            panel.begin.invoke()
            short.back()
            self.root.update()
            self.assertFalse(app.diagnostics.busy)
            self.assertTrue(short.go.winfo_ismapped())
            self.assertFalse(app.session.stop.is_set())
            self.assertEqual(len(list(panel.path.parent.glob("*.txt"))), 2)
            request.assert_not_called()
            player.assert_not_called()

    def test_service_check_attaches_only_to_original_activation(self) -> None:
        from route_manager.config import Settings
        from route_manager.flurux_checks import Measurement, Reading
        from route_manager.flurux_policy import MODE
        from route_manager.flurux_review import SelectionReport
        from route_manager.flurux_service_report import ReviewScope
        from route_manager.flurux_timeline import EngineUsage, Step, Timeline
        from route_manager.runtime import Session

        app = self.app
        session = Session(app.data, app.entry, app.events)
        app.session = session
        app.pending = {"zapret"}
        app.ready_engines = {"zapret"}
        app.expected_engines = {"zapret"}
        app.running_settings = Settings(mode="zapret", flow_profile=MODE)
        session.zapret_ready.set()
        panel = app.services
        history = app.flurux.history
        scope = ReviewScope.for_networks((b"same network",))
        assert scope
        session.review_scope = scope
        timeline = Timeline(
            "Подключение", 105, (Step(1, 92, "Запуск метода", "split", "", ()),), False
        )
        item = SelectionReport(
            "2026-01-01 12:00:00",
            "split",
            "Частичный результат",
            (),
            (),
            False,
            timeline=timeline,
            engine=(EngineUsage(1, 3500, None, 4096, 14),),
        )
        history.show_report(item, scope)
        panel.open()
        row = Reading(
            "Голос · STUN",
            "IPv4",
            "Успешно",
            "",
            "private",
            measurement=Measurement(b"target", scope.marker, 24, loss=0),
            voice_in_scope=True,
        )
        for reason in ("cancel", "replace", "ok"):
            session.review_scope = scope
            with patch("route_manager.flurux_checks_gui.service_checks", return_value=iter([row])):
                panel.start()
                self.assertTrue(panel.busy)
                if reason == "cancel":
                    panel._cancel()
                elif reason == "replace":
                    session.review_scope = ReviewScope.for_networks((b"same network",))
                self.pump(lambda: not panel.busy)
            if reason != "ok":
                self.assertIs(history.report, item)
        self.assertIn("Добавлено", panel.summary.get())
        self.assertTrue(history.report and history.report.services)
        self.assertNotIn("private", history._summary())
        history.measures.invoke()
        self.assertIn("STUN · голосовой порт", history._summary())
        self.assertIn("потери 0%", history._summary())
        self.assertTrue(history.save_file.instate(["disabled"]))
        history.measures.invoke()
        self.assertIn("Частичный результат", history._summary())
        demo = self.temp / "checks.json"
        with patch("tkinter.filedialog.asksaveasfilename", return_value=str(demo)):
            history.save_file.invoke()
        with patch("tkinter.filedialog.askopenfilename", return_value=str(demo)):
            history.open_file.invoke()
        preview = history.preview
        self.assertIsNotNone(preview)
        self.assertIn("Из файла", history._summary())
        history.steps.invoke()
        self.assertIn("Ход попытки", history._summary())
        self.assertIn("CPU 3.5 мс · пик памяти 4.0 МиБ", history._summary())
        self.assertIn("CPU 3.5 мс", "\n".join(history._summary().splitlines()[:8]))
        self.assertIn("вне этапов 13 мс", history._summary())
        self.assertIn("92 мс", history._summary())
        self.assertIn("Из файла", history._summary())
        self.assertNotIn("STUN", history._summary())
        self.assertTrue(history.priority.instate(["disabled"]))
        history.measures.invoke()
        self.assertIn("Из файла", history._summary())
        self.assertIn("потери 0%", history._summary())
        history.show_report(item, scope)
        self.assertIs(history.report, preview)
        self.assertEqual(history.section, "services")
        history.open_file.invoke()
        self.assertIs(history.report, item)
        self.assertTrue(history.measures.instate(["disabled"]))
        history.clear_reports()
        self.assertIsNone(history.active_scope)
        self.assertFalse(history.recent)
        session.stop.set()
        app.session = None

    def test_service_stability_respects_player_ownership_and_seals_early(self) -> None:
        from route_manager.browser_bridge import BrowserStatus
        from route_manager.config import Settings
        from route_manager.flurux_policy import MODE
        from route_manager.playback import Playback
        from route_manager.runtime import Session
        from route_manager.youtube_backup import BackupRun

        app = self.app
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"zapret"}
        app.ready_engines = {"zapret"}
        app.expected_engines = {"zapret"}
        app.running_settings = Settings(mode="zapret", flow_profile=MODE)
        app.backup.opening = "profile"
        app.services.open()
        panel = app.services.long
        panel.open()
        for key, flag in panel.flags.items():
            flag.set(key == "video")
        panel.custom()
        for borrowed in (True, False):
            player = BackupRun(app.data, app.running_settings, player_only=True)
            player.last_player = BrowserStatus(
                "firefox", "watch", 720, 0, Playback(720, 1280, first_ms=1, frames=1)
            )
            app.backup.run = player if borrowed else None
            with patch.object(app.backup, "observe_player", return_value=player) as start:
                panel.start()
                assert panel.run and panel.monitor
                self.assertIsNone(panel.run.video.first)
                app.backup.run = player
                player.last_player = BrowserStatus(
                    "firefox",
                    "watch",
                    720,
                    time.monotonic(),
                    Playback(720, 1280, first_ms=150, frames=3),
                )
                panel.poll()
                self.assertEqual(panel.run.video.first, 150)
                app.diagnostics.cancel.set()
                panel.poll()
                self.assertTrue(panel.run.cancelled)
                self.assertEqual(player.stop.is_set(), not borrowed)
                self.assertEqual(start.call_count, int(not borrowed))
                self.assertFalse(app.session.stop.is_set())
                app.backup.run = None
                panel.configure_plan()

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

    def test_adapter_dns_requires_explicit_selection_and_confirmation_each_time(self) -> None:
        from dataclasses import asdict
        from uuid import uuid4

        from route_manager.dns_catalog import Resolver
        from route_manager.dns_windows import Adapter

        panel = self.app.advanced
        profile = template("dns_catalog")
        profile["resolver"] = asdict(Resolver("Example", "udp", "192.0.2.2", 53))
        panel.edit(profile)
        self.assertIsNone(panel.adapter_choice)
        panel.admin = True
        choices = [Adapter(uuid4(), "LAN"), Adapter(uuid4(), "Wi-Fi")]
        with (
            patch("route_manager.advanced_gui.adapters", return_value=choices),
            patch("route_manager.advanced_gui.messagebox.askyesno", return_value=False) as confirm,
            patch("route_manager.advanced_gui.start_route") as start,
            patch.object(panel, "store") as save,
        ):
            panel.edit(profile)
            widget = panel.adapter_choice
            assert widget is not None
            panel.connect_button.invoke()
            self.assertIn("Выберите адаптер", panel.status.get())
            confirm.assert_not_called()
            widget.current(1)
            panel.refresh_adapters()
            self.assertEqual(widget.current(), -1)
            widget.current(1)
            panel.connect_button.invoke()
            confirm.assert_called_once()
            self.assertIn("Wi-Fi", confirm.call_args.args[1])
            self.assertEqual(confirm.call_args.kwargs["default"], "no")
            start.assert_not_called()
            confirm.return_value = True
            panel.connect_button.invoke()
            self.pump(lambda: not panel.busy)
            start.assert_called_once()
            self.assertEqual(start.call_args.kwargs["dns_adapter"], choices[1])
            self.assertEqual(start.call_args.args[0]["local_port"], 53)
            self.assertEqual(int(panel.collect()["local_port"]), 5353)
            save.assert_not_called()
            panel.edit(template("dns_catalog"))
            panel.connect_button.invoke()
            self.assertIn("внешний сервер", panel.status.get())
            start.assert_called_once()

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

    def test_tor_test_replay_is_explicit_and_does_not_save_transport(self) -> None:
        from dataclasses import replace

        from route_manager.diagnostics import Result

        app = self.app
        panel = app.diagnostics
        saved = app.transport.get()
        draft = replace(app._settings_snapshot(), mode="tor", transport="snowflake")
        panel.tor_cases = {"1": draft}
        panel._row("1", Result("Tor", "Tor SOCKS5", http=200))
        panel.table.selection_set("1")
        with (
            patch("route_manager.diagnostics_gui.messagebox.askokcancel", return_value=True),
            patch.object(app, "start") as start,
        ):
            panel._try_tor()
            start.assert_called_once_with(draft, temporary=True)
            self.assertEqual(app.transport.get(), saved)
            app.port.set("19999")
            panel._try_tor()
            self.assertEqual(start.call_count, 1)
            self.assertIn("изменились", panel.detail.get())

    def test_vpn_activation_and_cancelled_close_keep_the_session(self) -> None:
        app = self.app
        app.admin = True
        app.advanced.busy = True
        app.advanced.stop_event.clear()
        app._activate_window("connection")
        with patch("route_manager.gui.messagebox.askyesno", return_value=False) as confirm:
            app.close()
            confirm.assert_called_once()
        self.assertFalse(app.closing)
        self.assertFalse(app.advanced.stop_event.is_set())
        with patch("route_manager.gui.messagebox.askyesno", return_value=True):
            app.close()
        self.assertTrue(app.advanced.stop_event.is_set())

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
