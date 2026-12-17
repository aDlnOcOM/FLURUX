"""Windows connection flows for the compact workspace, using no real network or UAC."""

import os
import sys
import tempfile
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.config import Settings, TorConfig, load_settings, save_settings  # noqa: E402
from route_manager.exits import ExitIP  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.runtime import Update  # noqa: E402
from route_manager.simple_mode import ROUTES, SimpleOptions  # noqa: E402


class TemplateTests(TestCase):
    def test_simple_presets_leave_advanced_settings_untouched(self) -> None:
        saved = Settings(
            mode="cascade",
            transport="webtunnel",
            webtunnel_bridges="my bridge",
            flow_profile="general",
            exclude_ips="192.0.2.5",
            noise_profiles="custom",
        )
        for route in ROUTES:
            with self.subTest(route=route):
                options = SimpleOptions(route=route, voice=False, watch=True)
                self.assertEqual(SimpleOptions.read(options.encode()), options)
                temp = options.template(saved, "US", "tor.exe")
                self.assertEqual(
                    (temp.mode, temp.transport, temp.exit_country), (route, "webtunnel", "US")
                )
                self.assertEqual(temp.flow_profile, MODE)
                self.assertEqual(temp.exclude_ips, saved.exclude_ips)
                self.assertEqual(temp.noise_profiles, "{}")
                policy = Policy.read(temp.flurux_options)
                self.assertEqual(policy.method, "auto")
                self.assertFalse(policy.voice)
                self.assertTrue(policy.watch)
        self.assertEqual(saved.flow_profile, "general")
        custom = SimpleOptions(bridge="snowflake", profile="Экономный")
        cfg = custom.template(replace(saved, snowflake_bridges="other"), "", "tor.exe")
        self.assertEqual((cfg.transport, cfg.snowflake_bridges), ("snowflake", ""))
        self.assertEqual(Policy.read(cfg.flurux_options).tcp_limit, "4")
        for invalid in ("null", "[]", '{"route":"unknown"}', '{"voice":"true"}', '{"quic":0}'):
            self.assertEqual(SimpleOptions.read(invalid), SimpleOptions())


class SimpleDesktopTests(TestCase):
    def setUp(self) -> None:
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.temp)))
        self.errors: list[BaseException] = []
        self.addCleanup(self._close)
        self._open()

    def _open(self) -> None:
        self.root = tk.Tk()
        self.root.report_callback_exception = lambda exc, value, tb: self.errors.append(value)
        self.app = App(self.root, self.temp / "old", ROOT / "run.pyw")
        self.root.geometry("800x590")
        self.root.update()
        self.panel = self.app.simple

    def _close(self) -> None:
        for timer in self.root.tk.call("after", "info"):
            self.root.after_cancel(timer)
        self.root.destroy()
        self.assertFalse(self.errors)

    def test_default_switch_keyboard_geometry_and_restore(self) -> None:
        app = self.app
        panel = self.panel
        switch = app.mode_switch
        self.assertTrue(switch.instate(["selected"]))
        self.assertTrue(panel.winfo_ismapped())
        self.assertFalse(app.help.tabs.winfo_ismapped())
        self.assertEqual(len(panel.tabs()), 2)
        self.assertLessEqual(
            switch.winfo_rootx() + switch.winfo_width(), app.chrome.controls[0].winfo_rootx()
        )
        panel.action.focus_force()
        self.root.update()
        self.root.event_generate("<F1>")
        self.root.update()
        self.assertEqual(panel.select(), str(panel.settings))
        for tab in (0, 1):
            panel.select(tab)
            self.root.update()
            page = panel.nametowidget(panel.select())
            for widget in page.winfo_children():
                if widget.winfo_ismapped():
                    self.assertLessEqual(
                        widget.winfo_y() + widget.winfo_height(), page.winfo_height() + 1
                    )
                    self.assertLessEqual(
                        widget.winfo_x() + widget.winfo_width(), page.winfo_width() + 1
                    )
        switch.event_generate("<ButtonPress-1>", x=8, y=9)
        switch.event_generate("<ButtonRelease-1>", x=8, y=9)
        self.root.update()
        self.assertTrue(app.help.tabs.winfo_ismapped())
        self.assertEqual(load_settings(app.settings_path).dumb_mode, "off")
        self._close()
        self._open()
        self.assertFalse(self.app.dumb_mode.get())
        self.app.mode_switch.focus_force()
        self.root.update()
        self.app.mode_switch.event_generate("<KeyPress-space>")
        self.app.mode_switch.event_generate("<KeyRelease-space>")
        self.root.update()
        self.assertTrue(self.panel.winfo_ismapped())
        self.assertEqual(load_settings(self.app.settings_path).dumb_mode, "on")

    def test_drag_switch_in_both_directions(self) -> None:
        switch = self.app.mode_switch
        right = switch.winfo_width() - 8
        for x, end, expected in ((right, right - 32, False), (right - 32, right, True)):
            switch.event_generate("<ButtonPress-1>", x=x, y=8)
            switch.event_generate("<B1-Motion>", x=end, y=8)
            switch.event_generate("<ButtonRelease-1>", x=end, y=8)
            self.root.update()
            self.assertEqual(self.app.dumb_mode.get(), expected)
            self.assertEqual(self.panel.winfo_ismapped(), expected)

    def test_tor_rotation_and_live_switch_preserve_profile(self) -> None:
        app = self.app
        p = self.panel
        advanced = Settings(mode="zapret", flow_profile="general", tcp_ports="8443")
        save_settings(app.settings_path, advanced)
        app.tor.set("tor.exe")
        p.region.set("Ислан")
        p._filter()
        self.assertEqual(p.picker["values"], ("Исландия",))
        p.region.set("Авто")
        with (
            patch(
                "route_manager.gui.prepare_tor",
                return_value=TorConfig(Path("tor.exe"), None, "direct", (), 19050),
            ),
            patch("route_manager.gui.Session.start") as start,
        ):
            p.action.invoke()
            start.assert_called_once()
        session = app.session
        assert session and session.exits
        session.exits.current = ExitIP("192.0.2.5", "DE", 55.5)
        app.events.put(Update("tor", "status", "Подключён", True))
        app._poll()
        self.assertIn("192.0.2.5", p.current.get())
        self.assertFalse(p.rotate.instate(["disabled"]))
        p.same.invoke()
        self.assertEqual(session.exits.pending(), "DE")
        self.assertEqual(app.exit_country, "")
        self.assertFalse(app.tor_ready)
        app.events.put(Update("tor", "status", "Подключён", True))
        app._poll()
        p.region.set("США")
        p.rotate.invoke()
        self.assertEqual(session.exits.pending(), "US")
        app.mode_switch.invoke()
        self.root.update()
        self.assertIs(app.session, session)
        self.assertFalse(session.stop.is_set())
        self.assertEqual(load_settings(app.settings_path).tcp_ports, "8443")
        self.assertEqual(load_settings(app.settings_path).flow_profile, "general")
        self.assertEqual(load_settings(app.settings_path).exit_country, "US")
        app.mode_switch.invoke()
        p.action.invoke()
        self.assertTrue(session.stop.is_set())

    def test_download_chain_and_single_launch(self) -> None:
        p = self.panel
        app = self.app
        app.tor.set("")
        p.route.set(ROUTES["both"])
        p.region.set("DE")

        def start_download() -> bool:
            app.downloading = True
            return True

        with (
            patch.object(app, "_get_tor", side_effect=start_download),
            patch("route_manager.simple_gui.packages.chat_ready", return_value=False) as ready,
            patch.object(app.zapret, "operate") as install,
            patch.object(app, "start") as start,
        ):
            p.action.invoke()
            self.assertTrue(app.downloading)
            app.events.put(Update("tor", "downloaded", "verified/tor.exe"))
            app._poll()
            install.assert_called_once_with("install-chat")
            start.assert_not_called()
            ready.return_value = True
            app.events.put(Update("zapret", "component-ok", "Готово"))
            app._poll()
            start.assert_called_once()
            draft = start.call_args.args[0]
            self.assertEqual(
                (draft.mode, draft.tor, draft.exit_country), ("both", "verified/tor.exe", "DE")
            )
            self.assertTrue(start.call_args.kwargs["simple"])
            self.assertIsNone(p.request)

    def test_cancel_waiting_for_base_cannot_reconnect(self) -> None:
        p = self.panel
        app = self.app
        p.route.set(ROUTES["zapret"])
        self.root.update()
        self.assertFalse(p.picker.winfo_ismapped())
        self.assertFalse(p.browser.winfo_ismapped())
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=False),
            patch.object(app.zapret, "operate"),
            patch.object(app, "start") as start,
        ):
            p.action.invoke()
            self.assertTrue(p.installing)
            app.stop()
            self.assertTrue(app.zapret.cancel.is_set())
            app.events.put(Update("zapret", "component-ok", "Готово"))
            app._poll()
            start.assert_not_called()
            self.assertIsNone(p.request)
