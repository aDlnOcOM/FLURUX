"""Windows connection flows for the compact workspace, using no real network or UAC."""

import ctypes as ct
import os
import sys
import tempfile
import time
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from tkinter import ttk
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.config import (  # noqa: E402
    Settings,
    TorConfig,
    load_settings,
    save_settings,
    zapret_options,
)
from route_manager.exits import ExitIP  # noqa: E402
from route_manager.flurux_policy import MODE, WORKERS, Policy  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.runtime import Update  # noqa: E402
from route_manager.simple_mode import BRIDGES, PROFILES, ROUTES, SERVICES, SimpleOptions  # noqa: E402
from route_manager.tor_access import TorAccessError  # noqa: E402
from route_manager.tor_bundle import installed_tor, packaged_tor  # noqa: E402


class TemplateTests(TestCase):
    def test_old_profiles_and_scoped_https_checks(self) -> None:
        old = SimpleOptions.read('{"route":"both","voice":false,"profile":"Баланс"}')
        self.assertEqual(old, SimpleOptions(route="both", voice=False, profile="Баланс"))
        self.assertEqual(SimpleOptions.read('{"services":"invalid"}'), SimpleOptions())
        for service in SERVICES:
            for profile in PROFILES:
                with self.subTest(service=service, profile=profile):
                    options = SimpleOptions(
                        route="zapret", services=service, profile=profile, quic=False, watch=True
                    )
                    draft = options.template(Settings(), "", "")
                    policy = Policy.read(draft.flurux_options)
                    self.assertEqual(policy.youtube, service != "discord")
                    self.assertEqual(policy.discord, service != "youtube")
                    self.assertTrue(policy.include_services)
                    self.assertEqual(
                        len(policy.check_hosts((), (), "443")), 2 if service == "both" else 1
                    )
                    self.assertEqual(policy.voice, service != "youtube")
                    self.assertEqual(policy.method == "auto", profile == "Автоподбор")
                    self.assertTrue(policy.watch)
                    self.assertEqual(
                        policy.target, "discord.com" if service == "discord" else "www.youtube.com"
                    )
                    self.assertEqual(zapret_options(draft)[2:], ("443", "off"))
                    with self.assertRaises(ValueError):
                        zapret_options(replace(draft, exclude_domains=policy.target))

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

    def _focus(self, widget: tk.Widget) -> None:
        """Wait for Windows to deliver focus before sending a synthetic keystroke."""
        widget.focus_force()
        deadline = time.monotonic() + 2
        while self.root.focus_get() != widget and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
        self.assertEqual(self.root.focus_get(), widget)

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
        self._focus(panel.action)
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
        self._focus(self.app.mode_switch)
        self.app.mode_switch.event_generate("<KeyPress-space>")
        self.app.mode_switch.event_generate("<KeyRelease-space>")
        deadline = time.monotonic() + 2
        while not self.panel.winfo_ismapped() and time.monotonic() < deadline:
            self.root.update()
            time.sleep(0.01)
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

    def test_advanced_parallel_settings_and_persistence(self) -> None:
        self.app.show_full_tab("flurux")
        view = self.app.flurux
        view.pages.select(2)
        self.root.update()
        self.assertTrue(view.workers_box.instate(["disabled"]))
        view.services_box.invoke()
        self.assertTrue(view.workers_box.instate(["!disabled"]))
        view.workers.set(WORKERS["2"])
        self.root.update()
        page = view.workers_box.master
        for widget in page.winfo_children():
            self.assertLessEqual(widget.winfo_y() + widget.winfo_height(), page.winfo_height() + 1)
        view.save()
        saved = Policy.read(load_settings(self.app.settings_path).flurux_options)
        self.assertTrue(saved.include_services)
        self.assertEqual(saved.workers, "2")
        self._close()
        self._open()
        self.assertEqual(self.app.flurux.policy(), saved)

    def test_home_shortcuts_persist_without_changing_advanced_profile(self) -> None:
        app, p = self.app, self.panel
        saved = Settings(flow_profile="general", flurux_options=Policy(custom=True).encode())
        save_settings(app.settings_path, saved)
        self.assertTrue(p.only_flurux.winfo_ismapped())
        p.only_flurux.invoke()
        self.root.update()
        self.assertFalse(p.picker.winfo_ismapped())
        self.assertTrue(p.quick.winfo_ismapped())
        boxes = [w for w in p.quick.winfo_children() if isinstance(w, ttk.Combobox)]
        self.assertEqual(len(boxes), 2)
        boxes[0].set(SERVICES["youtube"])
        boxes[0].event_generate("<<ComboboxSelected>>")
        self.assertTrue(all(box.instate(["disabled", "!selected"]) for box in p.voice_boxes))
        self.assertFalse(p.options().policy().voice)
        boxes[0].set(SERVICES["discord"])
        self.assertTrue(all(box.instate(["!disabled", "selected"]) for box in p.voice_boxes))
        boxes[1].set("Экономный")
        boxes[1].event_generate("<<ComboboxSelected>>")
        p.voice_boxes[0].invoke()
        self.assertFalse(p.voice.get())
        p.add_tor.invoke()
        self.root.update()
        self.assertTrue(p.picker.winfo_ismapped())
        self.assertTrue(p.quick.winfo_ismapped())
        self.assertEqual(p.options().route, "both")
        self.assertIsNone(app.session)
        self.assertEqual(
            load_settings(app.settings_path), replace(saved, simple_options=p.options().encode())
        )
        self._close()
        self._open()
        self.assertEqual(
            self.panel.options(),
            SimpleOptions(route="both", profile="Экономный", voice=False, services="discord"),
        )
        self.panel.defaults()
        self.assertEqual(self.panel.services.get(), SERVICES["both"])

    def test_combined_service_checks_use_the_running_profile_not_the_next_draft(self) -> None:
        app, p = self.app, self.panel
        app.tor.set("tor.exe")
        p.add_flurux.invoke()
        p.services.set(SERVICES["discord"])
        p.quic.set(False)
        p.watch.set(True)
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=True),
            patch(
                "route_manager.config.flowseal_install.require_pinned_base", return_value=self.temp
            ),
            patch(
                "route_manager.gui.prepare_tor",
                return_value=TorConfig(Path("tor.exe"), None, "direct", (), 19050),
            ),
            patch("route_manager.gui.Session.start") as start,
        ):
            p.action.invoke()
        start.assert_called_once()
        self.assertEqual(start.call_args.args[0].adaptive, p.options().policy())
        self.assertEqual(start.call_args.args[0].udp_ports, "off")
        self.assertTrue(p.test_discord.instate(["disabled"]))
        for engine in ("tor", "zapret"):
            app.events.put(Update(engine, "status", "Готово", True))
        app._poll()
        self.root.update()
        self.assertTrue(p.test_discord.winfo_ismapped())
        app.events.put(Update("zapret", "selection", "Discord 1/3", False))
        app._poll()
        self.assertEqual(p.state_text.get(), "Частично")
        self.assertEqual(p.message.get(), "Discord 1/3")
        app.events.put(Update("zapret", "selection", "Discord 3/3", True))
        app._poll()
        self.assertEqual(p.state_text.get(), "Подключено")
        self.assertFalse(p.test_youtube.winfo_ismapped())
        self.assertFalse(p.quick.winfo_ismapped())
        p.services.set(SERVICES["youtube"])
        p.save_options()
        with patch.object(app, "check") as check:
            p.probe("youtube")
            check.assert_not_called()
            p.test_discord.invoke()
            check.assert_called_once_with(False, site="https://discord.com/", service="Discord")
            p.check.invoke()
            check.assert_called_with(True, identity=True)
        app.stop()
        self.assertTrue(p.test_discord.instate(["disabled"]))
        for engine in ("tor", "zapret"):
            app.events.put(Update(engine, "done", ""))
        app._poll()
        self.root.update()
        self.assertTrue(p.quick.winfo_ismapped())
        self.assertEqual(p.options().services, "youtube")

    def test_country_shortcuts_and_search_do_not_connect(self) -> None:
        p = self.panel
        self.assertTrue(p.countries.winfo_ismapped())
        self.assertFalse(p.browser.winfo_ismapped())
        self.assertFalse(p.exit_actions.winfo_ismapped())
        for code, button in p.shortcuts.items():
            self.assertTrue(button.winfo_ismapped())
            self.assertLessEqual(button.winfo_x() + button.winfo_width(), p.countries.winfo_width())
            button.invoke()
            self.root.update()
            self.assertTrue(button.instate(["selected"]))
            self.assertEqual(load_settings(self.app.settings_path).exit_country, code)
        p.region.set("ислан")
        p.save_country()
        self.assertEqual(p.region.get(), "Исландия")
        self.assertEqual(self.app.exit_country, "IS")
        p.region.set("гви")
        p.save_country()
        self.assertTrue(p.message.get())
        self.assertEqual(load_settings(self.app.settings_path).exit_country, "IS")
        p.region.set("Франция")
        p.picker.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertEqual(self.app.exit_country, "FR")
        self.assertFalse(self.app.pending)
        self.assertIsNone(self.app.session)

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
        self.root.update()
        self.assertTrue(p.browser.winfo_ismapped())
        self.assertTrue(p.exit_actions.winfo_ismapped())
        self.assertFalse(p.countries.winfo_ismapped())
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

    def test_recover_managed_tor_once_and_keep_simple_request(self) -> None:
        """Restore a denied managed bundle without changing the route or exit country."""
        p, app = self.panel, self.app
        exe = installed_tor(app.data)
        app.tor.set(str(exe))
        p.route.set(ROUTES["both"])
        p.region.set("NL")
        p.bridge.set(BRIDGES["snowflake"])
        p.profile.set("Баланс")
        p.services.set(SERVICES["youtube"])
        denied = TorAccessError("tor_files", "tor_read_denied", ct.WinError(5))
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=True),
            patch(
                "route_manager.config.flowseal_install.require_pinned_base", return_value=self.temp
            ),
            patch("route_manager.gui.offline.enabled", return_value=True),
            patch("route_manager.gui.messagebox.askokcancel") as prompt,
            patch("route_manager.gui.install_bundle", return_value=packaged_tor()) as install,
            patch(
                "route_manager.gui.prepare_tor",
                side_effect=[denied, TorConfig(packaged_tor(), None, "snowflake", (), 19050)],
            ) as prepare,
            patch("route_manager.gui.Session.start") as start,
        ):
            p.action.invoke()
            self.assertTrue(app.downloading)
            start.assert_not_called()
            deadline = time.monotonic() + 3
            while app.downloading and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
            self.assertFalse(app.downloading)
            self.assertIsNone(app.tor_resume)
            prompt.assert_not_called()
            install.assert_called_once()
            start.assert_called_once()
            self.assertEqual(prepare.call_count, 2)
            draft = prepare.call_args.args[0]
            self.assertEqual(
                draft, replace(prepare.call_args_list[0].args[0], tor=str(packaged_tor()))
            )
            self.assertEqual(app.tor.get(), str(packaged_tor()))
            self.assertEqual(
                (draft.mode, draft.transport, draft.exit_country), ("both", "snowflake", "NL")
            )
            self.assertEqual(start.call_args.args[0].adaptive, p.options().policy())

    def test_tor_retry_never_repeats_or_changes_external_file(self) -> None:
        """External copies, a declined download and a second denial must stay stopped."""
        app = self.app
        managed = str(installed_tor(app.data))
        denied = TorAccessError("tor_files", "tor_read_denied", ct.WinError(5))
        with (
            patch("route_manager.gui.offline.enabled", return_value=False),
            patch("route_manager.gui.messagebox.askokcancel", return_value=False) as prompt,
            patch("route_manager.gui.install_bundle") as install,
            patch("route_manager.gui.prepare_tor", side_effect=denied),
            patch("route_manager.gui.Session.start") as start,
        ):
            app.start(Settings(tor=str(self.temp / "tor.exe")), simple=True)
            app.start(Settings(tor=managed), simple=True, tor_retried=True)
            self.assertIn("После восстановления", app.simple.message.get())
            prompt.assert_not_called()
            app.start(Settings(tor=managed), simple=True)
            prompt.assert_called_once()
            install.assert_not_called()
            start.assert_not_called()
            self.assertIsNone(app.tor_resume)
            self.assertIn("Windows 5", app.simple.message.get())
            self.assertNotIn(str(self.temp), app.simple.message.get())

    def test_cancel_tor_repair_ignores_late_success(self) -> None:
        """Never resume a cancelled connection when its recovery worker returns."""
        app = self.app
        exe = installed_tor(app.data)
        denied = TorAccessError("tor_files", "tor_read_denied", ct.WinError(5))
        with (
            patch("route_manager.gui.offline.enabled", return_value=True),
            patch("route_manager.gui.install_bundle", return_value=exe),
            patch("route_manager.gui.prepare_tor", side_effect=denied) as prepare,
            patch("route_manager.gui.Session.start") as start,
        ):
            app.start(Settings(tor=str(exe)), simple=True)
            self.assertIsNotNone(app.tor_resume)
            app.stop()
            deadline = time.monotonic() + 3
            while app.downloading and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
            self.assertFalse(app.downloading)
            self.assertIsNone(app.tor_resume)
            prepare.assert_called_once()
            start.assert_not_called()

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

    def test_component_failure_requires_an_explicit_retry(self) -> None:
        app = self.app
        p = self.panel
        p.route.set(ROUTES["zapret"])
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=False),
            patch.object(app.zapret, "operate") as install,
            patch.object(app, "start") as start,
        ):
            p.action.invoke()
            p.event(Update("zapret", "component-progress", "Проверяем архив…"))
            self.assertEqual(p.summary.get(), "Проверяем архив…")
            p.event(Update("zapret", "component-error", "Запуск помощника · Windows 740"))
            p.event(Update("zapret", "component-ok", "Запоздалый ответ"))
            self.assertIsNone(p.request)
            self.assertEqual(p.action.cget("text"), "Повторить")
            self.assertIn("740", p.message.get())
            install.assert_called_once()
            start.assert_not_called()
            p.action.invoke()
            self.assertEqual(install.call_count, 2)
            app.stop()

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
