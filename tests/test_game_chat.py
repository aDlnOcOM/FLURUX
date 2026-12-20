"""Regressions for FLURUX channel isolation, pinned runtime selection and actual GUI entry."""

# ruff: noqa: E402
import os
import sys
import tempfile
import threading
import tkinter as tk
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from route_manager import flowseal_install as packages
from route_manager import game_chat, zapret_bundle
from route_manager.config import Settings, load_settings, prepare_zapret
from route_manager.diagnostic_routes import catalogue, run_case
from route_manager.diagnostics import Targets
from route_manager.gui import App


class GameChatTests(unittest.TestCase):
    settings = Settings(
        flow_profile=game_chat.MODE,
        chat_channels="both",
        chat_text="192.0.2.0/24",
        chat_voice="192.0.2.0/24 2001:db8::/32",
        chat_bypass="192.0.2.7",
        exclude_ips="2001:db8:1::/48",
    )

    def test_overlap_and_exact_endpoints(self) -> None:
        policy = self.settings.chat_policy()
        cases = (
            ("192.0.2.9", "TCP", "443", "text"),
            ("192.0.2.7", "TCP", "443", "bypass"),
            ("192.0.2.9", "UDP", "443", "direct"),
            ("192.0.2.9", "UDP", "50000", "voice"),
            ("192.0.2.9", "UDP", "50100", "voice"),
            ("192.0.2.9", "UDP", "50101", "direct"),
            ("198.51.100.9", "UDP", "50000", "direct"),
            ("2001:db8:1::3", "UDP", "50000", "bypass"),
            ("2001:db8:2::3", "UDP", "50000", "voice"),
        )
        for ip, protocol, port, route in cases:
            with self.subTest(ip=ip, port=port):
                self.assertEqual(policy.route(ip, protocol, port), route)
        self.assertEqual(game_chat.port_ranges("50001-50100,443,50000,443"), "443,50000-50100")

    def test_invalid_and_disabled_channels(self) -> None:
        for ports in ("0", "1-0", "65536", "1,,2", "2-1", "--foo", "1" * 999):
            with self.subTest(ports=ports), self.assertRaises(ValueError):
                game_chat.port_ranges(ports)
        for voice in ("::/0", "0.0.0.0/0", "bad", ""):
            with self.subTest(voice=voice), self.assertRaises(ValueError):
                replace(self.settings, chat_voice=voice).chat_policy()
        p = replace(
            self.settings, chat_channels="voice", chat_text="draft", chat_tcp=""
        ).chat_policy()
        self.assertEqual(p.lists[:3], ((), ("192.0.2.0/24", "2001:db8::/32"), ()))
        self.assertEqual(p.route("192.0.2.9", "TCP", "443"), "direct")

    def test_fixed_runtime_and_native_message(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("route_manager.config.program_files", return_value=Path(tmp)),
        ):
            parent = Path(tmp) / "FLURUX Dev/Security"
            base = parent / "flowseal"
            (base / "bin").mkdir(parents=True)
            (base / "bin/winws2.exe").touch()
            (base / "version.txt").write_text("2.0.1")
            self.assertEqual(packages.chat_base(parent), base)
            with self.assertRaisesRegex(ValueError, "2.0.0"):
                prepare_zapret(self.settings)
            pinned = parent / "flowseal-2.0.0"
            pinned.mkdir()
            self.assertEqual(packages.chat_base(parent), pinned)
            (pinned / "version.txt").write_text("2.0.0")
            self.assertFalse(packages.chat_ready(pinned))
            with patch.object(packages, "chat_ready", return_value=True):
                cfg = prepare_zapret(replace(self.settings, chat_channels="voice"))
                self.assertEqual(cfg.exe, pinned / "bin/winws2.exe")
                self.assertEqual(
                    (cfg.strategy, cfg.tcp_ports, cfg.udp_ports), ("chat200", "off", "50000-50100")
                )
                self.assertEqual(
                    cfg.lists, replace(self.settings, chat_channels="voice").chat_policy().lists
                )
                with self.assertRaisesRegex(ValueError, "WebTunnel"):
                    prepare_zapret(self.settings, ("bridge.example",))

    def test_reject_pinned_install_of_newer_archive_before_elevation(self) -> None:
        import zipfile

        with tempfile.TemporaryDirectory() as tmp:
            archive = Path(tmp) / "untrusted.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("zapret-discord-youtube-2.0.1/version.txt", "2.0.1")
            with (
                patch.object(zapret_bundle, "_maintenance") as elevate,
                patch("route_manager.flowseal.release") as release,
            ):
                with self.assertRaisesRegex(ValueError, "2.0.0"):
                    zapret_bundle.install(
                        archive, threading.Event(), lambda _: None, pinned_chat=True
                    )
                release.assert_not_called()
                elevate.assert_not_called()

    def test_pinned_repair_does_not_change_regular_package(self) -> None:
        def stage(path: Path, members: dict[str, bytes]) -> None:
            path.mkdir()
            for name, data in members.items():
                (path / name).write_bytes(data)

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(packages, "_write_stage", side_effect=stage),
            patch.object(packages, "_verify_stage"),
        ):
            parent = Path(tmp)
            base = parent / "flowseal-2.0.0"
            normal = parent / "flowseal"
            backup = parent / "flowseal.backup"
            for path, tag in ((normal, "2.0.2"), (backup, "2.0.1")):
                path.mkdir()
                (path / "version.txt").write_text(tag)
            for _ in range(2):
                packages.activate(base, {"version.txt": b"2.0.0"}, "2.0.0")
            self.assertEqual(packages.installed_version(base), "2.0.0")
            self.assertEqual(packages.installed_version(normal), "2.0.2")
            self.assertEqual(packages.installed_version(backup), "2.0.1")

    def test_tests_measure_only_matched_udp_endpoint(self) -> None:
        cfg = replace(self.settings, chat_channels="voice")
        case = catalogue(cfg, [], "chat")[0]
        targets = Targets.parse("example.org", "", "192.0.2.9:50000")
        args = threading.Event(), Path(), Path(), False
        with (
            patch("route_manager.diagnostic_routes.basic_session") as session,
            patch("route_manager.diagnostic_routes.stun", return_value=(32, 4, 0)) as probe,
        ):
            rows = run_case(case, targets, *args)
            self.assertEqual([r.udp_ms for r in rows], [32, 32])
            self.assertEqual(probe.call_args_list[0], probe.call_args_list[1])
            self.assertEqual(probe.call_args.args[0].udp_host, "192.0.2.9")
            session.assert_called_once()
            probe.reset_mock()
            session.reset_mock()
            skipped = run_case(case, replace(targets, udp_host="192.0.2.7"), *args)
            self.assertEqual(skipped[0].status, "Нужна цель")
            probe.assert_not_called()
            session.assert_not_called()

    def test_editor_preview_and_save(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            root = tk.Tk()
            try:
                app = App(root, Path(tmp), ROOT / "run.pyw")
                app.show_zapret()
                chat = app.zapret.chat
                app.zapret.pages.select(chat)
                root.update()
                self.assertEqual(app.zapret.selected_profile(), game_chat.MODE)
                chat.boxes["chat_voice"].insert("1.0", "192.0.2.0/24")
                chat.host.set("192.0.2.9")
                chat.port.set("50000")
                chat.preview()
                self.assertIn("Голос", chat.result.get())
                app.save_zapret()
                saved = load_settings(app.settings_path)
                self.assertEqual(
                    (saved.flow_profile, saved.chat_voice), (game_chat.MODE, "192.0.2.0/24")
                )
                self.assertEqual(saved.chat_channels, "voice")
                app.zapret.pages.select(app.zapret.tasks)
                root.update()
                self.assertNotEqual(app.zapret.selected_profile(), game_chat.MODE)
            finally:
                for timer in root.tk.call("after", "info"):
                    root.after_cancel(timer)
                root.destroy()
