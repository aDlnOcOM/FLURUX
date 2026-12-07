"""Multiprotocol game profiles, migration and transport-specific diagnostics."""

# ruff: noqa: E402
import json
import os
import sqlite3
import sys
import tempfile
import threading
import tkinter as tk
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from route_manager.config import Settings, load_settings
from route_manager.diagnostic_routes import Case, run_case
from route_manager.diagnostics import Targets
from route_manager.game_chat import MODE
from route_manager.game_chat_gui import CHANNELS, ChannelPortsDialog
from route_manager.game_chat_profiles import CHAT_FIELDS, LEGACY_FIELDS, ChatLibrary
from route_manager.gui import App
from route_manager.profiles import protect


class TransportTests(unittest.TestCase):
    config = Settings(
        mode="zapret",
        flow_profile=MODE,
        chat_channels="all",
        chat_text="192.0.2.1",
        chat_voice="192.0.2.2",
        chat_media="media.example 2001:db8::/64",
        chat_tcp="443",
        chat_text_udp="8000",
        chat_text_quic="4443",
        chat_voice_tcp="8443",
        chat_udp="443,9000",
        chat_voice_quic="5001",
        chat_media_tcp="443",
        chat_media_udp="9000",
        chat_media_quic="443",
        chat_discord="on",
        chat_bypass="UDP 2001:db8::2 443",
    )

    def test_all_transports_and_service_precedence(self) -> None:
        p = self.config.chat_policy()
        self.assertEqual((p.tcp, p.udp), ("443,8443", "443,4443,5001,8000,9000"))
        self.assertEqual(len(p.rules), 9)
        for ip, proto, port, host, outcome in (
            ("192.0.2.1", "UDP", 8000, "", "text"),
            ("192.0.2.1", "QUIC", 4443, "", "text"),
            ("192.0.2.1", "TCP", 443, "", "text"),
            ("192.0.2.2", "TCP", 8443, "", "voice"),
            ("192.0.2.2", "QUIC", 5001, "", "voice"),
            ("192.0.2.2", "UDP", 443, "", "voice"),
            ("198.51.100.1", "Discord/STUN", 9000, "", "voice"),
            ("198.51.100.1", "UDP", 9000, "", "direct"),
            ("192.0.2.2", "QUIC", 443, "edge.media.example", "media"),
            ("192.0.2.1", "TCP", 443, "notmedia.example", "text"),
            ("192.0.2.1", "TCP", 443, "media.example", "media"),
            ("2001:db8::1", "UDP", 9000, "", "media"),
            ("2001:db8::1", "QUIC", 443, "", "media"),
            ("2001:db8::2", "QUIC", 443, "media.example", "port_bypass"),
        ):
            with self.subTest(ip=ip, proto=proto, port=port, host=host):
                self.assertEqual(p.route(ip, proto, str(port), host), outcome)
        self.assertIn("P media QUIC 443", p.lists[2])
        self.assertIn("H media.example", p.lists[2])

    def test_dynamic_scopes_and_invalid_targets(self) -> None:
        media = Settings(chat_channels="media")
        self.assertFalse(media.chat_policy().fully_excluded())
        self.assertTrue(replace(media, exclude_ips="::/0 0.0.0.0/0").chat_policy().fully_excluded())
        self.assertFalse(
            replace(media, chat_bypass="UDP ::/0 443\nUDP 0.0.0.0/0 443")
            .chat_policy()
            .fully_excluded()
        )
        for cfg in (
            replace(media, chat_media_udp="443"),
            replace(media, chat_media_tcp="", chat_media_quic=""),
            replace(media, chat_media="https://bad.example"),
            replace(media, chat_media="999.0.0.1"),
            replace(media, chat_media="0.0.0.0/0"),
            replace(media, chat_media_quic="65536"),
        ):
            with self.subTest(cfg=cfg), self.assertRaises(ValueError):
                cfg.chat_policy()
        discord = Settings(chat_channels="voice", chat_discord="on")
        self.assertEqual(
            discord.chat_policy().route("2001:db8::1", "Discord/STUN", "50007"), "voice"
        )

    def test_quic_probe_requires_supported_h3_and_matching_quic_port(self) -> None:
        cfg = Settings(
            mode="zapret",
            flow_profile=MODE,
            chat_channels="media",
            chat_media="192.0.2.1",
            chat_media_tcp="",
            chat_media_quic="4443",
            chat_media_udp="443",
        )
        stop = threading.Event()
        with (
            patch("route_manager.diagnostic_routes.http3_available", return_value=True),
            patch(
                "route_manager.diagnostic_routes.http_sample", return_value=(206, 10, 8, "HTTP/3")
            ) as probe,
        ):

            def check(port: int) -> list[str]:
                target = Targets.parse("example.org", f"https://192.0.2.1:{port}/segment", "")
                rows = run_case(Case("test", cfg, active=True), target, stop, ROOT, ROOT, False)
                return [r.status for r in rows]

            self.assertNotIn("Успешно", check(443))
            probe.assert_not_called()
            self.assertIn("Успешно", check(4443))
            self.assertTrue(probe.call_args.kwargs["quic"])
            self.assertFalse(probe.call_args.kwargs["follow"])
            with patch("route_manager.diagnostic_routes.http3_available", return_value=False):
                self.assertIn("Не измерено", check(4443))
            probe.assert_called_once()

    def test_library_reads_a_real_six_field_record(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            lib = ChatLibrary(Path(tmp))
            original = Settings(chat_channels="text", chat_text="192.0.2.1")
            old = {k: getattr(original, k) for k in LEGACY_FIELDS}
            entry = lib.create("Test", "LAN", old)
            with closing(sqlite3.connect(lib.path)) as db, db:
                db.execute(
                    "UPDATE profiles SET rules=? WHERE id=?",
                    (protect(json.dumps(old).encode()), entry.id),
                )
            loaded = lib.load(entry)
            self.assertEqual(set(loaded), set(CHAT_FIELDS))
            self.assertEqual(Settings(**loaded).chat_policy().lists, (("192.0.2.1",), (), (), ()))
            entry = lib.update(entry, {k: getattr(self.config, k) for k in CHAT_FIELDS})
            self.assertEqual(Settings(**lib.load(entry)).chat_policy(), self.config.chat_policy())

    def test_editor_ports_apply_atomically_and_survive_restart(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.dict(os.environ, LOCALAPPDATA=tmp),
            patch("route_manager.zapret_gui.ZapretPanel.check_updates"),
        ):
            root = tk.Tk()
            try:
                app = App(root, Path(tmp) / "legacy", ROOT / "run.pyw")
                app.show_zapret()
                panel = app.zapret.chat
                app.zapret.pages.select(panel)
                root.update()
                panel.channels.set(CHANNELS["voice_media"])
                dlg = ChannelPortsDialog(panel, "voice")
                dlg.discord_ports()
                dlg.ports["QUIC"].set("70000")
                dlg.apply()
                self.assertTrue(dlg.error.get())
                self.assertFalse(panel.discord.get())
                dlg.ports["QUIC"].set("")
                dlg.apply()
                app.save_zapret()
                cfg = load_settings(app.settings_path)
                self.assertEqual(
                    (cfg.chat_channels, cfg.chat_discord, cfg.chat_udp),
                    ("voice_media", "on", "19294-19344,50000-50100"),
                )
                self.assertEqual(
                    cfg.chat_policy().route("192.0.2.1", "QUIC", "443", "edge.googlevideo.com"),
                    "media",
                )
            finally:
                for timer in root.tk.call("after", "info"):
                    root.after_cancel(timer)
                root.destroy()
