"""Regressions for port-scoped direct routes in the editor, coverage report and worker."""

# ruff: noqa: E402
import ipaddress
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
from route_manager import game_chat
from route_manager.config import Settings, load_settings, prepare_zapret
from route_manager.diagnostic_routes import catalogue, run_case
from route_manager.diagnostics import Targets
from route_manager.game_chat_gui import PortExceptionDialog
from route_manager.gui import App


class PortExceptionTests(unittest.TestCase):
    base = Settings(
        flow_profile=game_chat.MODE,
        chat_channels="both",
        chat_voice="192.0.2.0/29 2001:db8::/126",
        chat_text="192.0.2.0/29",
        chat_tcp="50000-50006",
        chat_udp="50000-50006",
        chat_bypass="192.0.2.0\nUDP 192.0.2.0/30 50000,50003-50004\nUDP 192.0.2.0/29 50004-50005\nTCP 192.0.2.4/30 50003\nUDP 2001:db8::/127 50006",
        exclude_ips="192.0.2.7",
    )

    def test_canonical_wire_and_existing_lists(self) -> None:
        cfg = replace(
            self.base,
            chat_bypass="\ufeff# comment\n192.0.2.1;192.0.2.2\n udp 2001:0db8::1/128 0053,54-55 # voice\nUDP 2001:db8::1 53-55",
        )
        policy = cfg.chat_policy()
        self.assertEqual(
            policy.lists[2:], (("UDP 2001:db8::1 53-55",), ("192.0.2.1", "192.0.2.2", "192.0.2.7"))
        )
        self.assertFalse(replace(cfg, chat_bypass="192.0.2.1,192.0.2.2").chat_policy().lists[2])
        for raw in (
            "UDP 192.0.2.1",
            "TCP 192.0.2.1 3-1",
            "UDP 192.0.2.1 --new",
            "TCP ::1%3 1",
            "UDP 192.0.2.1/24 5",
            "UDP 192.0.2.1 53 55",
        ):
            with self.subTest(raw=raw), self.assertRaisesRegex(ValueError, "строке 2"):
                replace(cfg, chat_bypass="# example\n" + raw).chat_policy()
        with self.assertRaisesRegex(ValueError, "64"):
            replace(
                cfg, chat_bypass="\n".join(f"UDP 192.0.2.{i} 53" for i in range(65))
            ).chat_policy()

    def test_scope_matches_expected_endpoints_across_overlaps(self) -> None:
        policy = self.base.chat_policy()
        rows = policy.coverage()

        def contains(ports: str, p: int) -> bool:
            low, _, high = ports.partition("-")
            return int(low) <= p <= int(high or low)

        for proto, channel, network in (
            ("TCP", "Текст", "192.0.2.0/29"),
            ("UDP", "Голос", "192.0.2.0/29"),
            ("UDP", "Голос", "2001:db8::/126"),
        ):
            net = ipaddress.ip_network(network)
            for port in range(50000, 50007):
                selected = [
                    r
                    for r in rows
                    if r.channel == channel and r.family == net.version and contains(r.ports, port)
                ]
                self.assertEqual(len(selected), 1)
                row = selected[0]
                blocked = []
                for index, addr in enumerate(net):
                    if net.version == 6:
                        direct = port == 50006 and index < 2
                    else:
                        direct = (
                            index in (0, 7)
                            or (proto == "TCP" and index >= 4 and port == 50003)
                            or (
                                proto == "UDP"
                                and (
                                    port in (50004, 50005) or (index < 4 and port in (50000, 50003))
                                )
                            )
                        )
                    route = policy.route(str(addr), proto, str(port))
                    self.assertEqual(
                        route in ("port_bypass", "bypass"), direct, (addr, proto, port)
                    )
                    if direct:
                        blocked.append(str(addr))
                self.assertEqual((row.total, row.excluded), (net.num_addresses, len(blocked)))
                if blocked:
                    self.assertIn(row.example, blocked)
                else:
                    self.assertEqual(row.example, "")

    def test_complete_shadow_requires_all_enabled_ports(self) -> None:
        cfg = replace(
            self.base,
            chat_channels="voice",
            chat_voice="2001:db8::/64",
            chat_udp="1,65534-65535",
            chat_bypass="UDP ::/0 1,65535\nUDP 2001:db8::/64 65534",
        )
        with (
            patch("route_manager.config.program_files", return_value=Path(".")),
            patch("route_manager.config.flowseal_install.chat_ready", return_value=True) as ready,
        ):
            with self.assertRaisesRegex(ValueError, "Все адреса"):
                prepare_zapret(cfg)
            ready.assert_not_called()
            partial = replace(cfg, chat_bypass="UDP ::/0 1,65535")
            self.assertEqual(prepare_zapret(partial).lists[2], ("UDP ::/0 1,65535",))
            self.assertEqual(partial.chat_policy().route("2001:db8::abcd", "UDP", "65534"), "voice")

    def test_excluded_udp_port_does_not_start_probe(self) -> None:
        case = catalogue(replace(self.base, chat_channels="voice"), [], "selected")[0]
        targets = Targets.parse("example.org", "", "192.0.2.2:50003")
        with (
            patch("route_manager.diagnostic_routes.basic_session") as session,
            patch("route_manager.diagnostic_routes.stun", return_value=(20, 1, 0)) as probe,
        ):
            args = threading.Event(), Path(), Path(), False
            rows = run_case(case, targets, *args)
            self.assertEqual(rows[0].status, "Нужна цель")
            session.assert_not_called()
            probe.assert_not_called()
            rows = run_case(case, replace(targets, udp_port=50002), *args)
            self.assertEqual(rows[0].udp_ms, 20)
            probe.assert_called_once()

    def test_editor_dialog_and_library_round_trip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            root = tk.Tk()
            try:
                app = App(root, Path(tmp), ROOT / "run.pyw")
                app.show_zapret()
                chat = app.zapret.chat
                app.zapret.pages.select(chat)
                root.update()
                chat.boxes["chat_voice"].insert("1.0", "192.0.2.0/24")
                chat.boxes["chat_bypass"].insert("1.0", "# Existing comment")
                dlg = PortExceptionDialog(chat)
                dlg.network.set("192.0.2.9")
                dlg.transport.set("UDP")
                dlg.ports.set("70000")
                dlg.apply()
                self.assertTrue(dlg.winfo_exists())
                self.assertTrue(dlg.error.get())
                dlg.ports.set("50005-50008")
                dlg.apply()
                raw = chat.values()["chat_bypass"]
                self.assertEqual(raw, "# Existing comment\nUDP 192.0.2.9 50005-50008")
                with self.assertRaises(ValueError):
                    chat.add_exception("udp", "192.0.2.9", "50005-50008")
                chat.host.set("192.0.2.9")
                chat.port.set("50005")
                chat.preview()
                self.assertIn("по порту", chat.result.get())
                chat.port.set("50009")
                chat.preview()
                self.assertIn("Голос", chat.result.get())
                chat.library.game.set("Test")
                chat.library.create()
                saved = chat.library.store.entries()[0]
                self.assertEqual(chat.library.store.load(saved)["chat_bypass"], raw)
                app.save_zapret()
                self.assertEqual(load_settings(app.settings_path).chat_bypass, raw)
            finally:
                for timer in root.tk.call("after", "info"):
                    root.after_cancel(timer)
                root.destroy()
