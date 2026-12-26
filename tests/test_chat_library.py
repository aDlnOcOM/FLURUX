"""Regressions for game/network presets, Windows-account storage and effective IP scope."""

# ruff: noqa: E402
import ipaddress
import os
import sys
import tempfile
import tkinter as tk
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import game_chat
from route_manager.config import Settings, load_settings, prepare_zapret, save_settings
from route_manager.game_chat_profiles import CHAT_FIELDS, ChatLibrary
from route_manager.gui import App


class ChatLibraryTests(unittest.TestCase):
    base = Settings(
        flow_profile=game_chat.MODE,
        chat_channels="both",
        chat_text="198.51.100.0/24",
        chat_voice="2001:db8:ab::/64",
        chat_bypass="198.51.100.1",
        chat_tcp="443",
        chat_udp="55000-55100",
    )

    def rules(self) -> dict[str, str]:
        """Read only the fields that a game profile owns."""
        return {key: getattr(self.base, key) for key in CHAT_FIELDS}

    def test_encrypted_storage_and_stale_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            one, two = ChatLibrary(Path(tmp)), ChatLibrary(Path(tmp))
            self.assertEqual(one.entries(), [])
            local = one.create("  ExampleGame  ", "HomeISP", self.rules())
            mobile = two.create("ExampleGame", "MobileISP", self.rules())
            self.assertEqual(two.load(local), self.rules())
            for secret in ("ExampleGame", "HomeISP", self.base.chat_voice, self.base.chat_udp):
                self.assertNotIn(secret.encode(), one.path.read_bytes())
            with self.assertRaisesRegex(ValueError, "существует"):
                one.create("examplegame", "homeisp", self.rules())
            with self.assertRaises(ValueError):
                one.create("Bad", "", self.rules() | {"exclude_ips": "0.0.0.0/0"})
            updated = one.update(local, self.rules() | {"chat_tcp": "8443"})
            for action in (
                lambda: two.load(local),
                lambda: two.update(local, self.rules()),
                lambda: two.remove(local),
            ):
                with self.assertRaisesRegex(ValueError, "другом окне"):
                    action()
            self.assertEqual(two.load(updated)["chat_tcp"], "8443")
            two.remove(updated)
            self.assertEqual(one.entries(), [mobile])
            general = one.create("ExampleGame", "", self.rules())
            self.assertEqual(general.network, "Любая сеть")
            self.assertNotEqual(general.id, local.id)

    def test_concurrent_duplicate_name_saves_once(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:

            def attempt(index: int) -> bool:
                try:
                    ChatLibrary(Path(tmp)).create("Одна игра", "Дом", self.rules())
                except ValueError as exc:
                    self.assertIn("существует", str(exc))
                    return False
                return True

            with ThreadPoolExecutor(max_workers=4) as pool:
                self.assertEqual(sum(pool.map(attempt, range(4))), 1)

    def test_coverage_matches_individual_decisions_and_ipv6_limits(self) -> None:
        policy = replace(
            self.base,
            chat_channels="both",
            chat_text="192.0.2.0/28 192.0.2.4/30 192.0.2.32/29",
            chat_voice="::/127 8000::/1",
            chat_bypass="192.0.2.0/30 192.0.2.32/30 192.0.2.34/31 ::/128 8000::/1",
            exclude_ips="192.0.2.4/31 192.0.2.8/29",
        ).chat_policy()
        v4, v6 = policy.coverage()
        self.assertEqual((v4.total, v4.excluded, v4.example), (24, 18, "192.0.2.0"))
        self.assertEqual(
            (v6.total, v6.excluded, v6.example), ((1 << 127) + 2, (1 << 127) + 1, "::")
        )
        nets = ["192.0.2.0/28", "192.0.2.32/29"]
        self.assertEqual(
            v4.total - v4.excluded,
            sum(
                policy.route(str(ip), "TCP", "443") == "text"
                for net in nets
                for ip in ipaddress.ip_network(net)
            ),
        )

    def test_union_of_exclusions_stops_only_a_fully_shadowed_launch(self) -> None:
        cfg = replace(
            self.base,
            chat_bypass="198.51.100.0/25 2001:db8:ab::/64",
            exclude_ips="198.51.100.128/25",
        )
        with (
            patch("route_manager.config.program_files", return_value=Path(".")),
            patch("route_manager.config.flowseal_install.chat_ready", return_value=True) as ready,
        ):
            with self.assertRaisesRegex(ValueError, "Все адреса"):
                prepare_zapret(cfg)
            ready.assert_not_called()
            result = prepare_zapret(replace(cfg, exclude_ips="198.51.100.128/26"))
            self.assertEqual(result.strategy, "chat200")

    def test_library_flow_preserves_legacy_draft_and_active_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            legacy = Path(tmp) / "legacy"
            save_settings(legacy / "settings.json", self.base)
            root = tk.Tk()
            try:
                with patch("route_manager.gui.PROFILE", "FLURUX"):
                    app = App(root, legacy, ROOT / "run.pyw")
                app.show_zapret()
                chat = app.zapret.chat
                shelf = chat.library

                def show(page: tk.Widget) -> None:
                    chat.pages.select(page)
                    root.update()

                show(shelf)
                self.assertEqual(chat.values(), self.rules())
                shelf.game.set("Game")
                shelf.network.set("Home")
                shelf.create()
                home = shelf.store.entries()[0]
                other = self.rules() | {"chat_voice": "2001:db8:ff::/64"}
                mobile = shelf.store.create("Game", "Mobile", other)
                shelf.refresh(mobile.id)
                app.running_settings = self.base
                with patch.object(app, "start_zapret") as start:
                    shelf.open()
                    self.assertEqual(chat.values(), other)
                    self.assertEqual(app.running_settings, self.base)
                    self.assertEqual(load_settings(app.settings_path), self.base)
                    start.assert_not_called()
                    show(shelf)
                    shelf.undo()
                    self.assertEqual(chat.values(), self.rules())
                show(chat.coverage_page)
                items = chat.coverage_table.get_children()
                self.assertEqual(len(items), 2)
                chat.coverage_table.selection_set(items[0])
                root.update()
                self.assertIn("255", chat.coverage_note.get())
                app.zapret.pages.select(app.zapret.route)
                root.update()
                app.zapret.excluded_ips.insert("1.0", "198.51.100.0/24")
                app.zapret.pages.select(chat)
                root.update()
                first = chat.coverage_table.get_children()[0]
                self.assertEqual(chat.coverage_table.set(first, "status"), "Всё исключено")
                app.zapret.excluded_ips.delete("1.0", "end")
                show(shelf)
                shelf.refresh(home.id)
                shelf.open()
                shelf.store.update(home, other)
                show(shelf)
                with patch("route_manager.game_chat_gui.messagebox.askyesno", return_value=True):
                    shelf.update_profile()
                self.assertIn("другом окне", app.zapret.notice.get())
                latest = next(p for p in shelf.store.entries() if p.id == home.id)
                self.assertEqual(shelf.store.load(latest), other)
                shelf.open()
                app.save_zapret()
                self.assertEqual(load_settings(app.settings_path).chat_voice, other["chat_voice"])
                self.assertEqual(
                    load_settings(app.settings_path).exclude_ips, self.base.exclude_ips
                )
            finally:
                for timer in root.tk.call("after", "info"):
                    root.after_cancel(timer)
                root.destroy()
