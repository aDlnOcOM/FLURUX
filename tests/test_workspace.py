"""Compatibility between the Dev dashboard and the live Windows editors."""

import json
import os
import sys
import tempfile
import tkinter as tk
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.config import load_settings, save_settings  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.profiles import STRATEGIES, load_profiles, save_profiles, template  # noqa: E402
from route_manager.workspace import Workspace, import_previous, parse  # noqa: E402


class MigrationTests(unittest.TestCase):
    def test_import_encrypted_profiles(self) -> None:
        """Preserve all strategy IDs and leave both original encrypted files untouched."""
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old, new = base / "FLURUX", base / "FLURUX Dev"
        path = old / "settings.json"
        save_settings(path, replace(load_settings(path), exit_country="DE", motion="off"))
        entries = [template(key) for key in STRATEGIES]
        save_profiles(old / "profiles.dpapi", entries)
        snapshot = {item: item.read_bytes() for item in old.iterdir()}
        import_previous(old, new)
        self.assertEqual(load_settings(new / "settings.json").exit_country, "DE")
        self.assertEqual(load_profiles(new / "profiles.dpapi"), entries)
        self.assertEqual(snapshot, {item: item.read_bytes() for item in old.iterdir()})
        with self.assertRaises(FileExistsError):
            import_previous(old, new)

    def test_bad_profile(self) -> None:
        """Reject a corrupt source before committing either new file."""
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (base / "profiles.dpapi").write_bytes(b"invalid")
        with self.assertRaises((ValueError, OSError)):
            import_previous(base, base / "copy")
        self.assertFalse((base / "copy/settings.json").exists())

    def test_channel(self) -> None:
        """Require two strings and enforce the frame bound."""
        self.assertEqual(parse(b'["open","dns"]\n'), ("open", "dns"))
        for data in (
            b'["open"]\n',
            b'["open",{}]\n',
            b'["a","b"]',
            b'["x","' + b"x" * 2048 + b'"]\n',
        ):
            with self.assertRaises(ValueError):
                parse(data)


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(base)))
        self.root = tk.Tk()
        self.root.geometry("+5000+5000")
        self.root.withdraw()
        self.addCleanup(self.finish)
        self.app = App(self.root, base / "none", ROOT / "run.pyw")
        self.app.hosted = True
        self.view = Workspace(self.app)

    def finish(self) -> None:
        """Clean pending callbacks before destroying the Tcl interpreter."""
        for task in self.root.tk.call("after", "info"):
            self.root.after_cancel(task)
        self.root.destroy()

    def test_editor_navigation(self) -> None:
        """Reach each underlying page and return without disconnecting."""
        self.view.execute("mode", "off")
        for key, name in (
            ("cascade", "Каскады"),
            ("connection", "Подключение"),
            ("zapret", "Zapret"),
            ("flurux", "Zapret-FLURUX"),
            ("settings", "Настройки"),
            ("mesh", "Mesh"),
            ("dns", "База DNS"),
            ("log", "Журнал"),
            ("tests", "Тесты"),
            ("help", "Справка"),
        ):
            with self.subTest(name=name):
                self.view.execute("open", key)
                self.root.update()
                tabs = self.app.help.tabs
                self.assertEqual(tabs.tab(tabs.select(), "text"), name)
                self.app.dismiss()
                self.assertFalse(self.app.closing)
                self.assertEqual(self.root.state(), "withdrawn")
        self.view.execute("open", "simple")
        self.assertFalse(self.view.snapshot()["simple"])
        self.view.execute("open", "backup")
        self.assertTrue(self.app.backup.winfo_manager())

    def test_route_lifecycle(self) -> None:
        """Check the same user controls as the shipped window without changing the network."""
        self.view.execute("route", "Zapret-FLURUX")
        self.view.execute("services", "Только YouTube")
        self.view.execute("profile", "Баланс")
        self.view.execute("quic", "off")
        self.view.execute("open", "cascade")
        self.app.dismiss()
        self.app.simple.refresh()
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=True),
            patch.object(self.app, "start") as start,
        ):
            self.view.execute("start", "")
            start.assert_called_once()
            draft = start.call_args.args[0]
            self.assertEqual(draft.mode, "zapret")
            self.assertFalse(json.loads(draft.flurux_options)["quic"])
            self.app.simple.request = draft
        self.view.execute("stop", "")
        self.assertIsNone(self.app.simple.request)
        self.app.simple.refresh()
        self.assertFalse(self.view.snapshot()["active"])
        with self.assertRaises(ValueError):
            self.view.execute("stop", "")

    def test_private_fields(self) -> None:
        """Prevent exporting editor secrets or forwarding arbitrary requests."""
        self.app.bridge_sets["obfs4"] = "PRIVATE-BRIDGE"
        self.app.advanced.current["password"] = "PRIVATE-CREDENTIAL"
        text = json.dumps(self.view.snapshot())
        self.assertNotIn("PRIVATE", text)
        for operation, value in (
            ("open", "../../run.pyw"),
            ("route", "evil"),
            ("exec", "cmd.exe"),
            ("region", "ZZ"),
        ):
            with self.assertRaises(ValueError):
                self.view.execute(operation, value)
        self.app.admin = True
        with self.assertRaises(PermissionError):
            Workspace(self.app)
