"""Exercise encrypted journal recovery and account privacy without real user data."""

import ctypes
import json
import os
import sys
import tempfile
import time
import tkinter as tk
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import FOLDER, PROFILE  # noqa: E402
from route_manager.config import load_settings, save_settings  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.incident_history import MAX_AGE, IncidentHistory  # noqa: E402
from route_manager.profiles import load_profiles, protect, save_profiles, template  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.session_log import LIMIT, MAX_BYTES, SessionLog  # noqa: E402
from route_manager.simple_mode import SimpleOptions  # noqa: E402
from route_manager.workspace import Workspace, offer_import  # noqa: E402


class JournalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))

    def test_abrupt_exit_and_private_interval(self) -> None:
        """Keep committed events even without a close marker and exclude private operations."""
        history = IncidentHistory(self.base, keep=False)
        journal = SessionLog(self.base, history.session, keep=True)
        journal.record("start", "both")
        attempt = Attempt(history, "tor", "live")
        attempt.fail(ctypes.WinError(5))
        attempt.finish()
        journal.record("failed", "tor", attempt.item)
        journal.record("https://private.invalid")
        journal.record("save", "token")
        saved = journal.path.read_bytes()
        self.assertNotIn(b"failed", saved)
        plain = protect(saved, decrypt=True)
        self.assertNotIn(b"private", plain)
        self.assertNotIn(b"token", plain)
        second = SessionLog(self.base, "b" * 16, keep=False)
        second.record("save")
        self.assertFalse(second.previous())
        self.assertEqual(saved, journal.path.read_bytes())
        second.set_enabled(True)
        lines = second.previous()
        self.assertEqual(len(lines), 3)
        self.assertIn("Zapret + Tor", lines[1])
        self.assertIn("Windows 5", lines[2])
        self.assertIn(history.session[:8].upper(), lines[2])
        second.set_enabled(False)
        second.record("save")
        second.set_enabled(True)
        self.assertNotIn(b"save", protect(second.path.read_bytes(), decrypt=True))
        system = SessionLog(self.base, "d" * 16, keep=True, admin=True)
        system.clear(keep=True)
        self.assertFalse(system.enabled)
        self.assertTrue(second.path.is_file())
        second.clear(keep=False)
        self.assertFalse(second.path.exists())
        self.assertFalse(SessionLog(self.base, "c" * 16, keep=True).previous())

    def test_expiration_and_rotation(self) -> None:
        """Bound storage by count, age, and bytes before decryption."""
        first = SessionLog(self.base, "a" * 16, keep=True)
        now = int(time.time())
        rows = [[now, "a" * 16, "tor", "ready", "", 0] for _ in range(LIMIT)]
        rows[0][0] = now - MAX_AGE - 1
        first.path.write_bytes(protect(json.dumps(rows).encode()))
        log = SessionLog(self.base, "b" * 16, keep=True)
        self.assertEqual(len(log.previous()), LIMIT - 1)
        log.record("save")
        self.assertEqual(len(log.previous()), LIMIT - 2)
        self.assertLess(log.path.stat().st_size, MAX_BYTES)
        with patch("route_manager.session_log.time.time", return_value=now + MAX_AGE + 60):
            self.assertFalse(SessionLog(self.base, "c" * 16, keep=True).previous())

    def test_invalid_or_unwritable_store(self) -> None:
        """Keep unreadable bytes intact until the user explicitly clears history."""
        log = SessionLog(self.base, "a" * 16, keep=True)
        for invalid in (b"corrupt", b"x" * (MAX_BYTES + 1), protect(b'[[1,"a","X","bogus","",0]]')):
            log.path.write_bytes(invalid)
            new = SessionLog(self.base, "b" * 16, keep=True)
            new.record("start", "tor")
            self.assertTrue(new.warning)
            self.assertFalse(new.enabled)
            self.assertEqual(log.path.read_bytes(), invalid)
            new.clear(keep=True)
            new.record("save")
            self.assertTrue(new.enabled)
        saved = log.path.read_bytes()
        with patch.object(Path, "replace", side_effect=PermissionError):
            new.record("close")
        self.assertTrue(new.warning)
        self.assertEqual(log.path.read_bytes(), saved)
        self.assertFalse(list(log.path.parent.glob("*.part")))


class RestartTests(unittest.TestCase):
    def test_custom_settings_and_log_after_restart(self) -> None:
        """Reload a real desktop after explicit saves and independent WPF edits."""
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(base)))
        data = base / PROFILE
        self.assertNotEqual(PROFILE, FOLDER)
        self.assertEqual(FOLDER, "FLURUX")
        path = data / "settings.json"
        custom = replace(
            load_settings(path),
            mode="tor",
            tor=str(base / "Custom" / "tor.exe"),
            target="https://private.invalid",
            transport="snowflake",
            socks_port="19443",
            webtunnel_bridges="private-bridge-one",
            obfs4_bridges="private-bridge-two",
            snowflake_bridges="private-bridge-three",
            youtube_quality="1080",
            domains="private.invalid",
            exclude_domains="exclude.invalid",
            tcp_ports="443,8443",
            recovery_mode="auto",
            motion="reduced",
            diagnostic_history="on",
        )
        save_settings(path, custom)
        profiles = [template("ssh_single"), template("dns_catalog")]
        save_profiles(data / "profiles.dpapi", profiles)
        with patch("route_manager.workspace.messagebox.askyesno") as ask:
            save_settings(base / "FLURUX Dev" / "settings.json", replace(custom, exit_country="US"))
            offer_import(None)  # type: ignore[arg-type]
            ask.assert_not_called()
        expected = SimpleOptions(
            route="both",
            bridge="snowflake",
            profile="Баланс",
            services="youtube",
            voice=False,
            watch=True,
            remember=False,
            quic=False,
        )
        for iteration in range(3):
            root = tk.Tk()
            root.withdraw()
            try:
                app = App(root, base / "none", ROOT / "run.pyw")
                app.hosted = True
                view = Workspace(app)
                if iteration == 0:
                    for key, value in (
                        ("route", "Zapret-FLURUX + Tor"),
                        ("services", "Только YouTube"),
                        ("profile", "Баланс"),
                        ("bridge", "Встроенный мост Snowflake"),
                        ("watch", "on"),
                        ("voice", "off"),
                        ("quic", "off"),
                        ("remember", "off"),
                        ("region", "Германия"),
                        ("mode", "off"),
                        ("motion", "off"),
                    ):
                        view.execute(key, value)
                    with patch("route_manager.gui.messagebox.showerror") as error:
                        app.save()
                        error.assert_not_called()
                    app._log("tor", "private-bridge-four")
                    app.session_log.record("close")
                else:
                    self.assertFalse(app.dashboard_simple)
                    self.assertEqual(app.simple.options(), expected)
                    self.assertEqual(app.exit_country, "DE")
                    self.assertEqual(app.motion.preference, "off")
                    current = app._settings_snapshot()
                    for field in (
                        "target",
                        "tor",
                        "transport",
                        "socks_port",
                        "webtunnel_bridges",
                        "obfs4_bridges",
                        "snowflake_bridges",
                        "youtube_quality",
                        "domains",
                        "exclude_domains",
                        "tcp_ports",
                        "recovery_mode",
                    ):
                        self.assertEqual(getattr(current, field), getattr(custom, field), field)
                    self.assertEqual(load_profiles(data / "profiles.dpapi"), profiles)
                    display = app.journal.get("1.0", "end-1c")
                    self.assertNotIn("private", display)
                    if iteration == 1:
                        self.assertIn("Настройки сохранены", display)
                        self.assertIn("Сеанс завершён", display)
                        app.clear_log()
                    else:
                        self.assertNotIn("Настройки сохранены", display)
                self.assertNotIn(b"private", path.read_bytes())
                self.assertTrue(app.incidents.flush())
            finally:
                for task in root.tk.call("after", "info"):
                    root.after_cancel(task)
                root.destroy()
