"""Offline setup and repair tests for local encrypted FLURUX settings."""

import ctypes
import json
import os
import sys
import tempfile
import tkinter as tk
import tomllib
from dataclasses import replace
from pathlib import Path
from tkinter import ttk
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import PROFILE  # noqa: E402
from route_manager.config import Settings, load_settings, save_settings  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402
from route_manager.gui import App, SettingsReadError  # noqa: E402
from route_manager.setup_gui import recover_settings  # noqa: E402
from route_manager.setup_guide import Guide, restore_copy  # noqa: E402
from route_manager.simple_mode import SimpleOptions  # noqa: E402
from route_manager.theme import VERSION  # noqa: E402

PROFILES = {MODE: "Zapret-FLURUX", "general": "General"}


class GuideTests(TestCase):
    def test_desktop_version_matches_installer_and_setup_history(self) -> None:
        with (ROOT / "pyproject.toml").open("rb") as project:
            self.assertEqual(VERSION, tomllib.load(project)["project"]["version"])
        profile = Settings(setup_history=json.dumps({"app": "0.7.0", "answers": {}}))
        guide = Guide(profile, VERSION, PROFILES, existing=True)
        self.assertEqual(guide.previous, "0.7.0")
        updated = guide.confirmed()
        self.assertEqual(json.loads(updated.setup_history)["app"], VERSION)
        self.assertEqual(replace(updated, setup_history=profile.setup_history), profile)

    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "settings.json"

    def test_clean_setup_is_adaptive_and_only_final_branch_is_written(self) -> None:
        old = load_settings(self.path)
        model = Guide(old, VERSION, PROFILES, existing=False)
        self.assertEqual(
            [q.key for q in model.visible(all_items=False)],
            ["dumb_mode", "simple.route", "exit_country"],
        )
        model.values.update(
            {
                "exit_country": "DE",
                "simple.route": "zapret",
                "simple.watch": "on",
                "youtube_opening": "profile",
            }
        )
        self.assertIn("youtube_quality", [q.key for q in model.relevant()])
        self.assertIn("recovery_mode", [q.key for q in model.relevant()])
        self.assertEqual(model.values["recovery_mode"], "confirm")
        self.assertIn(
            "simple.voice", [q.key for q in model.visible(all_items=False, search="ГОЛОС")]
        )
        model.values.update(
            {"youtube_backup": "auto", "youtube_quality": "2160", "simple.services": "discord"}
        )
        self.assertFalse(any(q.key.startswith("youtube") for q in model.relevant()))
        self.assertFalse(self.path.exists())
        new = model.save(self.path)
        self.assertEqual(new.exit_country, old.exit_country)
        self.assertEqual(new.youtube_quality, old.youtube_quality)
        self.assertEqual(new.youtube_backup, old.youtube_backup)
        self.assertEqual(
            SimpleOptions.read(new.simple_options),
            SimpleOptions(route="zapret", watch=True, services="discord"),
        )
        self.assertEqual(load_settings(self.path), new)
        self.assertEqual(json.loads(self.path.read_bytes())["version"], 2)
        self.assertNotIn("simple.services", self.path.read_text())
        self.assertEqual(json.loads(new.setup_history)["app"], VERSION)

    def test_legacy_upgrade_preserves_previous_profile_settings_and_manual_overrides(self) -> None:
        old = Settings(
            simple_options=SimpleOptions(route="both", watch=True).encode(),
            flurux_options=Policy(method="overlap", watch=True).encode(),
            exit_country="US",
            youtube_pair="FLX1-" + "ad" * 32,
            webtunnel_bridges="private bridge",
            noise_profiles='{"private":1}',
        )
        legacy = {
            k: getattr(old, k)
            for k in (
                "simple_options",
                "flurux_options",
                "exit_country",
                "webtunnel_bridges",
                "noise_profiles",
            )
        }
        self.path.write_text(json.dumps(legacy))
        migrated = load_settings(self.path)
        model = Guide(migrated, "0.7.0", PROFILES, existing=True)
        self.assertEqual(
            {q.key for q in model.visible(all_items=False)},
            {"recovery_mode", "youtube_backup", "youtube_opening"},
        )
        self.assertNotIn("private", model.summary())
        profile = self.folder / "profiles.dpapi"
        profile.write_bytes(b"other-profile")
        new = model.save(self.path)
        self.assertEqual(replace(new, setup_history="{}"), migrated)
        self.assertEqual(profile.read_bytes(), b"other-profile")
        self.assertEqual(Guide(new, "0.7.0", PROFILES, existing=True).visible(all_items=False), [])
        manual = replace(
            new, recovery_mode="protect", exit_country="DE", youtube_pair=old.youtube_pair
        )
        save_settings(self.path, manual)
        skipped = Guide(manual, "3.0.0", PROFILES, existing=True)
        self.assertIn("Беречь Discord", skipped.summary())
        self.assertIn("изменено в параметрах", skipped.summary())
        self.assertEqual(skipped.visible(all_items=False), [])
        skipped.items = tuple(
            replace(q, revision=4) if q.key == "recovery_mode" else q for q in skipped.items
        )
        self.assertEqual([q.key for q in skipped.visible(all_items=False)], ["recovery_mode"])
        result = skipped.save(self.path)
        self.assertEqual(replace(result, setup_history=manual.setup_history), manual)
        self.assertNotIn(old.youtube_pair, result.setup_history)

    def test_manual_drafts_do_not_save_unrelated_live_edits(self) -> None:
        old = Settings(
            dumb_mode="off",
            mode="zapret",
            flow_profile=MODE,
            flurux_options=Policy(method="auto").encode(),
        )
        live = replace(old, flurux_options=Policy(method="auto", tcp_limit="19").encode())
        guide = Guide(old, VERSION, PROFILES, existing=True, live=live)
        guide.values.update({"full.watch": "on", "recovery_mode": "protect"})
        result = guide.confirmed()
        self.assertEqual(Policy.read(result.flurux_options), Policy(method="auto", watch=True))
        self.assertEqual(result.simple_options, old.simple_options)
        self.assertEqual(result.recovery_mode, "protect")

    def test_concurrent_edits_and_recovery_never_replace_a_damaged_source_with_defaults(
        self,
    ) -> None:
        old = load_settings(self.path)
        model = Guide(old, VERSION, PROFILES, existing=False)
        save_settings(self.path, replace(old, exit_country="FR"))
        with self.assertRaises(ValueError):
            model.save(self.path)
        self.assertEqual(load_settings(self.path).exit_country, "FR")
        broken = b'{"protected":null}'
        self.path.write_bytes(broken)
        source = self.folder / "backup.json"
        for value in (
            "{}",
            '{"protected":25}',
            '{"simple_options":"bad"}',
            '{"profile":"foreign"}',
            '{"mode":false}',
        ):
            source.write_text(value)
            with self.assertRaises(ValueError):
                restore_copy(self.path, source)
            self.assertEqual(self.path.read_bytes(), broken)
        for key, raw in (
            ("tor_scope", '{"mode":"device","include":{},"exclude":{}}'),
            ("tor_video", '{"priority":"invalid"}'),
            ("tor_video", "{}"),
            ("tor_recheck", "yes"),
            ("transport", "unknown"),
            ("socks_port", "100000"),
        ):
            save_settings(source, Settings(**{key: raw}))
            with self.assertRaises(ValueError):
                restore_copy(self.path, source)
            self.assertEqual(self.path.read_bytes(), broken)
            self.assertFalse(list(self.path.parent.glob("settings-unreadable-*.bak")))
        save_settings(source, old)
        original = source.read_bytes()
        archive = restore_copy(self.path, source)
        assert archive
        self.assertEqual(archive.read_bytes(), broken)
        self.assertEqual(source.read_bytes(), original)
        self.assertEqual(load_settings(self.path), old)


class SetupDesktopTests(TestCase):
    def setUp(self) -> None:
        self.temp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(self.temp)))
        self.root = tk.Tk()
        self.errors: list[BaseException] = []
        self.root.report_callback_exception = lambda exc, value, tb: self.errors.append(value)
        self.addCleanup(self.cleanup_window)

    def cleanup_window(self) -> None:
        """Dispose timers and report any exception raised by a Tk binding."""
        for task in self.root.tk.call("after", "info"):
            self.root.after_cancel(task)
        self.root.destroy()
        self.assertFalse(self.errors, self.errors)

    def app(self) -> App:
        """Build the real desktop without starting network jobs."""
        return App(self.root, self.temp / "legacy", ROOT / "run.pyw")

    def test_unreadable_settings_abort_before_defaults_or_callbacks(self) -> None:
        path = self.temp / PROFILE / "settings.json"
        path.parent.mkdir()
        for bad in (
            b"{",
            b'{"protected":false}',
            b'{"simple_options":"bad"}',
            b'{"flurux_options":"broken"}',
        ):
            path.write_bytes(bad)
            with self.assertRaises(SettingsReadError):
                self.app()
            self.assertEqual(path.read_bytes(), bad)

    def test_recovery_screen_restores_selected_copy_before_loading_the_app(self) -> None:
        path = self.temp / PROFILE / "settings.json"
        path.parent.mkdir()
        path.write_bytes(b"damaged")
        source = self.temp / "settings-backup.json"
        save_settings(source, Settings(exit_country="DE"))

        def choose_copy() -> None:
            for frame in self.root.winfo_children():
                for row in frame.winfo_children():
                    for button in row.winfo_children():
                        if isinstance(button, ttk.Button) and "копию" in button.cget("text"):
                            button.invoke()
                            return

        with patch("route_manager.setup_gui.filedialog.askopenfilename", return_value=str(source)):
            self.root.after_idle(choose_copy)
            timeout = self.root.after(
                2000, lambda: self.root.tk.eval(self.root.protocol("WM_DELETE_WINDOW"))
            )
            self.assertTrue(recover_settings(self.root, path))
            self.root.after_cancel(timeout)
        app = self.app()
        self.assertEqual(app.exit_country, "DE")
        self.assertEqual(
            next(path.parent.glob("settings-unreadable-*.bak")).read_bytes(), b"damaged"
        )

    def test_upgrade_with_manual_edits_goes_to_review_without_repeating_questions(self) -> None:
        path = self.temp / PROFILE / "settings.json"
        saved = Guide(Settings(), "0.6.0", PROFILES, existing=False).confirmed()
        save_settings(path, replace(saved, exit_country="DE"))
        app = self.app()
        app.guide.open(automatic=True)
        self.root.update()
        self.assertTrue(app.guide.reviewing)
        self.assertIn("Германия", app.guide.report.get("1.0", "end"))
        self.assertIn("изменено в параметрах", app.guide.report.get("1.0", "end"))
        app.guide.next.invoke()
        self.assertEqual(load_settings(path).exit_country, "DE")
        self.assertEqual(json.loads(load_settings(path).setup_history)["app"], VERSION)

    def test_first_launch_cancel_keyboard_commit_and_same_build_repair(self) -> None:
        app = self.app()
        self.root.geometry("800x590")
        guide = app.guide
        guide.open(automatic=True)
        self.root.update()
        self.assertTrue(guide.winfo_ismapped())
        self.assertTrue(app.mode_switch.instate(["disabled"]))
        guide.choice.focus_force()
        self.root.update()
        guide.choice.event_generate("<Return>")
        self.root.update()
        assert guide.current
        self.assertEqual(guide.current.key, "simple.route")
        guide.choice.current(1)
        guide.choice.event_generate("<<ComboboxSelected>>")
        self.assertEqual(app.simple.options().route, "tor")
        guide.choice.event_generate("<Escape>")
        self.root.update()
        self.assertFalse(guide.winfo_ismapped())
        self.assertFalse(app.settings_path.exists())
        self.assertTrue(app.mode_switch.instate(["!disabled"]))
        app.simple.guide_button.invoke()
        self.root.update()
        self.assertTrue(guide.winfo_ismapped())
        guide.query.set("Задача")
        guide.choice.current(1)
        guide.choice.event_generate("<<ComboboxSelected>>")
        guide.query.set("автоповтор")
        guide.choice.current(0)
        guide.choice.event_generate("<<ComboboxSelected>>")
        guide.query.set("Восстановление")
        guide.choice.current(1)
        guide.choice.event_generate("<<ComboboxSelected>>")
        guide.query.set("нет такого параметра")
        self.assertTrue(guide.next.instate(["disabled"]))
        guide.summary.invoke()
        self.root.update()
        self.assertIn("Беречь Discord", guide.report.get("1.0", "end"))
        self.assertFalse(app.settings_path.exists())
        guide.back.invoke()
        guide.summary.invoke()
        guide.next.invoke()
        self.root.update()
        saved = load_settings(app.settings_path)
        self.assertEqual(saved.recovery_mode, "protect")
        self.assertEqual(app.simple.options().route, "zapret")
        self.assertTrue(app.simple.options().watch)
        self.assertEqual(app._settings_snapshot().setup_history, saved.setup_history)
        self.assertFalse(guide.winfo_ismapped())
        guide.open(automatic=True)
        self.assertFalse(guide.winfo_manager())
        self.assertFalse(app.pending)
        app.mode_switch.invoke()
        app.guide_button.invoke()
        self.root.update()
        self.assertTrue(guide.winfo_ismapped())

    def test_compact_layout_with_large_windows_text(self) -> None:
        self.root.tk.call("tk", "scaling", 2.0)
        app = self.app()
        # WindowBar also handles WM_GETMINMAXINFO, independent of Tk's minimum.
        app.chrome.minimum = (800, 590)
        self.root.minsize(800, 590)
        guide = app.guide
        guide.open(automatic=True)
        self.root.update()
        self.assertTrue(app.chrome.hwnd)
        ctypes.windll.user32.SetWindowPos(app.chrome.hwnd, None, 0, 0, 800, 590, 0x16)
        self.root.update()
        self.assertEqual((self.root.winfo_width(), self.root.winfo_height()), (800, 590))
        for widget in (
            guide.search,
            guide.choice,
            guide.next,
            guide.cancel,
            guide.back,
            guide.summary,
            guide.explanation,
        ):
            self.assertTrue(widget.winfo_ismapped(), widget)
            self.assertGreater(widget.winfo_height(), 8)
            self.assertLessEqual(
                widget.winfo_rootx() + widget.winfo_width(), self.root.winfo_rootx() + 800
            )
            self.assertLessEqual(
                widget.winfo_rooty() + widget.winfo_height(), self.root.winfo_rooty() + 590
            )
        self.assertLessEqual(
            guide.cancel.winfo_rootx() + guide.cancel.winfo_width(), guide.back.winfo_rootx()
        )
        guide.show_summary()
        self.root.update()
        self.assertTrue(guide.report.winfo_ismapped())
        self.assertTrue(guide.next.winfo_ismapped())
