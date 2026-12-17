"""Rendering, fallback and lifetime checks for the shared connection illustration."""

import ctypes as ct
import sys
import tkinter as tk
from pathlib import Path
from tkinter import ttk
from unittest import TestCase, skipUnless
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.route_motion import ASSETS, PIXELS, RouteMotion  # noqa: E402


class MotionTests(TestCase):
    def setUp(self) -> None:
        self.root = tk.Tk()
        self.root.geometry("550x250")
        self.addCleanup(self.root.destroy)
        self.saved: list[str] = []
        self.parent = ttk.Frame(self.root)
        self.parent.pack(fill="both", expand=True)
        self.errors: list[BaseException] = []
        self.root.report_callback_exception = lambda exc, value, tb: self.errors.append(value)

    def tearDown(self) -> None:
        self.assertFalse(self.errors)

    def wait(self, ms: int = 170) -> None:
        """Process events for long enough to present a frame even in a background window."""
        self.root.after(ms, self.root.quit)
        self.root.mainloop()

    def test_missing_library_shows_still_without_worker(self) -> None:
        with patch("route_manager.route_motion.ct.CDLL", side_effect=OSError):
            scene = RouteMotion(self.root, "on", self.saved.append)
        view = scene.canvas(self.parent)
        view.pack(fill="both", expand=True)
        self.root.update()
        self.assertTrue(view.winfo_ismapped())
        self.assertGreater(scene.photo.width(), 0)
        self.assertIsNone(scene.timer)
        self.assertEqual(scene.buttons, [])

    def test_frame_budget_for_main_window_dialog_and_slow_machine(self) -> None:
        scene = RouteMotion(self.root, "off", self.saved.append)
        self.addCleanup(scene.stop)
        dialog = tk.Toplevel(self.root)
        field = ttk.Entry(dialog)
        self.assertEqual(scene._period(str(self.parent)), 1 / 30)
        self.assertEqual(scene._period(str(field)), 1 / 8)
        self.assertEqual(scene._period(""), 1 / 8)
        scene.cost = 0.008
        self.assertAlmostEqual(scene._period(str(self.parent)), 0.096)
        self.assertEqual(scene._period(str(field)), 1 / 8)
        scene.cost = 0.04
        self.assertEqual(scene._period(str(self.parent)), 0.16)

    def test_windows_reduced_motion_pause_and_one_visible_view(self) -> None:
        with (
            patch("route_manager.route_motion.system_motion", return_value=False),
            patch("route_manager.route_motion.ct.CDLL") as dll,
        ):
            dll.return_value.draw_route_v1.return_value = 1
            scene = RouteMotion(self.root, "system", self.saved.append)
        self.addCleanup(scene.stop)
        a, b = scene.canvas(self.parent), scene.canvas(self.parent)
        a.pack(fill="both", expand=True)
        self.wait()
        self.assertEqual(scene.frames, 0)
        self.assertIsNone(scene.timer)
        scene.buttons[0].invoke()
        self.wait()
        self.assertGreater(scene.frames, 0)
        self.assertIs(scene.view, a)
        a.pack_forget()
        self.wait()
        frames = scene.frames
        self.assertIsNone(scene.timer)
        self.wait()
        self.assertEqual(scene.frames, frames)
        b.pack(fill="both", expand=True)
        self.wait()
        self.assertIs(scene.view, b)
        self.assertGreater(scene.frames, frames)
        self.assertIsNotNone(scene.timer)
        scene.buttons[1].invoke()
        self.assertEqual(self.saved, ["on", "off"])
        self.assertIsNone(scene.timer)
        frames = scene.frames
        self.wait()
        self.assertEqual(scene.frames, frames)

    @skipUnless(
        (ASSETS / "RouteMotion.dll").is_file(), "Compile the native renderer to test its RGB output"
    )
    def test_native_bounds_motion_and_fallback_transport(self) -> None:
        scene = RouteMotion(self.root, "on", self.saved.append)
        self.addCleanup(scene.stop)
        assert scene.draw
        self.assertEqual(scene.draw(scene.address, PIXELS - 1, 1.0, 0.0, 1.0), 0)
        self.assertEqual(scene.draw(scene.address, PIXELS, 0.0, 1.0, float("nan")), 0)
        self.assertEqual(scene.draw(scene.address, PIXELS, 0.0, 0.0, 1.0), 1)
        still = ct.string_at(scene.address, PIXELS)
        self.assertEqual(scene.draw(scene.address, PIXELS, 1.0, 0.0, 1.0), 1)
        moved = ct.string_at(scene.address, PIXELS)
        self.assertNotEqual(moved, still)
        self.assertEqual(scene.draw(scene.address, PIXELS, 1.0, 1.0, 1.0), 1)
        self.assertNotEqual(ct.string_at(scene.address, PIXELS), moved)
        scene.upload = None
        view = scene.canvas(self.parent)
        view.pack(fill="both", expand=True)
        self.wait()
        self.assertGreater(scene.frames, 0)
        self.assertEqual(scene.photo.get(*scene.origin), (22, 23, 24))
