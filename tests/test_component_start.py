"""Regression tests for component elevation and desktop ownership on Windows."""

import ctypes as ct
import hashlib
import sys
import tempfile
import unittest
import uuid
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import flowseal, flowseal_install, windows, zapret_bundle  # noqa: E402
from route_manager.desktop_instance import desktop_window, launch  # noqa: E402


class ComponentsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.enterContext(patch.object(zapret_bundle, "installed_desktop", return_value=ROOT))
        self.enterContext(patch.object(zapret_bundle, "protected_path"))
        self.spawn = self.enterContext(
            patch.object(zapret_bundle, "elevated_process", return_value=17)
        )
        self.enterContext(patch.object(zapret_bundle, "wait_handle"))
        self.close = self.enterContext(patch.object(zapret_bundle, "close_handle"))
        self.code = self.enterContext(patch.object(zapret_bundle, "process_exit_code"))

    def test_elevation_failure_and_cancellation_do_not_retry(self) -> None:
        for code in (740, 1223):
            with self.subTest(code=code):
                self.spawn.reset_mock()
                self.spawn.side_effect = ct.WinError(code)
                with self.assertRaises(zapret_bundle.MaintenanceError) as caught:
                    zapret_bundle._maintenance("chat-" + "a" * 32)
                self.assertEqual(caught.exception.winerror, code)
                self.assertIn("Запуск помощника", str(caught.exception))
                self.assertEqual("FLURUX-Components.exe" in str(caught.exception), code == 740)
                self.spawn.assert_called_once()
                self.close.assert_not_called()

    def test_process_exit_retains_stage_and_releases_handle(self) -> None:
        for status, stage in (
            (740, "Обслуживание"),
            (0x10000 | 740, "Проверка прав"),
            (0x20000 | 740, "Запуск среды"),
            (1223, "отменили"),
        ):
            with self.subTest(status=status):
                self.code.return_value = status
                self.close.reset_mock()
                with self.assertRaises(zapret_bundle.MaintenanceError) as caught:
                    zapret_bundle._maintenance("a" * 32)
                self.assertEqual(caught.exception.winerror, status & 0xFFFF)
                self.assertIn(stage, str(caught.exception))
                self.close.assert_called_once_with(17)
                self.assertEqual(self.spawn.call_args.args[0], ROOT / "FLURUX-Components.exe")

    def test_separate_rights_errors_and_do_not_retry(self) -> None:
        for raw, expected in (
            (0x102E4, "Права группы"),
            (0x461E02E4, "ниже высокого"),
            (0x461F0005, "прочитать права"),
            (0x202E4, "запуска среды"),
        ):
            with self.subTest(raw=raw):
                self.spawn.reset_mock()
                self.code.return_value = raw
                with self.assertRaises(zapret_bundle.MaintenanceError) as caught:
                    zapret_bundle._maintenance("b" * 32)
                self.assertIn(expected, str(caught.exception))
                self.assertEqual(caught.exception.raw_exit, raw)
                self.assertEqual(caught.exception.winerror, raw & 65535)
                self.assertNotIn("Подтвердите запрос Windows при повторе", str(caught.exception))
                self.spawn.assert_called_once()
        self.code.return_value = 0x102E4
        for action, expected in (
            ("remove", ""),
            ("rollback", ""),
            ("a" * 32, "«Zapret»"),
            ("chat-" + "d" * 32, "«Zapret-FLURUX»"),
        ):
            with self.assertRaises(zapret_bundle.MaintenanceError) as caught:
                zapret_bundle._maintenance(action)
            self.assertEqual("FLURUX-Components.exe" in str(caught.exception), bool(expected))
            self.assertIn(expected, str(caught.exception))

    def test_missing_process_handle_ignores_stale_windows_error(self) -> None:
        with (
            patch.object(windows.SHELL, "ShellExecuteExW", return_value=True),
            patch.object(ct, "get_last_error", return_value=740),
        ):
            with self.assertRaises(OSError) as caught:
                windows.elevated_process(ROOT / "test.exe", [], ROOT)
        self.assertEqual(caught.exception.winerror, 6)

    def test_standalone_repair_is_fixed_and_does_not_downgrade(self) -> None:
        root = ROOT / "flowseal"
        data = b"known"
        with (
            patch.object(flowseal_install, "folder", return_value=root),
            patch.object(flowseal_install, "protected_path"),
            patch.object(flowseal_install, "_lease", return_value=nullcontext()),
            patch.object(flowseal_install, "_received_archive") as receive,
            patch.object(flowseal, "pinned_archive", return_value=data),
            patch.object(flowseal, "BASE_HASH", hashlib.sha256(data).hexdigest()),
            patch.object(flowseal_install, "contents", return_value=("2.0.0", {})) as unpack,
            patch.object(flowseal_install, "installed_version", return_value="") as version,
            patch.object(flowseal_install, "activate") as activate,
        ):
            for command, folder in (
                ("flow-prepare", root),
                ("chat-prepare", root.with_name("flowseal-2.0.0")),
            ):
                self.assertEqual(flowseal_install.maintenance_result(command), 0)
                activate.assert_called_once_with(folder, {}, "2.0.0")
                activate.reset_mock()
            version.return_value = "2.0.1"
            self.assertEqual(flowseal_install.maintenance_result("flow-prepare"), 1638)
            unpack.return_value = ("2.0.1", {})
            self.assertEqual(flowseal_install.maintenance_result("flow-prepare"), 23)
            self.assertEqual(flowseal_install.maintenance("flow-prepare-other"), 87)
            receive.assert_not_called()
            activate.assert_not_called()

    def test_wrong_download_is_rejected_before_activation(self) -> None:
        with patch.object(flowseal, "_open") as fetch:
            fetch.return_value.__enter__.return_value.read.return_value = b"bad archive"
            with self.assertRaises(ValueError):
                flowseal.pinned_archive()
            fetch.assert_called_once_with(flowseal.PINNED.url, machine=True)

    def test_manual_repair_checks_the_pin_before_reading_zip(self) -> None:
        with (
            patch.object(flowseal_install, "folder", return_value=ROOT / "flowseal"),
            patch.object(flowseal_install, "protected_path"),
            patch.object(flowseal, "pinned_archive", return_value=b"bad"),
            patch.object(flowseal_install, "contents") as unpack,
        ):
            self.assertEqual(flowseal_install.maintenance("chat-prepare"), 23)
            self.assertEqual(flowseal_install.maintenance("flow-prepare"), 23)
            self.assertEqual(flowseal_install.maintenance("prepare"), 87)
            unpack.assert_not_called()

    def test_failed_stage_verification_keeps_old_base(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory) / "flowseal-2.0.0"
            base.mkdir()
            marker = base / "version.txt"
            marker.write_bytes(b"2.0.0")

            def write_stage(path: Path, members: dict[str, bytes]) -> None:
                path.mkdir()
                (path / "version.txt").write_bytes(members["version.txt"])

            with (
                patch.object(flowseal_install, "_write_stage", side_effect=write_stage),
                patch.object(flowseal_install, "guard_path", return_value="test-guard.exe"),
                patch.object(flowseal_install.subprocess, "run") as verify,
            ):
                verify.return_value.returncode = 23
                with self.assertRaisesRegex(ValueError, "Предыдущая версия"):
                    flowseal_install.activate(base, {"version.txt": b"broken"}, "2.0.0")
            self.assertEqual(verify.call_args.args[0][1], "verify-base200")
            self.assertEqual(marker.read_bytes(), b"2.0.0")
            self.assertEqual(list(base.parent.iterdir()), [base])


class DesktopOwnershipTests(unittest.TestCase):
    def test_repeat_launch_forwards_tab_without_loading_gui(self) -> None:
        with (
            patch("route_manager.desktop_instance.current_sid", return_value=uuid.uuid4().hex),
            desktop_window(admin=False) as owner,
            patch.dict(sys.modules, {"route_manager.gui": None}),
        ):
            assert owner is not None
            launch(ROOT / "data", ROOT / "run.pyw", tab="settings")
            self.assertEqual(owner.poll(), "settings")

    def test_roles_are_separate_and_only_navigation_is_forwarded(self) -> None:
        with patch("route_manager.desktop_instance.current_sid", return_value=uuid.uuid4().hex):
            with desktop_window(admin=False) as app, desktop_window(admin=True) as vpn:
                assert app is not None and vpn is not None
                for _ in range(10):
                    with desktop_window(admin=False, tab="mesh") as duplicate:
                        self.assertIsNone(duplicate)
                    self.assertEqual(app.poll(), "mesh")
                    self.assertIsNone(vpn.poll())
                    with desktop_window(admin=True, tab="mesh") as duplicate:
                        self.assertIsNone(duplicate)
                    self.assertEqual(vpn.poll(), "")
                    self.assertIsNone(app.poll())
                with desktop_window(admin=False, tab="close") as duplicate:
                    self.assertIsNone(duplicate)
                self.assertEqual(app.poll(), "")
                self.assertIsNone(app.poll())
            with desktop_window(admin=True) as reopened:
                self.assertIsNotNone(reopened)
