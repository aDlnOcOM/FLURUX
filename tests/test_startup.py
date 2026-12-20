"""Verify early startup records without accessing the current user's registry."""

import struct
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager import startup  # noqa: E402
from route_manager.startup import Step  # noqa: E402


class StartupTests(unittest.TestCase):
    def setUp(self) -> None:
        """Keep the entire diagnostic registry in memory."""
        self.values: dict[str, tuple[bytes | int, int]] = {}
        self.registry = self.enterContext(patch.object(startup, "winreg"))
        self.registry.REG_DWORD = 4
        self.registry.REG_BINARY = 3
        self.registry.QueryValueEx.side_effect = self._read
        self.registry.SetValueEx.side_effect = self._write
        self.registry.DeleteValue.side_effect = self._delete

    def _read(self, key: object, name: str) -> tuple[bytes | int, int]:
        if name not in self.values:
            raise FileNotFoundError(name)
        return self.values[name]

    def _write(self, key: object, name: str, reserved: int, kind: int, value: bytes | int) -> None:
        self.values[name] = value, kind

    def _delete(self, key: object, name: str) -> None:
        if not self.values.pop(name, None):
            raise FileNotFoundError(name)

    def _rows(self, name: str) -> list[tuple[int, int, int]]:
        raw, kind = self.values[name]
        self.assertEqual(kind, 3)
        assert isinstance(raw, bytes)
        self.assertEqual(len(raw), 540)
        magic, _, role, count, *version = struct.unpack_from("<7I", raw)
        self.assertEqual(magic, 0x31584446)
        self.assertEqual(role, 7 if name.startswith("Vpn") else 6)
        self.assertEqual(version, list(map(int, startup.VERSION.split("."))))
        self.assertLessEqual(count, 32)
        self.assertNotIn(b"secret", raw)
        self.assertNotIn("secret".encode("utf-16-le"), raw)
        return [struct.unpack_from("<3I", raw, 28 + i * 16) for i in range(count)]

    def test_fatal_import_preserves_error_and_completed_stage(self) -> None:
        """Preserve the original exception without storing paths or diagnostic text."""
        error = ModuleNotFoundError(r"C:\secret\host")
        with self.assertRaises(ModuleNotFoundError) as caught, startup.capture(False):
            startup.advance(Step.INSTANCE)
            startup.advance(Step.IMPORT)
            self.assertEqual(self._rows("Desktop")[-1], (42, 0, 0))
            raise error
        self.assertIs(error, caught.exception)
        self.assertEqual(self._rows("DesktopFault"), [(40, 1, 0), (41, 1, 0), (42, 5, 1)])
        self.assertEqual(self._rows("Desktop"), self._rows("DesktopFault"))
        self.assertIsNone(startup._active)

    def test_settings_cancel_and_early_close(self) -> None:
        """Never mark a failed or unfinished stage as completed on exit."""
        with startup.capture(False):
            startup.advance(Step.SETTINGS)
            startup.settings_error(PermissionError("secret"))
            startup.advance(Step.EXIT)
        self.assertEqual(self._rows("Desktop")[-2:], [(44, 5, 2), (49, 1, 0)])
        with startup.capture(False):
            startup.advance(Step.WIDGETS)
            startup.advance(Step.EXIT)
        self.assertEqual(self._rows("Desktop")[-2:], [(45, 0, 0), (49, 1, 0)])
        self.assertEqual(self._rows("DesktopFault")[-1], (44, 5, 2))

    def test_hooks_forward_and_restore(self) -> None:
        """Keep Tk and thread error handlers working and preserve the last fault after exit."""
        window = Mock()
        callback = window.report_callback_exception
        error = OSError("secret")
        error.winerror = 740
        with patch.object(threading, "excepthook") as prior:
            with startup.capture(True):
                startup.attach(window)
                startup.advance(Step.READY)
                window.report_callback_exception(OSError, error, None)
                callback.assert_called_once_with(OSError, error, None)
                self.assertEqual(self._rows("VpnFault")[-1], (47, 3, 740))
                args = SimpleNamespace(exc_value=MemoryError("secret"))
                threading.excepthook(args)
                prior.assert_called_once_with(args)
                startup.advance(Step.EXIT)
            self.assertIs(threading.excepthook, prior)
        self.assertEqual(self._rows("VpnFault")[-1], (48, 5, 7))
        self.assertEqual(self._rows("Vpn")[-2:], [(46, 1, 0), (49, 1, 0)])
        self.assertNotIn("Desktop", self.values)

    def test_repeat_launch_keeps_owner_record(self) -> None:
        """A forwarded command must not overwrite the primary window's record."""
        with startup.capture(False):
            startup.advance(Step.READY)
            with startup.capture(False):
                startup.advance(Step.INSTANCE)
            self.assertEqual(self._rows("Desktop")[-1], (46, 1, 0))

    def test_expiry_opt_out_and_targeted_clear(self) -> None:
        """Expire history and leave unrelated registry values and the preference intact."""
        self.values["Other"] = (99, 4)
        with (
            patch.object(time, "time", return_value=time.time() - startup.TTL - 2),
            startup.capture(False),
        ):
            startup.advance(Step.READY)
        self.assertIn("Desktop", self.values)
        with startup.capture(False):
            self.assertNotIn("Desktop", self.values)
            startup.storage(False)
            startup.advance(Step.READY)
            startup.settings_error(ValueError("secret"))
        with startup.capture(True):
            self.assertFalse(startup.history_allowed(True))
            startup.advance(Step.READY)
        self.assertEqual(self.values, {"Other": (99, 4), "NoHistory": (1, 4)})
        with startup.capture(False):
            startup.storage(True)
            startup.advance(Step.READY)
            self.assertIn("Desktop", self.values)
            startup.clear()
        self.assertEqual(self.values, {"Other": (99, 4), "NoHistory": (0, 4)})

    def test_settings_opt_out_and_concurrent_opt_out(self) -> None:
        """Respect restored preferences and changes from the other desktop process."""
        with startup.capture(False):
            self.assertFalse(startup.history_allowed(False))
            startup.advance(Step.WIDGETS)
            self.assertEqual(self.values, {"NoHistory": (1, 4)})
            startup.storage(True)
            self.values["NoHistory"] = (1, 4)
            startup.advance(Step.READY)
            self.assertNotIn("Desktop", self.values)

    def test_registry_failure_does_not_mask_startup_error(self) -> None:
        """Keep operating even when registry reads or writes fail."""
        self.registry.CreateKeyEx.side_effect = PermissionError()
        with self.assertRaises(ValueError), startup.capture(False):
            startup.advance(Step.TK)
            raise ValueError("secret")
        self.registry.OpenKey.side_effect = PermissionError()
        with startup.capture(False):
            self.assertFalse(startup.history_allowed(True))
            startup.advance(Step.READY)
        self.assertFalse(self.values)

    def test_malformed_and_repeated_settings_failures(self) -> None:
        """Ignore unreadable old entries and bound the size even after repeated retries."""
        self.values["VpnFault"] = (0, 3)
        with startup.capture(False):
            for _ in range(60):
                startup.advance(Step.SETTINGS)
                startup.settings_error(ValueError("secret"))
            startup.advance(Step.EXIT)
        self.assertLessEqual(len(self._rows("Desktop")), 32)
        self.assertEqual(self._rows("Desktop")[-1], (49, 1, 0))
