"""Verify that a read-only inventory finds damaged and missing files."""

import hashlib
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager import readiness
from route_manager.config import Settings


class ReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.system = self.root / "system"
        self.enterContext(patch.object(readiness, "protected_path"))
        files = ("run.pyw", "FLURUX.exe", "FLURUX-Components.exe", "Security/FluruxGuard.exe")
        self.inventory = self.root / "FLURUX-files.bin"
        with self.inventory.open("wb") as output:
            output.write(struct.pack("<I", len(files)))
            for name in files:
                path = (self.system if name.startswith("Security/") else self.root) / name
                path.parent.mkdir(exist_ok=True, parents=True)
                path.write_bytes(b"abc")
                output.write(struct.pack("<Q32sH", 3, hashlib.sha256(b"abc").digest(), len(name)))
                output.write(name.encode())

    def test_desktop_and_guard_are_checked_in_separate_locations(self) -> None:
        self.assertEqual(readiness.desktop_issues(self.root, self.system), (4, []))
        (self.root / "run.pyw").write_bytes(b"def")
        (self.system / "Security/FluruxGuard.exe").unlink()
        count, bad = readiness.desktop_issues(self.root, self.system)
        self.assertEqual(count, 4)
        self.assertEqual(bad, ["run.pyw — изменён", "Security/FluruxGuard.exe — отсутствует"])
        self.assertEqual((self.root / "run.pyw").read_bytes(), b"def")

    def test_malformed_inventory_rejected(self) -> None:
        for raw in (b"x", self.inventory.read_bytes().replace(b"run.pyw", b"../file")):
            self.inventory.write_bytes(raw)
            with self.assertRaises(ValueError):
                readiness.desktop_issues(self.root, self.system)

    def test_separate_port_and_tor_failures_without_starting_zapret(self) -> None:
        with (
            patch.object(readiness, "program_files", return_value=self.root),
            patch.object(readiness, "guard_path") as guard,
            patch.object(readiness, "_service") as service,
            patch.object(readiness, "prepare_zapret") as engine,
        ):
            result = readiness.report(self.root, self.root, Settings(mode="tor", socks_port="0"))
        self.assertIn("Порт SOCKS5", result)
        self.assertIn("Не найден tor.exe", result)
        guard.assert_not_called()
        service.assert_not_called()
        engine.assert_not_called()

    def test_service_observations_are_separate_from_route_failures(self) -> None:
        settings = Settings(mode="zapret", flow_profile="general")
        with (
            patch.object(readiness, "program_files", return_value=self.root),
            patch.object(readiness, "guard_path", side_effect=PermissionError()),
            patch.object(
                readiness,
                "_service",
                side_effect=[
                    readiness.Check("Appinfo", "stopped"),
                    readiness.Check("WinDivert", "denied", 5),
                ],
            ) as inspect,
            patch.object(readiness.zapret_bundle, "verify_installed"),
            patch.object(readiness, "prepare_zapret"),
        ):
            checks = readiness.inspect_route(self.root, self.root, settings)
        self.assertEqual([c.args[0] for c in inspect.call_args_list], ["Appinfo", "WinDivert"])
        statuses = {check.kind: check.state for check in checks}
        self.assertEqual(statuses["helper"], "failed")
        self.assertEqual(statuses["profile"], "ok")
        self.assertEqual(statuses["WinDivert"], "denied")
        self.assertNotIn("port", statuses)
        self.assertIn("могут запускаться по запросу", readiness.describe(checks, settings))
