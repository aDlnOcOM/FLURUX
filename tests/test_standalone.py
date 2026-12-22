"""Regression checks for offline packaging, PE bounds and graphics observations."""

import hashlib
import os
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from route_manager import config, flowseal, flowseal_install, offline, system_probes, tor_bundle
from route_manager.pe_image import check_x64
from route_manager.system_snapshot import Reading


def image(machine: int = 0x8664, *, clr: int | None = None) -> bytearray:
    """Build a data-only header with a single section."""
    data = bytearray(1024)
    data[:2] = b"MZ"
    struct.pack_into("<I", data, 60, 64)
    directory = 96 if machine == 0x14C else 112
    size = directory + 128
    struct.pack_into("<4sHH12xHH", data, 64, b"PE\0\0", machine, 1, size, 2)
    struct.pack_into("<H", data, 88, 0x10B if directory == 96 else 0x20B)
    struct.pack_into("<I", data, 148, 512)
    struct.pack_into("<I", data, 88 + directory - 4, 16)
    struct.pack_into("<III", data, 88 + size + 12, 4096, 512, 512)
    if clr is not None:
        struct.pack_into("<II", data, 88 + directory + 112, 4096, 72)
        struct.pack_into("<I12xI", data, 512, 72, clr)
    return data


class PackageTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.enterContext(patch.object(offline, "ROOT", self.root))

    def full(self) -> Path:
        """Simulate the MSI marker independently of the payload."""
        marker = self.root / "src/route_manager/standalone.txt"
        marker.parent.mkdir(parents=True)
        marker.touch()
        base = self.root / "Offline"
        base.mkdir()
        return base

    def test_no_implicit_download_when_payload_is_missing_or_corrupt(self) -> None:
        self.assertIsNone(flowseal.bundled())
        self.assertEqual(config.load_settings(self.root / "settings.json").auto_flow, "on")
        base = self.full()
        self.assertEqual(config.load_settings(self.root / "settings.json").auto_flow, "off")
        with (
            patch("route_manager.flowseal._open", side_effect=AssertionError),
            patch("urllib.request.urlopen", side_effect=AssertionError),
        ):
            with self.assertRaises(ValueError):
                flowseal.pinned_archive()
            (base / offline.TOR).write_bytes(b"broken")
            import threading

            with self.assertRaises(ValueError):
                tor_bundle.install_bundle(self.root, threading.Event(), lambda _: None)
            expected = hashlib.sha256(b"origin").hexdigest()
            with self.assertRaises(ValueError):
                offline.archive(offline.TOR, 6, expected)
            (base / offline.TOR).write_bytes(b"origin")
            self.assertEqual(offline.archive(offline.TOR, 6, expected), base / offline.TOR)

    def test_updates_do_not_replace_read_only_base(self) -> None:
        original = self.root / "flowseal"
        inbox = self.root / "flowseal-inbox"
        pinned = self.root / "flowseal-2.0.0"
        self.assertEqual(flowseal_install.active(self.root), original)
        inbox.mkdir()
        self.assertEqual(flowseal_install.active(self.root), inbox)
        original.mkdir()
        self.assertEqual(flowseal_install.active(self.root), original)
        self.assertEqual(flowseal_install.chat_base(self.root), inbox)
        pinned.mkdir()
        self.assertEqual(flowseal_install.chat_base(self.root), pinned)

    def test_image_bounds_and_architecture(self) -> None:
        dll = self.root / "example.dll"
        dll.write_bytes(image())
        check_x64(dll)
        for raw in (
            image()[:30],
            image()[:80],
            image()[:308],
            image()[:-1],
            image(0x14C),
            image(0xAA64),
        ):
            dll.write_bytes(raw)
            with self.assertRaises(ValueError):
                check_x64(dll)
        with self.assertRaises(FileNotFoundError):
            check_x64(self.root / "missing.sys")
        pyd = self.root / "demo.cp310-win_amd64.pyd"
        pyd.write_bytes(image())
        with self.assertRaises(ValueError):
            check_x64(pyd)

    def test_managed_assembly_requires_explicit_anycpu_permission(self) -> None:
        dll = self.root / "example.dll"
        dll.write_bytes(image(0x14C, clr=1))
        check_x64(dll, allow_managed=True)
        with self.assertRaises(ValueError):
            check_x64(dll)
        for flags in (0, 3, 0x20003):
            dll.write_bytes(image(0x14C, clr=flags))
            with self.assertRaises(ValueError):
                check_x64(dll, allow_managed=True)

    def test_display_fields_are_bounded_and_optional(self) -> None:
        with (
            patch.dict(
                os.environ, FLURUX_WPF_INFO="2,0,1", FLURUX_WPF_STATS="144,38,,10,1,reduced"
            ),
            patch("route_manager.dxgi.adapter_counts", return_value=[2, 1]),
        ):
            info = system_probes._wpf()
            reading = Reading("wpf", "ok", 0, 1750000000, info)
            self.assertIn("150%", reading.describe())
            self.assertIsNone(info["background_ms"])
            for field, value in (
                ("dxgi", ["device", 1]),
                ("mode", "private"),
                ("input_ms", 9999999),
            ):
                with self.assertRaises(ValueError):
                    Reading("wpf", "ok", 0, 1750000000, dict(info, **{field: value}))
