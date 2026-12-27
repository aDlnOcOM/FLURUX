"""Verify the installed RU snapshot and stage updates without touching the checkout."""

import hashlib
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

import update_tor_ru as tool  # noqa: E402

from route_manager.tor_ru import ASSETS, MANIFEST_SHA256, bundled, read_snapshot  # noqa: E402


class SnapshotTests(TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(TemporaryDirectory()))
        self.raw = self.directory / "input.json"
        self.stage = self.directory / "candidate"
        self.resources = {
            "ipv4": [f"11.0.{i // 128}.{2 * (i % 128)}/32" for i in range(510)] + ["12.0.0.0/16"],
            "ipv6": [f"2001:470:{i:x}::1/128" for i in range(510)] + ["2001:471::/48"],
        }
        self.data: dict[str, Any] = {
            "resource": "RU",
            "query_time": "2027-01-03T00:00:00",
            "resources": self.resources,
        }
        self.response = {
            "data_call_name": "country-resource-list",
            "status": "ok",
            "data": self.data,
        }

    def _write(self) -> None:
        self.raw.write_text(json.dumps(self.response), encoding="utf8")

    def test_release_pair_and_review(self) -> None:
        self._write()
        before = bundled()
        expected = read_snapshot(ASSETS, MANIFEST_SHA256)
        self.assertEqual(before, expected)
        self.assertEqual(before.manifest.encode(), (ASSETS / "tor-ru.json").read_bytes())
        with patch("socket.socket", side_effect=AssertionError):
            report = tool.review(self.raw, self.stage)
        self.assertEqual(report["ipv4"]["new_broad"], ["12.0.0.0/16"])
        self.assertEqual(report["ipv6"]["new_broad"], ["2001:471::/48"])
        self.assertEqual(json.loads((self.stage / "changes.json").read_bytes()), report)
        fresh = read_snapshot(self.stage, report["manifest_sha256"])
        self.assertEqual(
            fresh.manifest.source_sha256, hashlib.sha256(self.raw.read_bytes()).hexdigest()
        )
        self.assertEqual(fresh.manifest.ipv4, 511)
        self.assertEqual(fresh.manifest.ipv6, 511)
        self.assertEqual(tool.compare(fresh, fresh)["ipv4"]["added"], [])
        self.assertEqual(tool.compare(fresh, fresh)["ipv6"]["removed"], [])
        self.assertEqual(read_snapshot(ASSETS, MANIFEST_SHA256), before)
        with self.assertRaises(ValueError):
            read_snapshot(self.stage, MANIFEST_SHA256)

    def test_reject_broken_or_suspicious_exports(self) -> None:
        for change in (
            {"country": "DE"},
            {"parameters": {"resource": "DE"}},
            {"query_time": "2027-01-03error"},
            {"query_time": "2023-01-01"},
            {"resource": None},
        ):
            with self.subTest(change=change), patch.dict(self.data, change):
                self._write()
                with self.assertRaises(ValueError):
                    tool.review(self.raw, self.stage)
                self.assertFalse(self.stage.exists())
        for key in ("ipv4", "ipv6"):
            for value in (
                [],
                None,
                [1] * 520,
                self.resources[key][:3],
                self.resources[key][:1] * 600,
            ):
                with self.subTest(family=key), patch.dict(self.resources, {key: value}):
                    self._write()
                    with self.assertRaises(ValueError):
                        tool.review(self.raw, self.stage)
                    self.assertFalse(self.stage.exists())
        self._write()
        self.raw.write_bytes(
            self.raw.read_bytes().replace(b'"resource": "RU"', b'"resource":"DE","resource":"RU"')
        )
        with self.assertRaises(ValueError):
            tool.review(self.raw, self.stage)
        self.assertFalse(self.stage.exists())

    def test_compaction_cannot_exceed_allowed_width(self) -> None:
        self.resources["ipv4"].extend(["14.0.0.0/8", "15.0.0.0/8"])
        self._write()
        with self.assertRaisesRegex(ValueError, "IPv4"):
            tool.review(self.raw, self.stage)
        self.assertFalse(self.stage.exists())

    def test_failed_stage_does_not_replace_other_files(self) -> None:
        self._write()
        with (
            patch.object(tool, "read_snapshot", side_effect=ValueError("damaged copy")),
            self.assertRaises(ValueError),
        ):
            tool.review(self.raw, self.stage)
        self.assertEqual(list(self.directory.iterdir()), [self.raw])
        self.stage.mkdir()
        old = self.stage / "tor-ru.txt"
        old.write_bytes(b"previous")
        with self.assertRaises(FileExistsError):
            tool.review(self.raw, self.stage)
        self.assertEqual(old.read_bytes(), b"previous")

    def test_cannot_mix_metadata_and_networks(self) -> None:
        self._write()
        pin = tool.review(self.raw, self.stage)["manifest_sha256"]
        for filename in ("tor-ru.txt", "tor-ru.json"):
            path = self.stage / filename
            raw = path.read_bytes()
            path.write_bytes(raw + b"\n")
            with self.assertRaises(ValueError):
                read_snapshot(self.stage, pin)
            path.write_bytes(raw)
