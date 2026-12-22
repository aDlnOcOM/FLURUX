"""Verify independent Windows readings, local retention and redacted archive previews."""

import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import VERSION, support_report, system_probes  # noqa: E402
from route_manager.component_incident import Environment, Incident  # noqa: E402
from route_manager.component_status import Stage  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.system_snapshot import MAX_SNAPSHOT, SOURCES, Reading, Snapshot  # noqa: E402


def _sample(root: Path, session: str, identifier: str, number: int, *, hosted: bool) -> Snapshot:
    fields = {
        "architecture": {"os": "arm64", "process": "x64"},
        "processor": {"manufacturer": "PrivCorp", "name": "Private CPU"},
        "cpuid": {
            "vendor": "AMD",
            "family": 23,
            "model": 128,
            "stepping": 3,
            "guest": True,
            "osxsave": True,
            "xmm": True,
            "ymm": False,
            "zmm": False,
            "hardware": ["SSE2", "AVX2"],
            "available": ["SSE2"],
        },
        "video": {"adapters": [{"name": "Private GPU", "version": "1.2.3.4", "date": None}]},
        "device_guard": {"vbs": 1, "configured": True, "running": False},
        "wpf": {"tier": 1, "remote": False, "animation": True},
        "inventory": {"files": 100, "problems": 0, "core_verified": True},
    }
    return Snapshot(
        session,
        identifier,
        number,
        tuple(Reading(k, "ok", 5, 1750000000, fields[k]) for k in SOURCES),
    )


class SourceTests(unittest.TestCase):
    def test_sources_fail_independently(self) -> None:
        for exc, status in [
            (PermissionError("private path"), "denied"),
            (subprocess.TimeoutExpired(["sensitive"], 6), "timeout"),
            (OSError(), "unavailable"),
        ]:
            reading = system_probes.observe("video", Mock(side_effect=exc))
            self.assertEqual((reading.status, reading.data), (status, {}))
            self.assertNotIn("private", reading.describe())
        for fields in [
            {"vbs": True, "configured": False, "running": None},
            {"vbs": None, "configured": None, "running": None},
            {"serial": "unexpected"},
        ]:
            self.assertEqual(
                system_probes.observe("device_guard", Mock(return_value=fields)).status,
                "unavailable",
            )
        state = Reading(
            "device_guard", "ok", 2, 1, {"vbs": 2, "configured": False, "running": None}
        )
        self.assertIn("работает — нет данных", state.describe())
        self.assertIn("настроена — нет", state.describe())

    def test_core_requires_verified_file(self) -> None:
        with (
            patch.object(system_probes.readiness, "_inventory", return_value=(42, ["bad"], False)),
            patch.object(system_probes, "_cim", side_effect=PermissionError),
            patch.dict(os.environ, FLURUX_WPF_INFO="2,1,0"),
            patch.object(system_probes, "_command") as launch,
        ):
            snapshot = system_probes.collect(ROOT, "a" * 16, "b" * 16, 1, hosted=True)
        launch.assert_not_called()
        by_source = {r.source: r for r in snapshot.readings}
        self.assertEqual(by_source["cpuid"].status, "not_requested")
        self.assertEqual(by_source["wpf"].data, {"tier": 2, "remote": True, "animation": False})
        self.assertEqual(by_source["device_guard"].status, "denied")
        self.assertEqual(by_source["inventory"].data["problems"], 1)

    def test_only_validated_models_are_local(self) -> None:
        for name in ["C:\\Users\\Example", "Unknown\nuser", "S-1-5-21", "10.22.1.1", "A" * 129]:
            with self.assertRaises(ValueError):
                Reading("processor", "ok", 1, 0, {"manufacturer": "CPU", "name": name})
        snap = _sample(ROOT, "a" * 16, "b" * 16, 1, hosted=True)
        self.assertIn("Заявлено CPU, недоступно процессу · AVX2", snap.describe())
        self.assertIn("Private GPU", snap.describe(local=True))
        self.assertNotIn("Private", snap.describe())
        self.assertNotIn("степпинг", snap.describe())
        with self.assertRaises(ValueError):
            replace(snap, readings=snap.readings[:-1])
        with self.assertRaises(ValueError):
            replace(snap, number=False)


class SnapshotHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.history = self._open()
        self.item = Incident(
            "a" * 16,
            self.history.session,
            VERSION,
            "verify",
            True,
            int(time.time()),
            Environment(22631, 0, 64, 3, 0, 2),
            ((int(Stage.BEGIN), 0),),
        )

    def _open(self) -> IncidentHistory:
        history = IncidentHistory(self.data, keep=True)
        self.addCleanup(history.flush, 5)
        self.assertTrue(history.flush(5))
        return history

    def _capture(self) -> Incident:
        with patch.object(system_probes, "collect", side_effect=_sample):
            key = self.history.request_snapshot(self.data, hosted=True, simple=True)
            deadline = time.monotonic() + 5
            while self.history.capturing and time.monotonic() < deadline:
                time.sleep(0.01)
        self.assertFalse(self.history.capturing)
        self.assertTrue(self.history.flush(5))
        self.assertEqual(self.history.warning, "")
        row = self.history.items()[0]
        self.assertEqual((row.result, row.snapshot_id, row.simple), ("success", key, True))
        return row

    def test_links_do_not_change_past_or_running_attempts(self) -> None:
        self.history.publish(self.item)
        row = self._capture()
        self.history.publish(replace(self.item, result="success"))
        self.assertFalse(self.history.items()[-1].snapshot_id)
        second = replace(self.item, operation="b" * 16)
        self.history.publish(second)
        newer = self._capture()
        self.history.publish(replace(second, result="success"))
        self.assertTrue(self.history.flush(5))
        restored = self._open()
        old = next(x for x in restored.items() if x.operation == second.operation)
        self.assertEqual(old.snapshot_id, row.operation)
        self.assertNotEqual(old.snapshot_id, newer.operation)
        self.assertEqual(restored.snapshot_for(old), self.history.snapshot_for(row))
        self.assertIsNotNone(restored.snapshot_for(old))
        self.assertIsNone(restored.snapshot_for(replace(old, session="d" * 16)))
        self.assertEqual(len(list(self.history.snapshots.glob("*.json"))), 2)
        restored.publish(replace(self.item, operation="e" * 16, session=restored.session))
        self.assertFalse(restored.items()[0].snapshot_id)

    def test_zip_is_opt_in_and_validates_preview(self) -> None:
        item = self._capture()
        snap = self.history.snapshot_for(item)
        assert snap is not None
        default = support_report.prepare(item, frozenset(support_report.OPTIONAL), snap)
        self.assertNotIn("hardware.json", default)
        sections = frozenset(["hardware.json"])
        for bad in [None, replace(snap, session_id="b" * 16), replace(snap, snapshot_id="b" * 16)]:
            with self.assertRaises(ValueError):
                support_report.prepare(item, sections, bad)
        selected = support_report.prepare(item, sections, snap)
        self.assertEqual(selected["hardware.json"], snap.encode())
        self.assertIn("hardware.json", json.loads(selected["manifest.json"])["files"])
        with zipfile.ZipFile(io.BytesIO(support_report.archive(item, selected, snap))) as archive:
            self.assertEqual({k: archive.read(k) for k in archive.namelist()}, selected)
        for marker in [b"Private", b"PrivCorp", b"session_id", b'"model"', b"stepping", b"family"]:
            self.assertNotIn(marker, b"".join(selected.values()))
        selected["hardware.json"] = snap.encode(local=True)
        with self.assertRaises(ValueError):
            support_report.archive(item, selected, snap)

    def test_missing_oversized_or_damaged_snapshot_preserves_attempt(self) -> None:
        row = self._capture()
        path = self.history.snapshots / (row.operation + ".json")
        raw = json.loads(path.read_bytes())
        for invalid in [
            b"{",
            json.dumps(dict(raw, serial="id")).encode(),
            b"x" * (MAX_SNAPSHOT + 1),
            None,
        ]:
            if invalid is None:
                path.unlink(missing_ok=True)
            else:
                path.write_bytes(invalid)
            restored = self._open()
            self.assertEqual(restored.items(), (row,))
            self.assertIsNone(restored.snapshot_for(row))

    def test_private_mode_never_backfills(self) -> None:
        self.history.set_persistent(False)
        row = self._capture()
        self.assertIsNotNone(self.history.snapshot_for(row))
        self.history.set_persistent(True)
        self.history.publish(replace(self.item, result="success"))
        self.assertTrue(self.history.flush(5))
        self.assertFalse(list(self.history.snapshots.glob("*.json")))
        self.assertEqual(len(self._open().items()), 1)
        self.assertFalse(self.history.items()[0].snapshot_id)

    def test_clear_discards_delayed_completion(self) -> None:
        started, release = threading.Event(), threading.Event()

        def slow(
            root: Path, session: str, identifier: str, number: int, *, hosted: bool
        ) -> Snapshot:
            started.set()
            release.wait(5)
            return _sample(root, session, identifier, number, hosted=hosted)

        with patch.object(system_probes, "collect", side_effect=slow) as capture:
            key = self.history.request_snapshot(ROOT, hosted=True)
            self.assertTrue(started.wait(5))
            self.assertEqual(key, self.history.request_snapshot(ROOT, hosted=True))
            worker = next(t for t in threading.enumerate() if t.name == "environment-snapshot")
            self.history.clear()
            release.set()
            worker.join(5)
            self.assertFalse(worker.is_alive())
            capture.assert_called_once()
        self.assertTrue(self.history.flush(5))
        self.assertFalse(self.history.items())
        self.assertFalse(list(self.history.snapshots.glob("*")))

    def test_orphan_removed_only_after_last_reference(self) -> None:
        with patch("route_manager.incident_history.MAX_HISTORY", 1):
            row = self._capture()
            path = self.history.snapshots / (row.operation + ".json")
            self.history.publish(replace(self.item, action="install", result="success"))
            self.assertTrue(self.history.flush(5))
            self.assertTrue(path.exists())
            self.history.publish(replace(self.item, operation="e" * 16, result="success"))
            self.assertTrue(self.history.flush(5))
            self.assertFalse(path.exists())

    def test_clear_preserves_unrelated_files(self) -> None:
        self._capture()
        unrelated = self.history.snapshots / "info.json"
        unrelated.write_bytes(b"data")
        self.history.clear()
        self.assertTrue(self.history.flush(5))
        self.assertEqual(list(self.history.snapshots.iterdir()), [unrelated])
