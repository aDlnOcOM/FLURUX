"""Round-trip the sanitized HTTPS archive without a route controller."""

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.flurux_archive import MAX_BYTES, decode, encode, read_report, save_report
from route_manager.flurux_review import Candidate, Observation, SelectionReport


class ArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "report.json"
        yt = Observation("YouTube", 3, 3, 100, "")
        chat = Observation("Discord", 2, 3, 40, "тайм-аут")
        active = Candidate("split", "Подбор", (yt, chat))
        fast = Candidate(
            "overlap",
            "Подбор",
            (replace(chat, passed=3, last_failure=""), replace(yt, slowest_ms=25)),
        )
        checked = Candidate(
            "split", "После запуска", (yt, replace(chat, passed=3, last_failure=""))
        )
        self.report = SelectionReport(
            "2026-01-02 12:05:01", "split", "Все сайты ответили", (active, fast, checked), (), True
        )

    def test_replay_cannot_drop_a_working_site_or_prefer_order(self) -> None:
        original = self.report
        active, fast, checked = original.candidates
        self.assertIn("Всего успешных проб — 6 против 5", original.recommendation("YouTube"))
        damaged = replace(
            fast, tasks=(replace(fast.tasks[0], passed=1, last_failure="тайм-аут"), fast.tasks[1])
        )
        other = replace(original, candidates=(active, damaged, checked))
        self.assertIn("для Discord", other.recommendation("YouTube"))
        self.assertNotIn("Для следующей проверки", other.recommendation("YouTube"))
        same = replace(original, candidates=(active, replace(active, method="overlap"), checked))
        self.assertIn("равных", same.recommendation("Все сайты"))
        for report in (original, other, same):
            save_report(self.path, report, "Discord")
            self.assertEqual(read_report(self.path), (report, "Discord"))

    def test_malformed_untrusted_files_are_rejected(self) -> None:
        raw = encode(self.report, "Все сайты")
        for invalid in (
            b"[",
            b"\xff",
            b"",
            b"[" * 4000,
            b" " * (MAX_BYTES + 1),
            b'{"format":"other",' + raw[1:],
            b'{"action":"start",' + raw[1:],
            raw.replace(b'"passed": 3', b'"passed": true', 1),
            raw.replace(b'"passed": 3', b'"passed": 4', 1),
            raw.replace(b'"slowest_ms": 100', b'"slowest_ms": NaN', 1),
            raw.replace(b'"slowest_ms": 100', b'"slowest_ms": -1', 1),
            raw.replace(b'"comparable": true', b'"comparable": false'),
            raw.replace(b"2026-01-02", b"2026-02-31"),
            raw.replace(b'"split"', b'"secret.invalid"'),
            raw.replace(b"Discord", b"private.domain"),
            raw.replace(b'"last_failure": ""', b'"last_failure": "private"', 1),
            raw.replace(b"flurux.https-review/1", b"flurux.https-review/99"),
        ):
            with self.subTest(sample=invalid[:45]), self.assertRaises(ValueError):
                decode(invalid)
        record = json.loads(raw)
        record["report"]["candidates"].pop()
        with self.assertRaises(ValueError):
            decode(json.dumps(record).encode())

    def test_no_private_or_incomplete_data_replaces_previous_file(self) -> None:
        self.path.write_bytes(b"original")
        with self.assertRaises(ValueError):
            save_report(self.path, replace(self.report, result="secret"), "YouTube")
        with patch.object(Path, "replace", side_effect=PermissionError), self.assertRaises(OSError):
            save_report(self.path, self.report, "Discord")
        self.assertEqual(self.path.read_bytes(), b"original")
        self.assertEqual(list(self.folder.iterdir()), [self.path])
        with self.assertRaises(ValueError):
            save_report(self.path.with_suffix(".exe"), self.report, "Discord")
        self.path.write_bytes(b"x" * (MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            read_report(self.path)
