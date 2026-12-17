"""Playback windows have no access to browser history, traffic or engine controls."""

import sys
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.playback import Playback  # noqa: E402
from route_manager.video_feedback import LIFETIME, VideoFeedback  # noqa: E402

AUTO = Playback(width=1920, height=1080, action="auto", stream="d12345678", dropped=0, frames=10)
MANUAL = replace(AUTO, action="request", formats=(2160, 1080, 720))


class FeedbackTests(TestCase):
    def setUp(self) -> None:
        self.clock = self.enterContext(
            patch("route_manager.video_feedback.monotonic", return_value=100.0)
        )
        self.feedback = VideoFeedback(0, True)
        self.check = Mock()

    def feed(
        self, frame: Playback, *, target: int = 0, stall: bool = False, drops: bool = False
    ) -> str:
        """Simulate ten intervals with a fixed clock and actually advancing frame counters."""
        result = ""
        for i in range(11):
            sample = replace(
                frame,
                frames=10 + i * 40,
                dropped=i if drops else 0,
                waits=i // 5 if stall else 0,
                waiting_ms=(i // 5) * 2100 if stall else 0,
            )
            result = self.feedback.observe(target, sample, self.clock.return_value)
            self.clock.return_value += 2
        return result

    def test_auto_prefers_the_highest_stable_measurement_for_the_youtube_part_only(self) -> None:
        with self.feedback.active("one", "disorder+split", self.check):
            self.assertIn("1080p", self.feed(AUTO))
        with self.feedback.active("one", "overlap", self.check):
            self.feed(replace(AUTO, width=1280, height=720))
        self.assertEqual(self.feedback.priorities("other", "overlap"), ({}, False))
        scores, compare = self.feedback.priorities("one", "overlap")
        self.assertEqual(scores, {"split": 1080, "overlap": 720})
        self.assertTrue(compare)
        self.assertFalse(self.feedback.priorities("one", "overlap")[1])
        self.feedback.configure(720, True)
        self.assertEqual(
            self.feedback.priorities("one", "overlap"), ({"split": 720, "overlap": 720}, False)
        )
        self.feedback.configure(2160, True)
        self.assertEqual(
            self.feedback.priorities("one", "overlap"), ({"split": 0, "overlap": 0}, False)
        )
        self.clock.return_value += LIFETIME
        self.assertEqual(self.feedback.priorities("one"), ({}, False))

    def test_auto_stalls_dont_imply_failure_of_a_lower_manual_target(self) -> None:
        with self.feedback.active("k", "disorder", self.check):
            self.assertIn("остановки", self.feed(AUTO, stall=True))
        self.assertEqual(self.feedback.priorities("k", "disorder"), ({"disorder": -1}, True))
        self.feedback.configure(720, True)
        self.assertEqual(self.feedback.priorities("k", "disorder"), ({"disorder": 0}, False))
        self.feedback.configure(0, False)
        self.feedback.configure(0, True)
        self.assertEqual(self.feedback.priorities("k"), ({}, False))

    def test_manual_goal_requires_actual_frames_and_known_menu(self) -> None:
        self.feedback.configure(2160, True)
        with self.feedback.active("k", "split", self.check):
            for sample in (
                replace(MANUAL, action="user"),
                replace(MANUAL, action="readonly"),
                replace(MANUAL, action="limited", formats=(1080,)),
                replace(MANUAL, formats=()),
                replace(MANUAL, stream=""),
                Playback(),
            ):
                with self.subTest(action=sample.action):
                    self.feed(sample, target=2160, stall=True)
                    self.assertEqual(self.feedback.priorities("k", "split"), ({}, False))
            self.assertIn("не подтверждена", self.feed(MANUAL, target=2160))
            self.assertEqual(self.feedback.priorities("k", "split"), ({"split": 0}, False))
            self.feedback.end_sample()
            self.feed(replace(MANUAL, width=3840, height=2160), target=2160)
            self.assertEqual(self.feedback.priorities("k"), ({"split": 2160}, False))
        self.feedback.clear()
        self.assertEqual(self.feedback.priorities("k"), ({}, False))

    def test_gaps_seek_switch_pause_and_counter_reset_break_a_window(self) -> None:
        for change in ("time", "seek", "source", "pause", "frames", "stop"):
            with self.subTest(change=change), self.feedback.active("k", "split", self.check):
                for i in range(11):
                    frame = replace(AUTO, frames=10 + i * 40)
                    if i == 6:
                        if change == "time":
                            self.clock.return_value += 7
                        elif change == "seek":
                            frame = replace(frame, seeks=1)
                        elif change == "source":
                            frame = replace(frame, stream="d99999999")
                        elif change == "pause":
                            frame = replace(frame, stream="")
                        elif change == "frames":
                            frame = replace(frame, frames=1)
                        else:
                            self.feedback.end_sample()
                    self.feedback.observe(0, frame, self.clock.return_value)
                    self.clock.return_value += 2
                self.assertEqual(self.feedback.priorities("k"), ({}, False))

    def test_decoder_overload_or_no_frames_are_not_route_evidence(self) -> None:
        with self.feedback.active("k", "overlap", self.check):
            self.feed(AUTO, stall=True, drops=True)
            for _ in range(11):
                self.feedback.observe(0, AUTO, self.clock.return_value)
                self.clock.return_value += 2
        self.assertEqual(self.feedback.priorities("k"), ({}, False))

    def test_no_reuse_after_connection_change_or_concurrent_opt_out(self) -> None:
        self.feed(AUTO)
        self.check.side_effect = OSError()
        with self.feedback.active("k", "overlap", self.check):
            self.assertIn("Сеть", self.feed(AUTO))
        self.check.side_effect = lambda: self.feedback.configure(0, False)
        with self.feedback.active("k", "split", self.check):
            self.feed(AUTO)
        self.feedback.configure(0, True)
        self.assertEqual(self.feedback.priorities("k"), ({}, False))
