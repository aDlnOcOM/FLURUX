"""Offline measurements of video, call continuity, loss and series ordering."""

import sys
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import Settings  # noqa: E402
from route_manager.flurux_checks import service_datagrams  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402
from route_manager.playback import Playback  # noqa: E402
from route_manager.stability import Plan, Probe, Stability  # noqa: E402
from route_manager.stability_metrics import (  # noqa: E402
    CircuitMetrics,
    DatagramMetrics,
    VideoResult,
    VideoSeries,
)
from route_manager.stability_run import Monitor  # noqa: E402
from route_manager.tor_channels import Channels  # noqa: E402


def trial(*tasks: str, minutes: int = 1) -> Stability:
    """Build a trial that needs no clock or network access."""
    return Stability(Plan("custom", minutes, tasks, 15, target=720), backup_off=True, protect=True)


def sample(t: int) -> Playback:
    """Generate increasing counters with one second of accumulated waiting."""
    return Playback(
        720,
        1280,
        first_ms=300,
        frames=30 * t,
        stream="s12345678",
        state="playing",
        waits=int(t >= 10),
        waiting_ms=1000 * int(t >= 10),
        dropped=0,
    )


class StabilityMetricsTests(unittest.TestCase):
    def test_measured_time_and_quality(self) -> None:
        """Remove buffering and ambiguous transitions from the share denominator."""
        run = trial("video")
        for t in range(61):
            run.tick(t)
            reading = sample(t)
            if t > 30:
                reading = replace(reading, width=640, height=360)
            run.player(t, reading)
        run.finish(60)
        self.assertEqual(run.metrics.heights, {720: 29.0, 360: 29.0})
        self.assertEqual(run.video_result(), VideoResult(300, 10.0, 10.0, 0.5))
        self.assertIn("50.0%", run.report())
        self.assertNotIn("s12345678", run.report())

    def test_missing_pause_and_changed_player(self) -> None:
        """A paused player and isolated frames give no comparison or invented zeroes."""
        run = trial("video")
        self.assertIn("Перемотки · не измерено", run.report())
        for t in range(61):
            run.tick(t)
            run.player(t, replace(sample(t), state="paused"))
        run.finish(60)
        self.assertEqual(run.metrics.seconds, 0)
        self.assertIsNone(run.video_result())
        self.assertIn("не измерено", run.report())
        for change in ("stream", "route", "cancel", "gap"):
            with self.subTest(change=change):
                run = trial("video")
                for t in range(61):
                    if change == "gap" and 6 < t < 36:
                        continue
                    run.tick(t)
                    p = sample(t)
                    if change == "stream" and t > 30:
                        p = replace(p, stream="other")
                    run.player(t, p)
                    if change == "route" and t == 1:
                        run.route(True)
                run.finish(60, cancelled=change == "cancel")
                self.assertIsNone(run.video_result())

    def test_two_pairs_no_automatic_switch(self) -> None:
        """Allow only matching completed trials in the planned order."""
        group = VideoSeries()
        with self.assertRaises(ValueError):
            group.check("auto", ())
        for mode in "0110":
            run = trial("video", minutes=10)
            for t in range(601):
                run.tick(t)
                p = sample(t)
                if mode == "1":
                    p = replace(p, waits=0, waiting_ms=0)
                run.player(t, p)
            run.finish(600)
            result = run.video_result()
            assert result is not None
            if group.results:
                with self.assertRaises(ValueError):
                    group.check(mode, (replace(run.plan, target=1080),))
            group.add(mode, (run.plan,), result)
        self.assertIn("меньше ожидания у B", group.summary())
        with self.assertRaises(ValueError):
            group.check("0", (run.plan,))
        group.results[3] = group.results[2]
        self.assertIn("Устойчивого преимущества нет", group.summary())

    def test_circuit_observation_requires_rates(self) -> None:
        """Separate unknown, linked idle paths and active paths."""
        data = CircuitMetrics()
        data.add(Channels())
        data.add(Channels(4, (None, None)))
        self.assertIn("не измерено", data.describe())
        data.add(Channels(2, (0.0, 0.0)))
        self.assertEqual(data.peak, 0)
        data.add(Channels(4, (1.0, 2.0)))
        self.assertEqual((data.peak, data.multi, data.readings), (2, 1, 2))

    def test_game_chat_and_voice_are_independent(self) -> None:
        """A restart during protection is not a reported call failure."""
        run = trial("game", "chat", "listen")
        run.tick(12)
        run.manual("chat", "fail")
        run.restart()
        run.tick(19)
        run.manual("chat", "restore")
        run.tick(32)
        run.tick(46)
        run.finish(60)
        for task in run.tasks:
            run.manual(task, "confirm")
        self.assertEqual(run.tasks["chat"].recovery_seconds, [7])
        self.assertEqual(run.tasks["game"].failures, 0)
        self.assertEqual(run.tasks["listen"].failures, 0)
        self.assertTrue(run.protected_restart)
        self.assertEqual(run.verdict, "Обнаружены сбои")
        run = trial("game")
        run.restart()
        self.assertFalse(run.protected_restart)

    def test_individual_udp_samples(self) -> None:
        """Use nearest rank over raw replies, and exclude missing rounds from loss."""
        data = DatagramMetrics()
        self.assertFalse(data.add(None))
        self.assertFalse(data.add((float("nan"),)))
        self.assertIn("не измерено", data.describe()[0])
        for t in range(1, 21, 4):
            data.add((t, t + 1, t + 2, t + 3))
        self.assertIn("медиана 10.5 мс   P95 19.0 мс", data.describe()[0])
        run = trial("udp")
        for i, batch in enumerate(((5.0,), (), (), (10.0, 11.0, 12.0))):
            reading = Probe("udp", i * 15, i * 15 + 2, "udp", datagrams=batch)
            run.probe(reading)
            run.probe(reading)
            run.tick((i + 1) * 15)
        run.finish(60)
        self.assertEqual((run.udp.outages, run.udp.sent), (1, 16))
        self.assertEqual(run.tasks["udp"].recovery_seconds, [30])
        self.assertIn("Потери · 75.0%", run.report())

    def test_stun_is_opt_in_and_never_starts_in_tor(self) -> None:
        """A stale selection cannot initiate a direct probe during a Tor trial."""
        run = trial("udp", "youtube")
        with self.assertRaises(ValueError):
            Monitor(run.plan, Settings(), run, 0)
        monitor = Monitor(run.plan, Settings(mode="tor"), run, 0, server="stun.test:3478")
        with patch("route_manager.stability_run.threading.Thread") as worker:
            monitor.poll(1)
            worker.assert_not_called()
        cfg = Settings(mode="zapret", flow_profile=MODE, flurux_options=Policy(voice=True).encode())
        monitor = Monitor(run.plan, cfg, run, 0, server="stun.test:3478")
        with (
            patch("route_manager.stability_run.monotonic", side_effect=[1.0, 2.0]),
            patch(
                "route_manager.stability_run.service_datagrams", return_value=(22.0, 33.0)
            ) as udp,
        ):
            monitor._sample("udp")
            monitor.poll(3, ready=False)
            udp.assert_called_once_with(cfg, "stun.test:3478", monitor.stop)
        self.assertEqual(run.udp.sent, 4)
        self.assertNotIn("stun.test", run.report())

    def test_ignore_stun_if_route_changes_or_target_excluded(self) -> None:
        """Filter excluded addresses before sending and drop stale readings."""
        cfg = Settings(mode="zapret", flow_profile=MODE, flurux_options=Policy(voice=True).encode())
        with (
            patch(
                "route_manager.flurux_checks.stun_addresses", return_value=("excluded", ())
            ) as addresses,
            patch("route_manager.flurux_checks.stun_samples", return_value=(12.0,)) as send,
            patch("route_manager.flurux_checks._route", side_effect=["before", "after"]),
        ):
            self.assertIsNone(service_datagrams(cfg, "stun.test:3478", threading.Event()))
            send.assert_not_called()
            addresses.return_value = ("", ("192.0.2.1",))
            self.assertIsNone(service_datagrams(cfg, "stun.test:3478", threading.Event()))
            send.assert_called_once()
