"""Offline Windows selection, protected cache and connectivity regressions."""

import ctypes as ct
import json
import sys
import tempfile
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from dataclasses import replace
from itertools import count
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager import windows  # noqa: E402
from route_manager.config import ZapretConfig  # noqa: E402
from route_manager.engine_metrics import EngineReading  # noqa: E402
from route_manager.flurux_archive import decode, encode  # noqa: E402
from route_manager.flurux_memory import LIFETIME, HistoryDecision, SelectionMemory  # noqa: E402
from route_manager.flurux_policy import METHODS, SELECTIONS, Policy  # noqa: E402
from route_manager.flurux_review import SelectionAttempt, SelectionReport  # noqa: E402
from route_manager.flurux_runtime import (  # noqa: E402
    RouteChanged,
    Sites,
    YouTubeUnavailable,
    _restart_allowed,
    _watch,
    choose,
    run_adaptive,
)
from route_manager.flurux_selection import Reply, WatchPace  # noqa: E402
from route_manager.playback import Playback  # noqa: E402
from route_manager.profiles import protect  # noqa: E402
from route_manager.recovery import RecoveryControl  # noqa: E402
from route_manager.video_feedback import VideoFeedback  # noqa: E402

RUNTIME = "route_manager.flurux_runtime."
YT = "www.youtube.com"
CHAT = "discord.com"
OK = Reply(200, 50)
ERROR = Reply(0, None, "curl 28")


class RecoveryTests(TestCase):
    def setUp(self) -> None:
        self.directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = Mock()
        self.memory = SelectionMemory(self.directory, self.log)
        self.p = Policy(method="auto", include_services=True, workers="1")
        self.cfg = ZapretConfig(Path("winws2.exe"), self.p.code(), (), adaptive=self.p)
        self.enterContext(patch(RUNTIME + "route_interface", return_value=8))
        self.network = self.enterContext(
            patch(RUNTIME + "route_network", return_value=b"adapter-network")
        )
        self.hint = self.enterContext(patch(RUNTIME + "internet_hint", return_value=True))
        self.sites = Sites({YT: "192.0.2.4", CHAT: "192.0.2.5"}, "both", 1, {})
        self.key = self.sites.memory_key(self.cfg)
        self.assertTrue(self.key)
        self.enterContext(patch(RUNTIME + "resolve_sites", return_value=self.sites))
        self.sample = self.enterContext(patch(RUNTIME + "sample", return_value=OK))
        self.bench = self.enterContext(patch(RUNTIME + "Benchmark")).return_value
        self.bench.running.side_effect = lambda cfg, stop: nullcontext(lambda: None)
        self.outcome = Mock()
        self.reviews: list[SelectionReport] = []
        self.bindings: list[tuple[bytes, ...]] = []
        self.addCleanup(self.verify_exports)

    def verify_exports(self) -> None:
        """Replay every completed, cancelled or partial attempt covered by this suite."""
        for report in self.reviews:
            for focus in ("Все сайты", "YouTube", "Discord"):
                raw = encode(report, focus)
                restored, priority = decode(raw)
                self.assertEqual(restored.text(priority), report.text(focus))
                for secret in (YT, CHAT, "adapter-network", "192.0.2", self.key):
                    self.assertNotIn(secret.encode(), raw)

    def connect(
        self, cfg: ZapretConfig | None = None, *, recovery: RecoveryControl | None = None
    ) -> None:
        """Activate one profile, stopping as soon as the engine is reported ready."""
        stop = threading.Event()
        run_adaptive(
            cfg or self.cfg,
            stop,
            self.log,
            Mock(),
            lambda _: stop.set(),
            self.outcome,
            memory=self.memory,
            recovery=recovery,
            review=self.reviews.append,
            bind_review=self.bindings.append,
        )

    def test_playback_is_a_tiebreaker_after_service_coverage_and_https_success(self) -> None:
        lost = ""

        def response(host: str, address: str, family: str, stop: threading.Event) -> Reply:
            selected = SELECTIONS[
                self.p.selection_id(self.bench.running.call_args.args[0].strategy)
            ]
            if selected == "split" and host == CHAT and lost:
                if (
                    lost == "all"
                    or sum(
                        call.args[0].strategy == self.p.code("split")
                        for call in self.bench.running.call_args_list
                    )
                    == 1
                ):
                    return ERROR
            return Reply(200, {"split": 200, "disorder": 20, "overlap": 40}[selected])

        self.sample.side_effect = response
        for lost, scores, expected in (
            ("", {}, "disorder"),
            ("", {"split": 1080}, "split"),
            ("", {"disorder": -1}, "overlap"),
            ("all", {"split": 2160}, "disorder"),
            ("one", {"split": 2160}, "disorder"),
        ):
            with self.subTest(lost=lost, scores=scores):
                self.bench.reset_mock()
                chosen = choose(
                    self.bench, self.cfg, self.sites, threading.Event(), self.log, video=scores
                )
                assert chosen
                self.assertEqual(chosen.method, expected)

    def test_stalls_only_affect_the_next_connection_and_do_not_restart_a_live_session(self) -> None:
        video = VideoFeedback(0, True)
        self.memory.save(self.key, "overlap")
        stop = threading.Event()

        def ready(label: str) -> None:
            for i in range(11):
                frame = Playback(
                    720,
                    1280,
                    waits=i // 5,
                    waiting_ms=i // 5 * 2200,
                    frames=20 + 40 * i,
                    dropped=0,
                    action="auto",
                    stream="d12345678",
                )
                video.observe(0, frame, clock.return_value)
                clock.return_value += 2
            stop.set()

        with patch("route_manager.video_feedback.monotonic", return_value=50.0) as clock:
            run_adaptive(
                self.cfg, stop, self.log, Mock(), ready, memory=self.memory, feedback=video
            )
            self.bench.running.assert_called_once()
            self.assertEqual(self.memory.read(self.key), "overlap")
            self.bench.reset_mock()
            stop.clear()
            run_adaptive(
                self.cfg,
                stop,
                self.log,
                Mock(),
                lambda _: stop.set(),
                memory=self.memory,
                feedback=video,
            )
            self.assertEqual(self.bench.running.call_count, 2)
            self.assertEqual(self.memory.read(self.key), "overlap+split")

    def test_video_candidate_losing_discord_on_final_check_returns_to_verified_cache(self) -> None:
        video = VideoFeedback(1080, True)
        self.memory.save(self.key, "split+disorder")
        stop = threading.Event()
        with patch("route_manager.video_feedback.monotonic", return_value=500.0) as clock:
            with video.active(self.key, "overlap", self.sites.check_routes):
                for i in range(11):
                    frame = Playback(
                        1080,
                        1920,
                        dropped=0,
                        frames=50 + i * 40,
                        action="request",
                        formats=(1080, 720),
                        stream="d12345678",
                    )
                    video.observe(1080, frame, clock.return_value)
                    clock.return_value += 2
            self.sample.side_effect = [OK, OK] * 3 + [OK, ERROR] + [OK, OK] * 2
            run_adaptive(
                self.cfg,
                stop,
                self.log,
                Mock(),
                lambda _: stop.set(),
                self.outcome,
                memory=self.memory,
                feedback=video,
                review=self.reviews.append,
            )
        entries = [item.args[0].strategy for item in self.bench.running.call_args_list]
        self.assertEqual(
            entries, [self.p.code("split+overlap")] * 2 + [self.p.code("split+disorder")]
        )
        self.assertEqual(self.memory.read(self.key), "split+disorder")
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertIn("2/2", self.outcome.call_args.args[0])
        timeline = self.reviews[-1].timeline
        assert timeline
        self.assertEqual(
            [r.phase for r in timeline.steps[-3:]],
            [
                "Возврат к прежнему методу",
                "Из памяти",
                "Из памяти",
            ],
        )
        self.assertIn("Discord", timeline.summary())
        self.assertEqual(self.reviews[-1].history, HistoryDecision("video", "verified"))

    def test_video_preference_never_changes_the_healthy_discord_method_in_paired_recovery(
        self,
    ) -> None:
        self.sites.working = frozenset({CHAT})
        self.sites.affected = frozenset({YT})
        result = choose(
            self.bench,
            self.cfg,
            self.sites,
            threading.Event(),
            self.log,
            "split",
            video={"overlap": 1080},
        )
        assert result
        self.assertEqual(result.method, "split+overlap")
        self.assertEqual(len(result.rounds), 3)
        self.assertEqual(result.fallback, "split")

    def test_network_identity_and_hint_layout(self) -> None:
        self.assertEqual(ct.sizeof(windows._InterfaceRow), 1352)
        self.assertEqual(windows._InterfaceRow.network.offset, 1168)
        self.assertEqual(ct.sizeof(windows._ConnectivityHint), 12)
        self.assertEqual(windows.route_network(0), b"")
        self.assertFalse(windows.internet_hint(0))
        index = windows.route_interface("127.0.0.1")
        self.assertIn(len(windows.route_network(index)), (0, 32))
        with patch.object(windows, "_hint", None):
            self.assertIsNone(windows.internet_hint(index))

    def test_first_connect_then_same_network_uses_one_lease_and_two_checks(self) -> None:
        self.connect()
        self.assertEqual(self.reviews[-1].history, HistoryDecision("empty", write="saved"))
        self.assertEqual(self.sample.call_count, 16)
        self.assertEqual(self.bench.running.call_count, 6)
        remembered = self.memory.read(self.key)
        self.assertIn(remembered, METHODS)
        ciphertext = self.memory.path.read_bytes()
        fields = json.loads(protect(ciphertext, decrypt=True))
        self.assertEqual(set(fields), {"version", "entries"})
        self.assertEqual(fields["version"], 2)
        self.assertEqual(len(fields["entries"]), 1)
        self.assertEqual(set(fields["entries"][0]), {"key", "method", "time", "network"})
        self.assertNotIn(remembered.encode(), ciphertext)
        for private in (YT, CHAT, "192.0.2", "adapter-network"):
            self.assertNotIn(private, str(fields))
        self.bench.reset_mock()
        self.sample.reset_mock()
        self.connect()
        self.bench.running.assert_called_once()
        self.assertEqual(self.bench.running.call_args.args[0].strategy, self.p.code(remembered))
        self.assertEqual(self.sample.call_count, 4)
        self.assertEqual(self.memory.path.read_bytes(), ciphertext)
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertIn("2/2", self.outcome.call_args.args[0])
        self.assertEqual(self.reviews[-1].history, HistoryDecision("match", "verified"))
        self.assertIn("Срок не продлён", self.reviews[-1].text("Все сайты"))

    def test_history_diagnoses_context_without_reusing_partial_matches(self) -> None:
        network = (b"adapter-network",)
        self.memory.save(self.key, "split", network)
        before = self.memory.path.read_bytes()
        for cfg in (
            replace(self.cfg, ip_family="ipv4"),
            replace(self.cfg, excluded_ips=("192.0.2.100",)),
            replace(self.cfg, tcp_ports="443,8443"),
        ):
            self.assertEqual(
                self.memory.lookup(self.sites.memory_key(cfg), network), ("", "conditions")
            )
        self.assertEqual(self.memory.lookup("d" * 64, (b"other",)), ("", "other_network"))
        self.assertEqual(self.memory.lookup("d" * 64, ()), ("", "no_match"))
        self.assertEqual(self.memory.path.read_bytes(), before)
        self.connect(replace(self.cfg, ip_family="ipv4"))
        self.assertEqual(self.reviews[-1].history, HistoryDecision("conditions", write="saved"))
        self.assertEqual(self.bench.running.call_count, 6)
        self.assertEqual(self.memory.read(self.key), "split")
        self.connect()
        self.assertEqual(self.reviews[-1].history, HistoryDecision("match", "verified"))

    def test_clock_rollback_preserves_history_and_expiration_is_explained(self) -> None:
        with patch("route_manager.flurux_memory.time", return_value=1000) as clock:
            self.memory.save(self.key, "split")
            original = self.memory.path.read_bytes()
            clock.return_value = 999
            self.connect()
            self.assertEqual(self.reviews[-1].history, HistoryDecision("clock"))
            self.assertFalse(self.memory.save("b" * 64, "split"))
            self.assertEqual(self.memory.path.read_bytes(), original)
            clock.return_value = 1000 + LIFETIME - 1
            self.connect()
            self.assertEqual(self.reviews[-1].history, HistoryDecision("match", "verified"))
            self.assertEqual(self.memory.path.read_bytes(), original)
            clock.return_value += 1
            self.assertEqual(self.memory.entries(), [])
            self.connect()
            self.assertEqual(self.reviews[-1].history, HistoryDecision("expired", write="saved"))
            self.assertEqual(self.memory.entries()[0].time, int(clock.return_value))
            self.assertIn("не менее 24 часов", self.reviews[-1].text("Все сайты"))

    def test_failed_read_is_not_an_empty_cache_or_permission_to_overwrite(self) -> None:
        self.memory.save(self.key, "split")
        original = self.memory.path.read_bytes()
        with patch(
            "route_manager.flurux_memory.protect", side_effect=FileNotFoundError("private.invalid")
        ):
            self.connect()
            self.assertEqual(self.reviews[-1].history, HistoryDecision("unreadable"))
            self.assertTrue(self.outcome.call_args.args[1])
            self.assertEqual(self.memory.path.read_bytes(), original)
        self.assertEqual(self.memory.read(self.key), "split")
        self.assertNotIn("private.invalid", str(self.log.call_args_list))
        for invalid in (
            b"damaged",
            b"z" * 8193,
            protect(b'{"version":3,"entries":[]}'),
            protect(b'{"version":2,"entries":[{}]}'),
        ):
            self.memory.path.write_bytes(invalid)
            self.assertFalse(self.memory.save("c" * 64, "overlap"))
            self.assertFalse(self.memory.forget(self.key))
            self.assertEqual(self.memory.path.read_bytes(), invalid)
            self.assertEqual(self.memory.lookup(self.key, ()), ("", "unreadable"))
        self.assertTrue(self.memory.forget())
        self.assertTrue(self.memory.save(self.key, "split"))

    def test_unidentified_network_never_opens_the_cache(self) -> None:
        self.network.return_value = b""
        sites = Sites(self.sites.addresses, "both", 1, {})
        with (
            patch(RUNTIME + "resolve_sites", return_value=sites),
            patch.object(
                self.memory, "_load", side_effect=AssertionError("unexpected history read")
            ),
        ):
            self.connect()
        self.assertEqual(self.reviews[-1].history, HistoryDecision("unknown_network"))
        self.assertTrue(self.outcome.call_args.args[1])

    def test_review_is_offline_task_specific_and_uses_no_private_fields(self) -> None:
        """Replay one comparison without calling the engine, HTTP client or storage."""

        def reply(host: str, *_: object) -> Reply:
            strategy = self.bench.running.call_args.args[0].strategy
            method = SELECTIONS[self.p.selection_id(strategy)]
            times = {"split": (5, 60), "disorder": (55, 20), "overlap": (150, 150)}
            return Reply(200, times[method][int(host == CHAT)], "sensitive", "test-token")

        self.sample.side_effect = reply
        self.connect()
        self.assertEqual(len(self.reviews), 1)
        report = self.reviews[0]
        self.assertTrue(report.comparable)
        self.assertEqual(report.selected, "split")
        self.assertIn("оставить", report.recommendation("YouTube"))
        self.assertIn("Перестановка", report.recommendation("Discord"))
        self.assertIn("20 мс против 60 мс", report.recommendation("Discord"))
        self.assertIn("После запуска", report.text("Все сайты"))
        for private in (
            "sensitive",
            "test-token",
            CHAT,
            YT,
            "adapter-network",
            "192.0.2",
            self.key,
        ):
            self.assertNotIn(private, repr(report))
        self.assertEqual(self.bench.running.call_count, 6)
        self.assertEqual(self.sample.call_count, 16)
        self.assertEqual(self.memory.read(self.key), "split")
        self.connect()
        self.assertEqual(len(self.reviews), 2)
        self.assertIn("Из памяти", self.reviews[-1].text("Все сайты"))
        self.assertFalse(self.reviews[-1].comparable)

    def test_legacy_cache_bounded_history_network_forget_and_expiry(self) -> None:
        """Migrate in place on next write without renewing other entries."""
        legacy = {"key": self.key, "method": "split", "time": 500}
        self.memory.path.write_bytes(protect(json.dumps(legacy).encode()))
        other = "a" * 64
        with patch("route_manager.flurux_memory.time", return_value=510):
            self.assertEqual(self.memory.read(self.key), "split")
            self.memory.save(other, "disorder", (b"first",))
            self.memory.save("b" * 64, "overlap", (b"first", b"first"))
            self.memory.save("c" * 64, "split", (b"second",))
            self.assertEqual(len(self.memory.entries()), 4)
            self.assertTrue(self.memory.forget(other, whole_network=True))
            self.assertEqual([v.key for v in self.memory.entries()], ["c" * 64, self.key])
        with patch("route_manager.flurux_memory.time", return_value=500 + LIFETIME):
            self.assertEqual(self.memory.read(self.key), "")
            self.assertEqual(self.memory.read("c" * 64), "split")
            for i in range(10):
                self.memory.save(f"{i:064x}", "disorder", (str(i).encode(),))
            self.assertEqual(
                [v.key for v in self.memory.entries()], [f"{i:064x}" for i in range(9, 1, -1)]
            )
            before = self.memory.path.read_bytes()
            with patch("route_manager.flurux_memory.os.replace", side_effect=PermissionError):
                self.assertFalse(self.memory.forget(f"{9:064x}"))
            self.assertEqual(self.memory.path.read_bytes(), before)

    def test_independent_startup_requires_two_series_then_reuses_the_pair(self) -> None:
        # No common method serves both sites. Only the split+disorder pair works.
        calls: list[tuple[str, str]] = []

        def reply(host: str, address: str, family: str, stop: threading.Event) -> Reply:
            code = self.bench.running.call_args.args[0].strategy
            method = SELECTIONS[self.p.selection_id(code)]
            calls.append((method, host))
            base, _, youtube = method.partition("+")
            if host == CHAT:
                return OK if base == "split" else ERROR
            return OK if (youtube or base) == "disorder" else ERROR

        self.sample.side_effect = reply
        self.connect()
        selected = "split+disorder"
        self.assertEqual(self.memory.read(self.key), selected)
        self.assertEqual(calls.count((selected, YT)), 6)
        self.assertEqual(calls.count((selected, CHAT)), 6)
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertIn("YouTube 3/3", self.outcome.call_args.args[0])
        self.assertIn("Discord 3/3", self.outcome.call_args.args[0])
        self.assertNotIn("192.0.2", str(self.log.call_args_list))
        self.bench.reset_mock()
        self.connect()
        self.bench.running.assert_called_once()
        self.assertEqual(self.bench.running.call_args.args[0].strategy, self.p.code(selected))

    def test_three_youtube_timeouts_leave_budget_for_independent_recovery(self) -> None:
        self.sites.alternate = "192.0.2.9"
        elapsed = 0.0
        attempted: list[tuple[str, str]] = []

        def stalled(host: str, address: str, family: str, stop: threading.Event) -> Reply:
            nonlocal elapsed
            code = self.bench.running.call_args.args[0].strategy
            key = SELECTIONS[self.p.selection_id(code)]
            attempted.append((key, host))
            if host == YT and "+" not in key:
                elapsed += 4.0
                return ERROR
            elapsed += 0.1
            return OK

        def launch(cfg: ZapretConfig, stop: threading.Event) -> nullcontext:
            nonlocal elapsed
            elapsed += 1.5
            return nullcontext(lambda: None)

        self.sample.side_effect = stalled
        self.bench.running.side_effect = launch
        with patch(RUNTIME + "monotonic", side_effect=lambda: elapsed):
            result = choose(self.bench, self.cfg, self.sites, threading.Event(), self.log)
        assert result
        self.assertLess(elapsed, 36)
        self.assertEqual(result.fallback, "split")
        self.assertEqual(result.method, "split+disorder")
        self.assertEqual(result.confirmed(), {YT, CHAT})
        self.assertEqual(attempted.count(("split", YT)), 4)
        self.assertEqual(attempted.count(("split", CHAT)), 3)
        self.assertEqual(attempted.count((result.method, YT)), 3)
        self.assertIn("YouTube 0/3", str(self.log.call_args_list))
        self.assertIn("Discord 3/3", str(self.log.call_args_list))

    def test_two_fast_youtube_only_candidates_cannot_displace_discord(self) -> None:
        def reply(host: str, address: str, family: str, stop: threading.Event) -> Reply:
            code = self.bench.running.call_args.args[0].strategy
            key = SELECTIONS[self.p.selection_id(code)]
            if host == CHAT:
                return Reply(200, 300) if key.startswith("overlap") else ERROR
            return ERROR if key == "overlap" else Reply(200, 5)

        self.sample.side_effect = reply
        result = choose(self.bench, self.cfg, self.sites, threading.Event(), self.log)
        assert result
        self.assertEqual(result.fallback, "overlap")
        self.assertTrue(result.method.startswith("overlap+"))
        self.assertEqual(result.confirmed(), {YT, CHAT})

    def test_candidate_launch_failure_keeps_old_method(self) -> None:
        self.sites.affected = frozenset({YT})
        self.sites.working = frozenset({CHAT})
        self.bench.running.side_effect = OSError("private")
        self.assertIsNone(
            choose(self.bench, self.cfg, self.sites, threading.Event(), self.log, "split")
        )
        self.assertNotIn("private", str(self.log.call_args_list))
        self.assertFalse(self.memory.path.exists())

    def test_youtube_recovery_never_changes_the_other_rules(self) -> None:
        self.sites.affected = frozenset({YT})
        self.sites.working = frozenset({CHAT})
        for incumbent in SELECTIONS:
            with self.subTest(incumbent=incumbent):
                self.bench.reset_mock()
                self.sample.side_effect = [OK, ERROR] + [OK, OK] * 3
                result = choose(
                    self.bench, self.cfg, self.sites, threading.Event(), self.log, incumbent
                )
                assert result
                self.assertEqual(result.fallback, incumbent)
                self.assertEqual(len(result.rounds), 3)
                self.assertEqual(self.bench.running.call_count, 2)
                for call in self.bench.running.call_args_list:
                    code = call.args[0].strategy
                    candidate = SELECTIONS[self.p.selection_id(code)]
                    self.assertNotEqual(candidate, incumbent)
                    self.assertEqual(candidate.partition("+")[0], incumbent.partition("+")[0])
                    self.assertEqual(code[5:], self.p.code(incumbent)[5:])

    def test_second_series_failure_restores_previous_choice_without_cache_update(self) -> None:
        @contextmanager
        def running(cfg: ZapretConfig, stop: threading.Event) -> Iterator[Callable[[], None]]:
            self.bench.metrics(EngineReading("private.invalid", True, 50, 1, 2048, 2))
            try:
                yield lambda: None
            finally:
                self.bench.metrics(EngineReading("private.invalid", False, 90, 3, 4096, 10))

        self.bench.running.side_effect = running
        for failure in (ERROR, Reply(429, None), RouteChanged("moved")):
            with self.subTest(failure=failure):
                self.sites.unavailable.clear()
                self.sites.affected = frozenset({YT})
                self.sites.working = frozenset({CHAT})
                self.bench.reset_mock()
                self.memory.save(self.key, "split+overlap")
                saved = self.memory.path.read_bytes()
                self.sample.side_effect = [OK, OK] * 6 + [OK, failure]
                stop = threading.Event()
                seen: list[str] = []

                def ready(label: str) -> None:
                    seen.append(label)
                    if len(seen) == 2:
                        stop.set()

                with patch(RUNTIME + "_watch", side_effect=[self.sites, None]):
                    before = len(self.reviews)
                    metrics = Mock()
                    run_adaptive(
                        self.cfg,
                        stop,
                        self.log,
                        Mock(),
                        ready,
                        self.outcome,
                        memory=self.memory,
                        metrics=metrics,
                        review=self.reviews.append,
                    )
                first, recovery = self.reviews[before:]
                self.assertEqual(metrics.call_count, 8)
                assert first.engine and recovery.engine
                self.assertEqual([e.work_us for e in first.engine], [None])
                self.assertEqual([e.work_us for e in recovery.engine], [3000, 3000, None])
                self.assertIn("попыток возврата 1", recovery.text("Discord"))
                self.assertIn("готово 3 из 3 · перезапусков маршрута 2", recovery.text("Discord"))
                self.assertIn("CPU 9.0 мс", recovery.text("Discord"))
                self.assertNotIn(b"private.invalid", encode(recovery, "Discord"))
                assert first.timeline is not None and recovery.timeline is not None
                self.assertEqual(first.timeline.origin, "Подключение")
                self.assertEqual(first.timeline.steps[-1].phase, "Из памяти")
                self.assertEqual(recovery.timeline.origin, "Восстановление")
                self.assertEqual(recovery.history, HistoryDecision("recovery"))
                phases = [step.phase for step in recovery.timeline.steps]
                self.assertEqual(
                    [phases[e.step - 1] for e in recovery.engine],
                    ["Запуск метода", "Запуск выбранного метода", "Возврат к прежнему методу"],
                )
                self.assertNotIn("Из памяти", phases)
                self.assertIn("Проверка YouTube", phases)
                self.assertEqual(phases[-1], "Возврат к прежнему методу")
                self.assertEqual(len(seen), 2)
                self.assertEqual(seen[0], seen[1])
                self.assertEqual(self.bench.running.call_count, 4)
                self.assertEqual(
                    self.bench.running.call_args.args[0].strategy, self.p.code("split+overlap")
                )
                self.assertFalse(self.outcome.call_args.args[1])
                self.assertEqual(self.memory.path.read_bytes(), saved)

    def test_second_address_is_not_a_vote_or_permission_to_restart(self) -> None:
        self.sites.alternate = "192.0.2.9"
        for answer in (OK, Reply(429, None), Reply(0, None, "curl 60")):
            self.sites.unavailable.clear()
            self.sample.reset_mock()
            self.sample.side_effect = [ERROR, OK, ERROR, OK, answer]
            stop = threading.Event()
            with (
                patch.object(stop, "wait", side_effect=[False, False, True]),
                patch(RUNTIME + "monotonic", side_effect=count(0, 1000)),
            ):
                result = _watch(
                    replace(self.cfg, adaptive=replace(self.p, watch=True)),
                    stop,
                    Mock(),
                    self.log,
                    self.outcome,
                    False,
                    WatchPace(60),
                    None,
                    RecoveryControl("auto"),
                )
            self.assertIsNone(result)
            self.assertEqual(self.sample.call_args.args[1], self.sites.alternate)
            self.assertEqual(self.sites.addresses[YT], "192.0.2.4")
            self.assertFalse(self.outcome.call_args.args[1])
            self.assertNotIn(self.sites.alternate, str(self.log.call_args_list))
            self.assertFalse(self.memory.path.exists())

    def test_rate_limit_and_timeout_stop_targeted_selection(self) -> None:
        self.sites.affected = frozenset({YT})
        self.sites.working = frozenset({CHAT})
        self.sample.side_effect = [Reply(429, None), OK]
        args = (self.bench, self.cfg, self.sites, threading.Event(), self.log, "split")
        self.assertIsNone(choose(*args))
        self.bench.running.assert_called_once()
        self.sites.unavailable.clear()
        self.bench.reset_mock()
        with patch(RUNTIME + "monotonic", side_effect=[0, 37]):
            self.assertIsNone(choose(*args))
        self.bench.running.assert_not_called()

    def test_scope_changes_and_unavailable_targets_never_use_saved_choice(self) -> None:
        for cfg in (
            replace(self.cfg, ip_family="ipv4"),
            replace(self.cfg, adaptive=replace(self.p, tcp_limit="8")),
            replace(self.cfg, excluded_ips=("192.0.2.100",)),
            replace(self.cfg, tcp_ports="443,8443"),
        ):
            self.assertNotEqual(self.key, self.sites.memory_key(cfg))
        with patch("route_manager.flowseal.BASE_HASH", "different"):
            self.assertNotEqual(self.key, self.sites.memory_key(self.cfg))
        with patch(RUNTIME + "route_network", return_value=b"different-network"):
            replacement = Sites(self.sites.addresses, "both", 1, {})
            self.assertNotEqual(self.key, replacement.memory_key(self.cfg))
            with self.assertRaises(RouteChanged):
                self.sites.measure(threading.Event())
            self.sample.assert_not_called()
        moved = Sites({YT: "192.0.2.12", CHAT: "192.0.2.10"}, "both", 1, {})
        self.assertEqual(self.key, moved.memory_key(self.cfg))
        v6 = Sites({YT: "2001:db8::4", CHAT: "192.0.2.10"}, "both", 1, {})
        self.assertNotEqual(self.key, v6.memory_key(self.cfg))
        with patch(RUNTIME + "route_network", return_value=b""):
            self.assertFalse(Sites(self.sites.addresses, "both", 1, {}).memory_key(self.cfg))
        self.sites.unavailable[CHAT] = "DNS"
        self.assertFalse(self.sites.memory_key(self.cfg))

    def test_expiration_unknown_method_corruption_and_write_failure(self) -> None:
        with patch("route_manager.flurux_memory.time", return_value=500):
            self.memory.save(self.key, "split")
        for stamp, expected in (
            (499, ""),
            (500, "split"),
            (500 + LIFETIME - 1, "split"),
            (500 + LIFETIME, ""),
        ):
            with patch("route_manager.flurux_memory.time", return_value=stamp):
                self.assertEqual(self.memory.read(self.key), expected)
                self.assertEqual(self.memory.read("other"), "")
        for raw in (
            b"broken",
            b"z" * 8193,
            protect(b"[]"),
            protect(json.dumps({"key": self.key, "method": "--other", "time": 500}).encode()),
        ):
            self.memory.path.write_bytes(raw)
            with patch("route_manager.flurux_memory.time", return_value=500):
                self.assertFalse(self.memory.read(self.key))
        self.assertTrue(self.memory.forget())
        with patch("route_manager.flurux_memory.os.replace", side_effect=PermissionError):
            self.connect()
        self.assertEqual(self.reviews[-1].history, HistoryDecision("empty", write="failed"))
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertFalse(list(self.directory.iterdir()))

    def test_stale_result_rejected_on_second_check_then_full_selection(self) -> None:
        self.memory.save(self.key, "split")
        self.sample.side_effect = [OK, OK, ERROR, OK] + [OK] * 16
        self.connect()
        self.assertEqual(self.sample.call_count, 20)
        self.assertEqual(self.reviews[-1].history, HistoryDecision("match", "rejected", "saved"))
        self.assertEqual(self.bench.running.call_count, 7)
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertIn(self.memory.read(self.key), METHODS)

    def test_offline_start_preserves_previous_choice_and_avoids_new_search(self) -> None:
        self.memory.save(self.key, "split")
        self.hint.return_value = False
        self.sample.return_value = ERROR
        with self.assertRaisesRegex(OSError, "Проверьте сеть"):
            self.connect()
        self.assertEqual(self.reviews[-1].history, HistoryDecision("match", "offline"))
        self.bench.running.assert_called_once()
        self.assertEqual(self.memory.read(self.key), "split")
        self.outcome.assert_not_called()

    def test_review_only_exports_known_failure_labels(self) -> None:
        """Expose the last failed stage even when the final retry succeeded."""
        attempt = SelectionAttempt(self.reviews.append, pending=True)
        attempt.unavailable["private.site"] = "Ошибка DNS · private.net"
        rows = attempt.check("split", "После запуска")
        rows.extend(
            [
                {YT: Reply(503, None), CHAT: Reply(403, None, "private")},
                {YT: Reply(0, None, "curl 28", "private", "Согласование TLS"), CHAT: OK},
                {YT: OK, CHAT: OK, "private.net": ERROR},
            ]
        )
        attempt.check("split", "Из памяти").append(
            {YT: Reply(0, None, "curl 28", "private", "private")}
        )
        attempt.finish("Подбор не завершён")
        text = self.reviews[0].text("Все сайты")
        self.assertIn("YouTube 1/3", text)
        self.assertIn("тайм-аут (согласование TLS)", text)
        self.assertIn("HTTP 403", text)
        self.assertNotIn("HTTP 503", text)
        self.assertIn("Свой сайт · сбой DNS", text)
        self.assertNotIn("private", repr(self.reviews[0]))

    def test_discord_three_of_three_and_youtube_zero_offer_only_one_backup(self) -> None:
        control = RecoveryControl("protect")
        self.sample.side_effect = lambda host, *args: ERROR if host == YT else OK
        self.connect(recovery=control)
        self.assertIn("YouTube 0/3", self.outcome.call_args.args[0])
        self.assertIn("Discord 3/3", self.outcome.call_args.args[0])
        self.assertEqual(self.reviews[0].result, "Частичный результат")
        self.assertIn("YouTube 0/3", self.reviews[0].text("YouTube"))
        self.assertIn("ответ HTTPS от Discord", self.reviews[0].guidance())
        self.assertIn("Статус звонка неизвестен", self.reviews[0].guidance())
        self.assertEqual(self.bindings, [(b"adapter-network",)])
        self.assertIn("последний сбой — тайм-аут", self.reviews[0].text("YouTube"))
        self.assertFalse(self.reviews[0].comparable)
        self.assertFalse(self.outcome.call_args.args[1])
        self.assertFalse(self.memory.path.exists())
        token = control.youtube_outage()
        assert token
        self.assertTrue(token(threading.Event()))
        control.youtube_failed(Mock())
        self.assertIs(control.youtube_outage(), token)
        self.sample.side_effect = None
        self.assertFalse(token(threading.Event()))
        self.assertIsNone(control.youtube_outage(failed_start=True))
        control.youtube_recovered()
        self.assertIsNone(control.youtube_outage())

    def test_youtube_only_failure_offers_backup_without_marking_a_method_ready(self) -> None:
        control = RecoveryControl()
        sites = Sites({YT: "192.0.2.4"}, "both", 1, {})
        with patch(RUNTIME + "resolve_sites", return_value=sites):
            cfg = replace(self.cfg, adaptive=replace(self.p, discord=False))
            self.sample.return_value = ERROR
            with self.assertRaises(YouTubeUnavailable):
                self.connect(cfg, recovery=control)
            self.outcome.assert_not_called()
            self.assertFalse(self.memory.path.exists())
            self.assertIsNone(control.youtube_outage())
            recheck = control.youtube_outage(failed_start=True)
            assert recheck
            self.assertTrue(recheck(threading.Event()))
            self.sample.return_value = OK
            self.assertFalse(recheck(threading.Event()))
            for reply, online in ((ERROR, False), (Reply(403, 1), True), (Reply(429, 1), True)):
                self.sample.return_value = reply
                self.hint.return_value = online
                control = RecoveryControl()
                with self.assertRaises(OSError):
                    self.connect(cfg, recovery=control)
                self.assertIsNone(control.youtube_outage(failed_start=True))

    def test_partial_confirmation_and_opt_out_do_not_save(self) -> None:
        self.sample.side_effect = [OK, ERROR] * 8
        self.connect()
        self.assertEqual(self.reviews[-1].history, HistoryDecision("empty", write="partial"))
        self.assertFalse(self.outcome.call_args.args[1])
        self.assertFalse(self.memory.path.exists())
        self.sample.side_effect = None
        self.memory.save(self.key, "overlap")
        before = self.memory.path.read_bytes()
        self.bench.reset_mock()
        self.connect(replace(self.cfg, adaptive=replace(self.p, remember=False)))
        self.assertEqual(self.reviews[-1].history, HistoryDecision("disabled"))
        self.assertEqual(self.bench.running.call_count, 6)
        self.assertEqual(before, self.memory.path.read_bytes())

    def test_cached_check_honors_rate_limit_for_remaining_search(self) -> None:
        self.memory.save(self.key, "overlap")
        self.sample.side_effect = [OK, Reply(429, None)] + [OK] * 8
        self.connect()
        self.assertEqual([c.args[0] for c in self.sample.call_args_list].count(CHAT), 1)
        self.assertFalse(self.memory.path.exists())
        self.assertFalse(self.outcome.call_args.args[1])
        self.assertIn("Discord · HTTP 429", self.reviews[0].skipped)
        self.assertEqual(self.reviews[0].history, HistoryDecision("match", "rejected", "partial"))
        timeline = self.reviews[0].timeline
        assert timeline
        self.assertIn("Из памяти", timeline.summary())
        self.assertIn("HTTP 429", timeline.summary())
        measured = [
            p
            for step in timeline.steps
            if step.phase != "Поиск адресов"
            for p in step.probes
            if p.name == "Discord"
        ]
        self.assertEqual(len(measured), 1)
        self.assertIn("HTTP 429 — 1", "\n".join(timeline.cost_lines()))

    def test_timeline_keeps_first_failure_and_secondary_address_separate(self) -> None:
        self.sites.alternate = "2001:db8::22"
        calls = 0

        def answer(host: str, address: str, *_: object) -> Reply:
            nonlocal calls
            calls += 1
            if calls == 1:
                return Reply(0, None, "curl 28", "secret", "Согласование TLS")
            return OK

        self.sample.side_effect = answer
        self.connect()
        report = self.reviews[0]
        timeline = report.timeline
        assert timeline
        self.assertEqual(timeline.origin, "Подключение")
        first = timeline.steps[2]
        self.assertEqual(first.phase, "Первая проба")
        self.assertEqual(len(first.probes), 2)
        self.assertIn("тайм-аут (согласование TLS)", timeline.summary())
        self.assertNotIn("secret", repr(report))
        self.assertNotIn("2001:db8", repr(report))
        self.assertEqual(timeline.steps[3].phase, "Другой адрес")
        self.assertEqual(timeline.steps[3].probes[0].family, "IPv6")
        self.assertIn("на другом адресе 1", "\n".join(timeline.cost_lines()))
        self.assertEqual(timeline.steps[-1].phase, "После запуска")
        self.assertEqual(report.result, "Все сайты ответили")
        self.assertEqual(
            sum(len(s.probes) for s in timeline.steps if s.phase != "Поиск адресов"), calls
        )
        self.assertEqual(sum(t.total for c in report.candidates for t in c.tasks), calls - 1)

    def test_timeline_dns_failure_and_cached_route_change(self) -> None:
        failed = Sites({}, "both", 1, {YT: "Ошибка DNS · private.invalid"})
        with patch(RUNTIME + "resolve_sites", return_value=failed), self.assertRaises(OSError):
            self.connect()
        lookup = self.reviews[0].timeline
        assert lookup
        self.assertIn("сбой DNS", lookup.summary())
        self.assertNotIn("private.invalid", repr(lookup))
        self.memory.save(self.key, "split")
        self.sample.side_effect = RouteChanged("private.invalid")
        with self.assertRaises(RouteChanged):
            self.connect()
        timeline = self.reviews[-1].timeline
        assert timeline
        self.assertIn("Сеть изменилась", self.reviews[-1].result)
        self.assertEqual(timeline.steps[-1].interruption, "сеть изменилась")
        self.assertEqual(timeline.steps[-1].phase, "Из памяти")
        self.assertNotIn("private.invalid", repr(timeline))
        self.assertEqual(self.memory.read(self.key), "split")

    def test_one_cache_miss_does_not_erase_another_network(self) -> None:
        self.memory.save("d" * 64, "disorder", (b"other",))
        self.memory.save(self.key, "split", (b"adapter-network",))
        self.sample.side_effect = [OK, Reply(429, None)] + [OK] * 8
        self.connect()
        self.assertEqual(self.memory.read(self.key), "")
        self.assertEqual(self.memory.read("d" * 64), "disorder")

    def test_cancellation_during_saved_check_keeps_cache_and_never_starts_selection(self) -> None:
        self.memory.save(self.key, "overlap")
        self.sample.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            self.connect()
        self.outcome.assert_not_called()
        self.bench.running.assert_called_once()
        self.assertEqual(self.memory.read(self.key), "overlap")
        self.assertEqual(self.reviews[0].result, "Подбор отменён")
        timeline = self.reviews[0].timeline
        assert timeline
        self.assertEqual(timeline.steps[-1].interruption, "отменено")
        self.assertEqual(timeline.steps[-1].phase, "Из памяти")
        self.assertEqual(self.bindings, [])

    def test_rotation_changes_opening_method_and_respects_incumbent(self) -> None:
        for i, method in enumerate(METHODS):
            self.bench.reset_mock()
            result = choose(
                self.bench, self.cfg, self.sites, threading.Event(), self.log, method, offset=i
            )
            order = [c.args[0].strategy for c in self.bench.running.call_args_list]
            self.assertEqual(order[0], self.p.code(method))
            self.assertNotEqual(order[0], order[3])
            self.assertEqual(len(set(order[:3])), 3)
            assert result
            self.assertEqual(result.method, method)

    def watch(
        self, rows: list[tuple[Reply, Reply]], pace: WatchPace, *, manual: bool = False
    ) -> Sites | None:
        """Advance a fixed number of monitoring ticks without sleeping or issuing requests."""
        stop = threading.Event()
        event = threading.Event()
        if manual:
            event.set()
        self.sample.side_effect = [reply for pair in rows for reply in pair]
        with (
            patch.object(stop, "wait", side_effect=[False] * len(rows) + [True]),
            patch(RUNTIME + "monotonic", side_effect=count(0, 0 if manual else 1000)),
        ):
            return _watch(
                replace(self.cfg, adaptive=replace(self.p, watch=True)),
                stop,
                Mock(),
                self.log,
                self.outcome,
                False,
                pace,
                event,
                RecoveryControl("auto"),
            )

    def test_total_outage_no_restart_and_bounded_recovery(self) -> None:
        for hint in (False, None):
            self.hint.return_value = hint
            pace = WatchPace(60)
            self.assertIsNone(self.watch([(ERROR, ERROR)] * 9, pace))
            self.assertEqual(pace.delay, 900)
            self.assertIn("900", self.outcome.call_args.args[0])
            self.watch([(OK, OK)], pace)
            self.assertEqual(pace.delay, 900)
            self.watch([(OK, OK)], pace)
            self.assertEqual(pace.delay, 60)

    def test_confirmation_belongs_to_one_attempt_mode_and_session(self) -> None:
        control = RecoveryControl()
        first = control.begin("YouTube")
        assert first
        self.assertIs(control.pending, first)
        self.assertFalse(RecoveryControl().answer(first, True))
        self.assertFalse(control.commit(first))
        self.assertTrue(control.answer(first, True))
        self.assertFalse(control.answer(first, True))
        control.configure("protect")
        self.assertFalse(control.commit(first))
        self.assertIsNone(control.begin("YouTube"))
        control.configure("confirm")
        new = control.begin("YouTube")
        assert new
        self.assertFalse(control.answer(first, True))
        self.assertTrue(control.answer(new, False))
        self.assertFalse(control.commit(new))
        with patch("route_manager.recovery.monotonic", side_effect=[1, 31]):
            old = control.begin("YouTube")
            assert old
            self.assertFalse(control.answer(old, True))
        self.assertIsNone(control.pending)
        control.configure("auto")
        auto = control.begin("YouTube")
        assert auto
        self.assertIsNone(control.pending)
        self.assertTrue(control.commit(auto))
        self.assertFalse(control.commit(auto))
        self.assertTrue(control.configure("protect"))
        control.ready()
        self.assertFalse(control.configure("confirm"))

    def test_confirmation_rechecks_both_sites_and_rejects_changed_network(self) -> None:
        self.sites.affected = frozenset({YT})
        self.sites.working = frozenset({CHAT})
        stop = threading.Event()
        control = RecoveryControl()

        def approve() -> None:
            request = control.pending
            if request:
                self.assertEqual(request.services, "YouTube")
                self.assertTrue(control.answer(request, True))

        with patch.object(stop, "wait", return_value=False):
            for replies in ([OK, OK], [ERROR, ERROR], [Reply(429, None), OK], [ERROR, OK]):
                self.sites.unavailable.clear()
                self.sample.side_effect = replies
                reason = _restart_allowed(self.sites, control, stop, approve, None)
                self.assertEqual(bool(reason), replies != [ERROR, OK])
                self.assertIsNone(control.pending)
                control.ready()
            self.network.return_value = b"another network"
            reason = _restart_allowed(self.sites, control, stop, approve, None)
            self.assertIn("Сеть изменилась", reason)
            self.assertIsNone(control.pending)

    def test_protected_and_declined_checks_keep_the_engine_running(self) -> None:
        for mode in ("protect", "confirm"):
            control = RecoveryControl(mode)
            stop = threading.Event()
            now = threading.Event()
            self.sample.side_effect = [ERROR, OK] * 2

            def tick(delay: float) -> bool:
                if prompt := control.pending:
                    control.answer(prompt, False)
                elif self.outcome.call_count >= 2:
                    return True
                else:
                    now.set()
                return False

            self.outcome.reset_mock()
            with patch.object(stop, "wait", side_effect=tick):
                result = _watch(
                    replace(self.cfg, adaptive=replace(self.p, watch=True)),
                    stop,
                    Mock(),
                    self.log,
                    self.outcome,
                    False,
                    WatchPace(60),
                    now,
                    control,
                )
            self.assertIsNone(result)
            self.assertIsNone(control.pending)
            self.assertIn("перезапуск", self.outcome.call_args.args[0].lower())
            self.assertIsNotNone(control.youtube_outage())
            self.bench.running.assert_not_called()

    def test_mode_change_during_final_probe_and_manual_recheck_cancel_consent(self) -> None:
        control = RecoveryControl()
        self.sites.affected = frozenset({YT})
        self.sites.working = frozenset({CHAT})
        stop = threading.Event()
        now = threading.Event()

        def change_mode() -> None:
            if prompt := control.pending:
                control.answer(prompt, True)
            else:
                control.configure("protect")

        with patch.object(stop, "wait", return_value=False):
            self.sample.side_effect = [ERROR, OK]
            self.assertTrue(_restart_allowed(self.sites, control, stop, change_mode, now))
            control.configure("confirm")
            now.set()
            self.assertIn(
                "новая проверка", _restart_allowed(self.sites, control, stop, Mock(), now)
            )
        self.assertIsNone(control.pending)
        with patch.object(stop, "wait", return_value=True), self.assertRaises(InterruptedError):
            _restart_allowed(self.sites, control, stop, Mock(), None)
        self.assertIsNone(control.pending)

    def test_two_networks_on_one_adapter_never_share_failures_or_a_saved_method(self) -> None:
        self.memory.save(self.key, "split")
        pace = WatchPace(60)
        identities = [b"adapter-network", b"second-network"] * 120

        def resolve(*_: object) -> Sites:
            self.network.return_value = identities.pop(0)
            return Sites(self.sites.addresses, "both", 1, {})

        with patch(RUNTIME + "resolve_sites", side_effect=resolve):
            self.assertIsNone(self.watch([(OK, ERROR)] * len(identities), pace))
            self.assertFalse(identities)
            self.assertEqual(self.sample.call_count, 480)
            self.bench.running.assert_not_called()
            self.sample.side_effect = None
            identities.append(b"second-network")
            self.connect()
        self.assertEqual(self.bench.running.call_count, 6)
        second = Sites(self.sites.addresses, "both", 1, {})
        self.assertIn(self.memory.read(second.memory_key(self.cfg)), METHODS)
        self.assertEqual(self.memory.read(self.key), "split")
        # Returning to the original network revalidates its own choice.
        self.network.return_value = b"adapter-network"
        self.bench.reset_mock()
        self.sample.reset_mock()
        self.connect()
        self.assertEqual(self.bench.running.call_count, 1)
        self.assertEqual(self.sample.call_count, 4)
        self.assertEqual(self.bench.running.call_args.args[0].strategy, self.p.code("split"))

    def test_recovery_cannot_trade_one_site_for_another_or_leave_failure_unresolved(self) -> None:
        sites = self.watch([(OK, ERROR)] * 2, WatchPace(60))
        assert sites
        self.assertEqual(sites.working, {YT})
        self.assertEqual(sites.affected, {CHAT})
        for row in ([ERROR, OK], [OK, ERROR]):
            with self.subTest(row=row):
                self.sample.side_effect = row * 7
                self.assertIsNone(
                    choose(self.bench, self.cfg, sites, threading.Event(), self.log, "split")
                )
        self.sample.side_effect = [OK, OK] * 7
        self.assertIsNotNone(
            choose(self.bench, self.cfg, sites, threading.Event(), self.log, "split")
        )

    def test_shortlist_keeps_slower_recovery_and_verifies_it_again(self) -> None:
        custom = "example.org"
        sites = Sites({**self.sites.addresses, custom: "192.0.2.6"}, "both", 1, {})
        sites.working = frozenset({YT})
        sites.affected = frozenset({CHAT})
        fast = [OK, ERROR, OK]
        slow = [Reply(200, 120), OK, ERROR]
        self.sample.side_effect = fast * 2 + slow * 3 + fast * 2
        winner = choose(self.bench, self.cfg, sites, threading.Event(), self.log, "split")
        assert winner
        self.assertEqual(winner.method, "overlap")
        self.assertEqual(winner.confirmed(), {YT, CHAT})
        self.assertEqual(self.sample.call_count, 21)

    def test_late_rate_limit_cannot_discard_healthy_site_to_justify_switch(self) -> None:
        sites = self.watch([(OK, ERROR)] * 2, WatchPace(60))
        assert sites
        self.sample.reset_mock()
        self.sample.side_effect = [OK, OK] * 3 + [Reply(429, None), OK] + [OK] * 3
        self.assertIsNone(choose(self.bench, self.cfg, sites, threading.Event(), self.log, "split"))
        self.assertEqual([c.args[0] for c in self.sample.call_args_list].count(YT), 4)
        self.assertEqual(self.sample.call_count, 8)
        self.assertEqual(self.bench.running.call_count, 4)

    def test_recovery_can_restore_one_of_several_failed_sites(self) -> None:
        sites = self.watch([(ERROR, ERROR)] * 2, WatchPace(60))
        assert sites
        self.assertEqual(sites.affected, {YT, CHAT})
        self.sample.side_effect = [Reply(429, None), OK] + [OK] * 6
        winner = choose(self.bench, self.cfg, sites, threading.Event(), self.log, "split")
        assert winner
        self.assertEqual(winner.confirmed(), {CHAT})

    def test_initial_verification_requires_a_site_confirmed_during_selection(self) -> None:
        self.sample.side_effect = [OK, ERROR] * 7 + [ERROR, OK]
        with self.assertRaisesRegex(OSError, "подтверждённых сайтов"):
            self.connect()
        self.outcome.assert_not_called()
        self.assertFalse(self.memory.path.exists())

    def test_legitimate_http_and_certificate_failures_do_not_change_method(self) -> None:
        for error in (Reply(302, 10), Reply(403, 15), Reply(500, 5), Reply(0, None, "curl 60")):
            pace = WatchPace(30)
            self.assertIsNone(self.watch([(OK, error)] * 2, pace))
            self.assertEqual(pace.delay, 120)
        self.hint.assert_not_called()

    def test_healthy_peer_or_positive_hint_can_confirm_network_and_manual_check_bypasses_pause(
        self,
    ) -> None:
        self.hint.return_value = False
        pace = WatchPace(60)
        self.assertIs(self.watch([(OK, ERROR)] * 2, pace), self.sites)
        self.hint.assert_not_called()
        self.assertEqual(pace.delay, 120)
        self.hint.return_value = True
        self.assertIs(self.watch([(ERROR, ERROR)] * 2, pace), self.sites)
        self.assertEqual(pace.delay, 240)
        self.sample.reset_mock()
        self.assertIsNone(self.watch([(OK, OK)], pace, manual=True))
        self.assertEqual(self.sample.call_count, 2)
        self.assertTrue(self.outcome.call_args.args[1])
