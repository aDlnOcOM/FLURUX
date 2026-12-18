"""Offline Windows selection, protected cache and connectivity regressions."""

import ctypes as ct
import json
import sys
import tempfile
import threading
from contextlib import nullcontext
from dataclasses import replace
from itertools import count
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager import windows  # noqa: E402
from route_manager.config import ZapretConfig  # noqa: E402
from route_manager.flurux_memory import LIFETIME, SelectionMemory  # noqa: E402
from route_manager.flurux_policy import METHODS, Policy  # noqa: E402
from route_manager.flurux_runtime import (  # noqa: E402
    RouteChanged,
    Sites,
    _watch,
    choose,
    run_adaptive,
)
from route_manager.flurux_selection import Reply, WatchPace  # noqa: E402
from route_manager.profiles import protect  # noqa: E402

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

    def connect(self, cfg: ZapretConfig | None = None) -> None:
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
        )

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
        self.assertEqual(self.sample.call_count, 16)
        self.assertEqual(self.bench.running.call_count, 6)
        remembered = self.memory.read(self.key)
        self.assertIn(remembered, METHODS)
        ciphertext = self.memory.path.read_bytes()
        fields = json.loads(protect(ciphertext, decrypt=True))
        self.assertEqual(set(fields), {"key", "method", "time"})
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
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertFalse(list(self.directory.iterdir()))

    def test_stale_result_rejected_on_second_check_then_full_selection(self) -> None:
        self.memory.save(self.key, "split")
        self.sample.side_effect = [OK, OK, ERROR, OK] + [OK] * 16
        self.connect()
        self.assertEqual(self.sample.call_count, 20)
        self.assertEqual(self.bench.running.call_count, 7)
        self.assertTrue(self.outcome.call_args.args[1])
        self.assertIn(self.memory.read(self.key), METHODS)

    def test_offline_start_preserves_previous_choice_and_avoids_new_search(self) -> None:
        self.memory.save(self.key, "split")
        self.hint.return_value = False
        self.sample.return_value = ERROR
        with self.assertRaisesRegex(OSError, "Проверьте сеть"):
            self.connect()
        self.bench.running.assert_called_once()
        self.assertEqual(self.memory.read(self.key), "split")
        self.outcome.assert_not_called()

    def test_partial_confirmation_and_opt_out_do_not_save(self) -> None:
        self.sample.side_effect = [OK, ERROR] * 8
        self.connect()
        self.assertFalse(self.outcome.call_args.args[1])
        self.assertFalse(self.memory.path.exists())
        self.sample.side_effect = None
        self.memory.save(self.key, "overlap")
        before = self.memory.path.read_bytes()
        self.bench.reset_mock()
        self.connect(replace(self.cfg, adaptive=replace(self.p, remember=False)))
        self.assertEqual(self.bench.running.call_count, 6)
        self.assertEqual(before, self.memory.path.read_bytes())

    def test_cached_check_honors_rate_limit_for_remaining_search(self) -> None:
        self.memory.save(self.key, "overlap")
        self.sample.side_effect = [OK, Reply(429, None)] + [OK] * 8
        self.connect()
        self.assertEqual([c.args[0] for c in self.sample.call_args_list].count(CHAT), 1)
        self.assertFalse(self.memory.path.exists())
        self.assertFalse(self.outcome.call_args.args[1])

    def test_cancellation_during_saved_check_keeps_cache_and_never_starts_selection(self) -> None:
        self.memory.save(self.key, "overlap")
        self.sample.side_effect = InterruptedError
        with self.assertRaises(InterruptedError):
            self.connect()
        self.outcome.assert_not_called()
        self.bench.running.assert_called_once()
        self.assertEqual(self.memory.read(self.key), "overlap")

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
        self.assertEqual(self.memory.read(self.key), "")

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
