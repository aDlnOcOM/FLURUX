"""Offline counter, IPC, profile preparation and cancellation regression tests."""

import mmap
import struct
import subprocess
import sys
import threading
from contextlib import ExitStack
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from profile_engine import filter_queues, run_batch  # noqa: E402

from route_manager.benchmark import Benchmark  # noqa: E402
from route_manager.config import Settings, ZapretConfig, parse_domains  # noqa: E402
from route_manager.engine_metrics import EngineReading, engine_reading  # noqa: E402
from route_manager.flurux_policy import MODE, SELECTIONS, Policy  # noqa: E402
from route_manager.probe_scope import ProbeCache, covered_address, covered_addresses  # noqa: E402
from route_manager.zapret_lists import parse_ips  # noqa: E402

READY = struct.pack("<4sIQIQ", b"FLX1", 1250, 530000, 16384, 90)
DONE = struct.pack("<4sIQIQ", b"FLX1", 4000, 740000, 17408, 155)


class MetricsTests(TestCase):
    def test_guard_pair_ids_and_scope_are_checked_before_opening_a_lease(self) -> None:
        profile = Policy(method="auto", custom=True)
        with ExitStack() as stack:
            bench = Benchmark(stack)
            for i, selection in enumerate(SELECTIONS):
                code = profile.code(selection)
                self.assertEqual(profile.selection_id(code), i)
                self.assertEqual(code[5:], profile.code()[5:])
                if "+" in selection:
                    for scope in (Policy(youtube=False), Policy(discord=False)):
                        with self.assertRaises(ValueError):
                            scope.code(selection)
            for code in (
                "flx-",
                "flx-9111111004",
                "flx-3011111004",
                "flx-3111111003",
                "flx-3111111004 --new",
                "bad-3111111004",
            ):
                cfg = ZapretConfig(Path("test"), code, (), adaptive=profile)
                with patch.object(bench, "_open") as opening, self.assertRaises(ValueError):
                    with bench.running(cfg, threading.Event()):
                        self.fail("Invalid selection reached the broker")
                opening.assert_not_called()

    def test_elapsed_and_cpu_deltas_with_lifetime_peak(self) -> None:
        slot = bytes(8) + READY + DONE
        self.assertEqual(
            engine_reading(slot, 2, startup=True),
            EngineReading("Перекрытие", True, 1250, 53.0, 16384, 90),
        )
        self.assertEqual(
            engine_reading(slot, 2, startup=False),
            EngineReading("Перекрытие", False, 2750, 21.0, 17408, 65),
        )

    def test_old_guard_incomplete_snapshot_and_reversed_counters(self) -> None:
        for payload in (bytes(64), b"", bytes(8) + READY + bytes(28), bytes(8) + DONE + READY):
            self.assertIsNone(engine_reading(payload, 0, startup=False))
        self.assertIsNone(engine_reading(bytes(8) + READY + DONE, 9, startup=True))
        paired = engine_reading(bytes(8) + READY + DONE, 3, startup=True)
        assert paired
        self.assertIn("YouTube · Перестановка", paired.summary())
        self.assertIn("Discord · Разделение", paired.summary())

    def test_guard_slot_is_cleared_and_each_sample_waits_for_its_event(self) -> None:
        cfg = ZapretConfig(Path("test"), Policy().code(), (), adaptive=Policy())
        with ExitStack() as stack, patch("route_manager.benchmark.kernel") as kernel:
            bench = Benchmark(stack)
            bench.process = 5
            bench.scope = cfg.lists
            bench.fixed = bench._fixed(cfg)
            bench.slot = stack.enter_context(mmap.mmap(-1, 64))
            bench.slot[:] = bytes(8) + DONE + DONE
            bench.events = {"stop": 1, "request": 2, "ready": 3, "done": 4}
            samples: list[EngineReading] = []
            bench.metrics = samples.append

            def signal(event: int) -> bool:
                if event == 2:
                    self.assertEqual(bench.slot[:], b"\1" + bytes(63))
                    bench.slot[8:36] = READY
                if event == 1:
                    bench.slot[36:] = DONE
                return True

            kernel.SetEvent.side_effect = signal
            with patch("route_manager.benchmark.wait_handle", side_effect=lambda h, ms=0: bool(ms)):
                with bench.running(cfg, threading.Event()) as alive:
                    alive()
                    self.assertEqual([r.phase for r in samples], ["Пуск"])
                self.assertEqual([r.phase for r in samples], ["Пуск", "Работа"])
                self.assertEqual(samples[-1].cpu_ms, 21)
            samples.clear()
            kernel.SetEvent.side_effect = None
            with patch("route_manager.benchmark.wait_handle", side_effect=lambda h, ms=0: bool(ms)):
                with bench.running(cfg, threading.Event()):
                    pass
            self.assertEqual(samples, [])

    def test_scope_reuses_rules_but_rechecks_exceptions_before_sending(self) -> None:
        cfg = Settings(
            flow_profile=MODE,
            flurux_options=Policy(custom=True).encode(),
            domains="example.org",
            exclude_ips="10.0.0.0/8 2001:db8:1::/48",
            exclude_domains="skip.example.org",
        )
        cache = ProbeCache()
        url = "https://video.example.org/"
        with (
            patch("route_manager.probe_scope.parse_domains", wraps=parse_domains) as names,
            patch("route_manager.probe_scope.parse_ips", wraps=parse_ips) as ips,
            patch(
                "route_manager.probe_scope._lookup",
                return_value=("10.0.0.4", "192.0.2.3", "2001:db8:1::2"),
            ) as dns,
        ):
            for quic in (False, True):
                self.assertEqual(
                    covered_addresses(url, cfg, quic=quic, cache=cache), ("", ("192.0.2.3",))
                )
            self.assertEqual(names.call_count, 2)
            self.assertEqual(ips.call_count, 2)
            for disallowed in ("https://x.skip.example.org", "https://notexample.org"):
                self.assertTrue(covered_addresses(disallowed, cfg, cache=cache)[0])
            excluded = replace(cfg, exclude_ips=cfg.exclude_ips + " 192.0.2.3")
            self.assertFalse(covered_addresses(url, excluded, cache=cache)[1])
            dns.assert_called_once()
            self.assertFalse(covered_addresses(url, replace(cfg, ip_family="ipv6"), cache=cache)[1])
            self.assertEqual(dns.call_count, 2)
            covered_addresses(url, cfg, cache=ProbeCache())
            self.assertEqual(dns.call_count, 3)
            self.assertNotIn("example.org", repr(cache))

    def test_alternative_uses_only_addresses_inside_the_current_profile(self) -> None:
        cache = ProbeCache()
        cfg = Settings(flow_profile=MODE, exclude_ips="192.0.2.2")
        with patch(
            "route_manager.probe_scope._lookup",
            return_value=("192.0.2.1", "192.0.2.2", "192.0.2.3"),
        ) as lookup:
            for exclusions, expected in (("192.0.2.2", "192.0.2.3"), ("192.0.2.2 192.0.2.3", "")):
                reason, primary = covered_address(
                    "https://www.youtube.com/",
                    replace(cfg, exclude_ips=exclusions),
                    pin=True,
                    cache=cache,
                )
                self.assertEqual((reason, primary, cache.alternative), ("", "192.0.2.1", expected))
            lookup.assert_called_once()
            self.assertNotIn("192.0.2", repr(cache))

    def test_filter_queues_deduplicate_keep_order_and_cancel(self) -> None:
        a = "--wf-tcp-out=443 --lua-init=@a"
        b = "--wf-tcp-out=443 --lua-init=@b"
        c = "--wf-tcp-out=443 --wf-udp-out=443 --lua-init=@a"
        groups = filter_queues([a, c, a, b])
        self.assertEqual(groups, [[a, b], [c]])
        with self.assertRaises(ValueError):
            filter_queues(["missing"])
        stop = threading.Event()
        stop.set()
        with patch("profile_engine.subprocess.Popen") as child:
            with self.assertRaises(InterruptedError):
                run_batch(Path("test"), groups, 3, stop)
            child.assert_not_called()

    def test_cancelling_running_parser_reaps_the_child(self) -> None:
        stop = threading.Event()
        child = Mock()
        child.poll.return_value = None

        def cancel(**kwargs: object) -> tuple[bytes, None]:
            if "timeout" in kwargs:
                stop.set()
                raise subprocess.TimeoutExpired("parser", 0.1)
            return b"", None

        child.communicate.side_effect = cancel
        child.returncode = 0
        with patch("profile_engine.subprocess.Popen") as start:
            start.return_value.__enter__.return_value = child
            with self.assertRaises(InterruptedError):
                run_batch(Path("test"), [["dummy"]], 1, stop)
            child.kill.assert_called_once()
            self.assertEqual(child.communicate.call_count, 2)
