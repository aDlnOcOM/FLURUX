"""Offline checks for the Windows profile, selection and monitoring."""

import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import ANY, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import (  # noqa: E402
    Settings,
    ZapretConfig,
    prepare_zapret,
    zapret_options,
)
from route_manager.diagnostic_routes import catalogue  # noqa: E402
from route_manager.flurux_policy import METHODS, MODE, Policy  # noqa: E402
from route_manager.flurux_runtime import (  # noqa: E402
    RouteChanged,
    Sites,
    check_service,
    choose,
    resolve_sites,
    run_adaptive,
    sample,
)
from route_manager.flurux_selection import Reply, Trial, worker_limit  # noqa: E402
from route_manager.probe_scope import covered_address  # noqa: E402
from route_manager.recovery import RecoveryControl  # noqa: E402
from route_manager.windows import route_interface  # noqa: E402


def settings(p: Policy) -> Settings:
    """Return a test configuration containing both IP families and exclusions."""
    return Settings(
        mode="zapret",
        flow_profile=MODE,
        flurux_options=p.encode(),
        domains="www.youtube.com abc.example.org example.org",
        ips="192.0.2.0/24 2001:db8::/48",
        exclude_domains="skip.example.org",
        exclude_ips="192.0.2.2",
    )


def prepare(p: Policy) -> ZapretConfig:
    """Compile the Windows profile without requiring an installation."""
    with patch(
        "route_manager.config.flowseal_install.require_pinned_base", return_value=Path("base")
    ) as pinned:
        cfg = prepare_zapret(settings(p))
        pinned.assert_called_once()
        return cfg


class FluruxTests(TestCase):
    def test_scopes_and_wire_encoding(self) -> None:
        cfg = prepare(Policy(custom=True, tcp="443,8443,443", udp="9443"))
        self.assertEqual(cfg.strategy, "flx-1111111004")
        self.assertEqual(cfg.domains, ("example.org",))
        self.assertEqual(cfg.ips, ("192.0.2.0/24", "2001:db8::/48"))
        self.assertEqual((cfg.tcp_ports, cfg.udp_ports), ("443,8443", "9443"))
        voice = prepare(Policy(youtube=False, discord=False))
        self.assertEqual(voice.strategy, "flx-1001001004")
        self.assertEqual(voice.lists, ((), ("skip.example.org",), (), ("192.0.2.2",)))
        self.assertEqual((voice.tcp_ports, voice.udp_ports), ("off", "off"))
        self.assertFalse(settings(Policy(voice=False, quic=False)).has_fake())
        self.assertEqual(Policy.read("{}"), Policy())

    def test_invalid_profile_and_port_rejected(self) -> None:
        for raw in (
            '{"watch":1}',
            '{"tcp_limit":"21"}',
            '{"udp_limit":"0"}',
            '{"method":"--lua-init"}',
            '{"interval":"1"}',
            '{"workers":"100"}',
            '{"include_services":"true"}',
            '{"remember":1}',
            '{"unknown":"x"}',
            "null",
        ):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                Policy.read(raw)
        for p in (
            Policy(tcp="443 --new"),
            Policy(udp="65536"),
            Policy(youtube=False, discord=False, voice=False),
            Policy(method="auto", target="notyoutube.com"),
            Policy(watch=True, tcp="8443"),
            Policy(watch=True, custom=True, target="sub.skip.example.org"),
        ):
            with self.subTest(p=p), self.assertRaises(ValueError):
                zapret_options(settings(p))
        with self.assertRaises(ValueError):
            zapret_options(settings(Policy()), ("bridge.example",))
        self.assertIn(
            "bridge.example", zapret_options(settings(Policy(custom=True)), ("bridge.example",))[0]
        )

    def test_target_address_and_diagnostics(self) -> None:
        cfg = settings(Policy(method="auto", watch=True))
        self.assertTrue(covered_address("https://example.org", cfg)[0])
        with patch(
            "route_manager.probe_scope.socket.getaddrinfo",
            return_value=[(0, 0, 0, "", ("192.0.2.2", 443)), (0, 0, 0, "", ("192.0.2.3", 443))],
        ):
            self.assertEqual(covered_address("https://www.youtube.com", cfg), ("", "192.0.2.3"))
        rows = catalogue(cfg, [], "flurux")
        self.assertEqual(len(rows), 4)
        self.assertEqual(
            sum(
                bool(r.base and r.base.flow_profile == MODE and r.base.mode == "zapret")
                for r in catalogue(cfg, [], "all")
            ),
            3,
        )
        self.assertIsNone(rows[0].base)
        for method, row in zip(METHODS, rows[1:], strict=True):
            assert row.base
            self.assertTrue(row.saved_lists)
            p = Policy.read(row.base.flurux_options)
            self.assertEqual(p.method, method)
            self.assertFalse(p.watch)

    def test_service_checks_stay_inside_active_rules(self) -> None:
        stop = threading.Event()
        cfg = settings(Policy(youtube=False))
        url = "https://discord.com/"
        with (
            patch("route_manager.probe_scope.socket.getaddrinfo") as resolve,
            patch("route_manager.flurux_runtime.http_sample") as http,
        ):
            self.assertIn("пропущена", check_service("https://www.youtube.com/", cfg, stop))
            resolve.assert_not_called()
            resolve.return_value = [(0, 0, 0, "", ("192.0.2.2", 443))]
            self.assertIn("пропущена", check_service(url, cfg, stop))
            http.assert_not_called()
            resolve.return_value.append((0, 0, 0, "", ("192.0.2.7", 443)))
            http.return_value = (302, 45.0, None, "HTTP/2")
            self.assertIn("перенаправление", check_service(url, cfg, stop))
            http.assert_called_once_with(
                url,
                None,
                stop,
                family=cfg.ip_family,
                address="192.0.2.7",
                follow=False,
                timeout=6,
                require_body=True,
                content_types=("text/html", "application/xhtml+xml"),
                trace=ANY,
            )
            stop.set()
            with self.assertRaises(InterruptedError):
                check_service(url, cfg, stop)
            http.assert_called_once()

    def test_http_errors_do_not_win(self) -> None:
        stop = threading.Event()
        with patch(
            "route_manager.flurux_runtime.http_sample", return_value=(403, 1, None, "")
        ) as http:
            self.assertFalse(sample("example.org", "192.0.2.1", "ipv4", stop).ok)
            self.assertFalse(http.call_args.kwargs["follow"])
            self.assertTrue(http.call_args.kwargs["require_body"])
            self.assertEqual(http.call_args.kwargs["address"], "192.0.2.1")
        for status in (302, 403, 429, 500):
            self.assertFalse(Reply(status, 1).ok)
        cfg = prepare(Policy(method="auto"))
        bench = Mock()
        bench.running.side_effect = self._running
        sites = Sites({"www.youtube.com": "192.0.2.1"}, "ipv4", 1, {})
        args = (bench, cfg, sites, stop, Mock())
        fast, slow, bad = Reply(200, 12), Reply(206, 82), Reply(503, 1)
        with patch(
            "route_manager.flurux_runtime.sample",
            side_effect=[bad, slow, fast, fast, fast, slow, slow],
        ):
            winner = choose(*args)
            assert winner
            self.assertEqual(winner.method, "overlap")
            self.assertIn("YouTube 3/3", winner.summary())
        with patch("route_manager.flurux_runtime.sample", return_value=bad):
            self.assertIsNone(choose(*args, previous="disorder"))
            with self.assertRaises(OSError):
                choose(*args)
        stop.set()
        with self.assertRaises(InterruptedError):
            choose(*args)

    @staticmethod
    @contextmanager
    def _running(cfg: ZapretConfig, stop: threading.Event) -> Iterator[Callable[[], None]]:
        yield lambda: None

    def test_legacy_target_and_additional_site_exclusions(self) -> None:
        legacy = Policy.read('{"method":"auto","target":"discord.com"}')
        self.assertEqual(legacy.check_hosts((), (), "443"), ("discord.com",))
        p = Policy(method="auto", include_services=True, workers="1")
        self.assertEqual(Policy.read(p.encode()), p)
        self.assertEqual(p.check_hosts((), (), "443"), ("www.youtube.com", "discord.com"))
        cfg = replace(prepare(p), excluded=("discord.com",))
        stop = threading.Event()
        with (
            patch(
                "route_manager.probe_scope.socket.getaddrinfo",
                return_value=[(0, 0, 0, "", ("192.0.2.6", 443))],
            ) as dns,
            patch("route_manager.flurux_runtime.sample", return_value=Reply(200, 30)) as probe,
        ):
            sites = resolve_sites(cfg, stop, Mock())
            sites.measure(stop)
            dns.assert_called_once()
            probe.assert_called_once_with("www.youtube.com", "192.0.2.6", cfg.ip_family, stop)
            self.assertIn("discord.com", sites.unavailable)
        with patch(
            "route_manager.flurux_runtime.covered_address",
            side_effect=[OSError("DNS"), ("", "192.0.2.6")],
        ):
            sites = resolve_sites(prepare(p), stop, Mock())
        self.assertEqual(sites.addresses, {"discord.com": "192.0.2.6"})
        self.assertIn("www.youtube.com", sites.unavailable)

    def test_scoring_coverage_reliability_median_and_incumbent(self) -> None:
        ok, fast, slow, bad = Reply(200, 90), Reply(200, 10), Reply(200, 1100), Reply(503, 1)

        def trial(*pairs: tuple[Reply, Reply]) -> Trial:
            return Trial("split", [{"a": a, "b": b} for a, b in pairs])

        partial = trial((fast, fast), (fast, bad), (fast, bad))
        unstable = trial((fast, fast), (fast, fast), (bad, fast))
        stable = trial((ok, ok), (ok, ok), (ok, slow))
        self.assertGreater(unstable.rank(""), partial.rank(""))
        self.assertGreater(stable.rank(""), unstable.rank(""))
        self.assertEqual(stable.rank("")[2], -90)
        self.assertGreater(stable.rank("split"), stable.rank(""))
        self.assertFalse(Reply(200, float("nan")).ok)

    def test_parallel_probes_join_before_switching_and_respect_cpu_ceiling(self) -> None:
        with patch("route_manager.flurux_selection.os.cpu_count", return_value=2):
            self.assertEqual(worker_limit("auto", 3), 2)
            self.assertEqual(worker_limit("1", 3), 1)
            self.assertEqual(worker_limit("4", 1), 1)
        sites = Sites({"www.youtube.com": "192.0.2.1", "discord.com": "192.0.2.5"}, "ipv4", 2, {})
        barrier = threading.Barrier(2, timeout=3)
        current: list[str] = []
        finished: set[str] = set()
        cfg = prepare(Policy(method="auto", include_services=True))

        @contextmanager
        def exclusive(config: ZapretConfig, event: threading.Event) -> Iterator[Callable[[], None]]:
            self.assertFalse(current)
            current.append(config.strategy[4])
            try:
                yield lambda: None
            finally:
                self.assertEqual(finished, set(sites.addresses))
                finished.clear()
                current.clear()

        def probe(host: str, addr: str, family: str, event: threading.Event) -> Reply:
            self.assertEqual(addr, sites.addresses[host])
            barrier.wait()
            finished.add(host)
            if current[0] == "0":
                return Reply(200, 8) if host == "www.youtube.com" else Reply(503, 2)
            return Reply(200, 150) if current[0] == "1" else Reply(302, 1)

        bench = Mock()
        bench.running.side_effect = exclusive
        with patch("route_manager.flurux_runtime.sample", side_effect=probe) as http:
            winner = choose(bench, cfg, sites, threading.Event(), Mock())
            assert winner
            self.assertEqual(winner.method, "disorder")
            self.assertEqual(http.call_count, 14)
        self.assertEqual(bench.running.call_count, 5)
        self.assertFalse(current)

    def test_rate_limit_cancellation_and_time_budget(self) -> None:
        stop = threading.Event()
        bench = Mock()
        bench.running.side_effect = self._running
        cfg = prepare(Policy(method="auto"))
        sites = Sites({"www.youtube.com": "192.0.2.4"}, "ipv4", 1, {})
        with patch("route_manager.flurux_runtime.sample", return_value=Reply(429, 1)) as probe:
            self.assertIsNone(choose(bench, cfg, sites, stop, Mock(), "split"))
            probe.assert_called_once()
        sites.unavailable.clear()
        with (
            patch("route_manager.flurux_runtime.monotonic", side_effect=[0, 37]),
            patch("route_manager.flurux_runtime.sample") as probe,
        ):
            self.assertIsNone(choose(bench, cfg, sites, stop, Mock(), "split"))
            probe.assert_not_called()

        def cancel(*args: object) -> Reply:
            stop.set()
            return Reply(200, 10)

        with patch("route_manager.flurux_runtime.sample", side_effect=cancel) as probe:
            with self.assertRaises(InterruptedError):
                choose(bench, cfg, sites, stop, Mock())
            probe.assert_called_once()

    def test_selection_confirms_winner_and_reports_partial_coverage(self) -> None:
        stop = threading.Event()
        cfg = prepare(Policy(method="auto", include_services=True, workers="1"))
        report = Mock()
        with (
            patch("route_manager.flurux_runtime.Benchmark") as bench,
            patch(
                "route_manager.flurux_runtime.covered_address",
                side_effect=[("", "192.0.2.4"), ("", "192.0.2.6")],
            ) as dns,
            patch(
                "route_manager.flurux_runtime.sample",
                side_effect=[Reply(200, 8), Reply(503, 1)] * 8,
            ) as probe,
        ):
            bench.return_value.running.side_effect = self._running
            run_adaptive(cfg, stop, Mock(), Mock(), lambda _: stop.set(), report)
        self.assertEqual(dns.call_count, 2)
        self.assertEqual(probe.call_count, 16)
        report.assert_called_once()
        self.assertFalse(report.call_args.args[1])
        self.assertIn("Discord 0/3", report.call_args.args[0])

    def test_windows_loopback_and_change_during_final_check(self) -> None:
        self.assertGreater(route_interface("127.0.0.1"), 0)
        self.assertGreaterEqual(route_interface("::1"), 0)
        cfg = prepare(Policy(method="auto"))
        ready, report = Mock(), Mock()
        with (
            patch("route_manager.flurux_runtime.Benchmark") as bench,
            patch("route_manager.flurux_runtime.covered_address", return_value=("", "192.0.2.4")),
            patch("route_manager.flurux_runtime.route_interface", return_value=5) as route,
            patch("route_manager.flurux_runtime.sample") as probe,
        ):

            def switch(*args: object) -> Reply:
                if probe.call_count == 8:
                    route.return_value = 7
                return Reply(200, 25)

            probe.side_effect = switch
            bench.return_value.running.side_effect = self._running
            with self.assertRaisesRegex(RouteChanged, "интерфейс"):
                run_adaptive(cfg, threading.Event(), Mock(), Mock(), ready, report)
        self.assertEqual(probe.call_count, 8)
        ready.assert_not_called()
        report.assert_not_called()

    def test_watch_resets_failures_across_interfaces_and_rolls_back(self) -> None:
        cfg = prepare(Policy(watch=True))
        stop = threading.Event()
        started: list[str] = []
        report = Mock()

        def ready(label: str) -> None:
            started.append(label)
            if len(started) == 2:
                stop.set()

        with (
            patch("route_manager.flurux_runtime.Benchmark") as bench,
            patch("route_manager.flurux_runtime.covered_address", return_value=("", "192.0.2.3")),
            patch("route_manager.flurux_runtime.monotonic", side_effect=range(0, 2000, 70)),
            patch("route_manager.flurux_runtime.internet_hint", return_value=True),
            patch(
                "route_manager.flurux_runtime.route_interface", side_effect=[5] * 3 + [7] * 6 + [8]
            ),
            patch("route_manager.flurux_runtime.sample", return_value=Reply(0, None)) as probe,
        ):
            bench.return_value.running.side_effect = self._running
            run_adaptive(cfg, stop, Mock(), Mock(), ready, report, recovery=RecoveryControl("auto"))
        self.assertEqual(probe.call_count, 3)
        self.assertEqual(started, [METHODS["disorder"]] * 2)
        self.assertFalse(report.call_args.args[1])
        self.assertIn("прежний", report.call_args.args[0])

    def test_watch_tolerates_single_failure_and_switches_after_two(self) -> None:
        stop = threading.Event()
        started: list[str] = []

        def ready(label: str) -> None:
            started.append(label)
            if len(started) == 2:
                stop.set()

        with (
            patch("route_manager.flurux_runtime.Benchmark") as bench,
            patch("route_manager.flurux_runtime.covered_address", return_value=("", "192.0.2.3")),
            patch("route_manager.flurux_runtime.internet_hint", return_value=True),
            patch("route_manager.flurux_runtime.randbelow", return_value=0),
            patch(
                "route_manager.flurux_runtime.monotonic",
                side_effect=[0, 61, 61, 122, 122, 183, 183, 244] + [244] * 20,
            ),
            patch(
                "route_manager.flurux_runtime.sample",
                side_effect=[
                    Reply(0, None) if n is None else Reply(200, n)
                    for n in (None, 25, None, None, 12, 40, None, 40, 40, 12, 12, 12)
                ],
            ) as probe,
        ):
            bench.return_value.running.side_effect = self._running
            run_adaptive(
                prepare(Policy(watch=True)),
                stop,
                Mock(),
                Mock(),
                ready,
                recovery=RecoveryControl("auto"),
            )
            self.assertEqual(probe.call_count, 12)
            self.assertEqual(started, [METHODS["disorder"], METHODS["split"]])
            bench.assert_called_once()

    def test_watch_does_not_combine_failures_and_restores_on_failed_confirmation(self) -> None:
        stop = threading.Event()
        started: list[str] = []
        changes = Mock()
        report = Mock()
        ok, bad = Reply(206, 40), Reply(0, None)
        yt, chat = "www.youtube.com", "discord.com"
        winner = Trial("split", [{yt: ok, chat: ok}] * 3)
        cfg = prepare(Policy(watch=True, include_services=True, workers="1"))
        sites = Sites({yt: "192.0.2.1", chat: "192.0.2.2"}, "ipv4", 1, {})

        def ready(label: str) -> None:
            started.append(label)
            if len(started) == 2:
                stop.set()

        with (
            patch("route_manager.flurux_runtime.Benchmark") as bench,
            patch("route_manager.flurux_runtime.resolve_sites", return_value=sites) as resolve,
            patch("route_manager.flurux_runtime.monotonic", side_effect=range(0, 2000, 70)),
            patch("route_manager.flurux_runtime.choose", return_value=winner) as select,
            patch(
                "route_manager.flurux_runtime.sample",
                side_effect=[bad, ok, ok, bad, ok, bad, bad, ok],
            ),
        ):
            bench.return_value.running.side_effect = self._running
            run_adaptive(
                cfg, stop, Mock(), changes, ready, report, recovery=RecoveryControl("auto")
            )
        self.assertEqual(resolve.call_count, 3)
        changes.assert_called_once()
        select.assert_called_once()
        self.assertEqual(started, [METHODS["disorder"]] * 2)
        report.assert_called_once()
        self.assertFalse(report.call_args.args[1])
        self.assertIn("прежний", report.call_args.args[0])
