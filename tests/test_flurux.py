"""Offline checks for the Windows profile, selection and monitoring."""

import sys
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import Settings, ZapretConfig, prepare_zapret, zapret_options  # noqa: E402
from route_manager.diagnostic_routes import catalogue  # noqa: E402
from route_manager.flurux_policy import METHODS, MODE, Policy  # noqa: E402
from route_manager.flurux_runtime import check_service, choose, run_adaptive, sample  # noqa: E402
from route_manager.probe_scope import covered_address  # noqa: E402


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
                url, None, stop, family=cfg.ip_family, address="192.0.2.7", follow=False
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
            self.assertIsNone(sample("https://example.org/", "192.0.2.1", "ipv4", stop))
            self.assertFalse(http.call_args.kwargs["follow"])
        cfg = prepare(Policy(method="auto"))
        bench = Mock()
        bench.running.side_effect = self._running
        args = (bench, cfg, "https://www.youtube.com/", "192.0.2.1", stop, Mock())
        with patch("route_manager.flurux_runtime.sample", side_effect=[None, 82, 12]):
            self.assertEqual(choose(*args), "overlap")
        with patch("route_manager.flurux_runtime.sample", return_value=None):
            self.assertEqual(choose(*args, previous="disorder"), "disorder")
            with self.assertRaises(OSError):
                choose(*args)
        stop.set()
        with self.assertRaises(InterruptedError):
            choose(*args)

    @staticmethod
    @contextmanager
    def _running(cfg: ZapretConfig, stop: threading.Event) -> Iterator[Callable[[], None]]:
        yield lambda: None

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
            patch("route_manager.flurux_runtime.monotonic", side_effect=range(0, 2000, 120)),
            patch(
                "route_manager.flurux_runtime.sample",
                side_effect=[None, 25, None, None, 12, 40, None],
            ) as probe,
        ):
            bench.return_value.running.side_effect = self._running
            run_adaptive(prepare(Policy(watch=True)), stop, Mock(), Mock(), ready)
            self.assertEqual(probe.call_count, 7)
            self.assertEqual(started, [METHODS["disorder"], METHODS["split"]])
            bench.assert_called_once()
