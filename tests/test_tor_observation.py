"""Exercise the Windows route snapshot and bounded proof lifecycle without changing routes."""

import ctypes as ct
import json
import sys
import threading
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import route_trace, runtime, tor_tun, windows  # noqa: E402
from route_manager.component_incident import Incident  # noqa: E402
from route_manager.component_status import Stage  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.route_facts import MAX_TUN_EVENTS, RouteFacts  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.tor_tun import InterfaceChoice, InterfaceSnapshot, RouteChange  # noqa: E402


class WindowsSnapshotTests(TestCase):
    """Keep local lookup failures distinct from a different selected interface."""

    def test_no_adapter_cannot_confirm_an_exit(self) -> None:
        snapshot = InterfaceSnapshot(
            InterfaceChoice(0, 1168), InterfaceChoice(0), InterfaceChoice(0), 0
        )
        issue = snapshot.issue()
        assert issue is not None
        self.assertEqual((issue.incident_reason, issue.winerror), ("tun_missing", 1168))
        self.assertIn("недоступно", InterfaceChoice(5).label(0))
        self.assertIn("Другой", InterfaceChoice(5).label(4))
        self.assertIn("TOR", InterfaceChoice(5).label(5))

    def test_v6_lookup_failure_preserves_windows_error(self) -> None:
        def index(luid: object, target: object) -> int:
            ct.cast(target, ct.POINTER(ct.c_ulong))[0] = 23
            return 0

        with (
            patch.object(tor_tun, "_IP") as api,
            patch.object(tor_tun, "route_interface", side_effect=[23, ct.WinError(1231)]) as lookup,
        ):
            api.ConvertInterfaceAliasToLuid.return_value = 0
            api.ConvertInterfaceLuidToIndex.side_effect = index
            snapshot = tor_tun.interface_snapshot()
        self.assertEqual(lookup.call_count, 2)
        self.assertIn("1231", snapshot.ipv6.label(23))
        issue = snapshot.issue()
        assert issue
        self.assertEqual((issue.incident_reason, issue.winerror), ("tun_ipv6", 1231))

    def test_strict_and_compatible_windows_queries(self) -> None:
        with patch.object(windows.IPHLPAPI, "GetBestInterfaceEx", return_value=1231):
            self.assertEqual(windows.route_interface("::1"), 0)
            with self.assertRaises(OSError) as failure:
                windows.route_interface("::1", strict=True)
            self.assertEqual(failure.exception.winerror, 1231)

    def test_local_snapshot_does_not_send_traffic(self) -> None:
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError),
            patch("socket.socket", side_effect=AssertionError),
        ):
            snapshot = tor_tun.interface_snapshot()
        self.assertIsInstance(snapshot.ipv4.index, int)
        self.assertIsInstance(snapshot.ipv6.index, int)


class ProofTests(TestCase):
    """Never reuse a reply after the interface changes during HTTPS."""

    def setUp(self) -> None:
        self.history = IncidentHistory(ROOT, keep=False)
        self.stop = threading.Event()
        self.attempt = Attempt(self.history, "tor", "live")

    def test_changed_adapter_discards_reply_and_rechecks(self) -> None:
        current = (459863542, 7)
        other = (459863875, 7)
        with (
            self.attempt.watch(),
            patch.object(runtime, "check_adapter"),
            patch.object(runtime, "verify_interfaces", side_effect=[current, other, other, other]),
            patch.object(self.stop, "wait", return_value=False) as wait,
            patch.object(runtime, "check_route", return_value="private-proof") as probe,
        ):
            identity = runtime.verify_tun(3, self.stop)
            self.assertEqual(identity, other)
            route_trace.step(Stage.READY, ready=True)
        wait.assert_called_once_with(0.5)
        self.assertEqual(probe.call_count, 2)
        item = self.history.items()[0]
        assert item.route
        self.assertTrue(item.route.ready)
        self.assertEqual(item.route.web, 1)
        self.assertEqual(
            [name for name, _ in item.route.tun_events],
            ["probe", "discard", "tun_replaced", "retry_1", "probe", "recovered"],
        )
        self.assertIn("Ответ не принят", item.summary())
        self.assertIn("восстановлены", item.summary())
        self.assertNotIn(b"459863875", item.encode())
        self.assertNotIn(b"private-proof", item.encode())
        with TemporaryDirectory() as temp:
            path = Path(temp) / f"{item.operation}.json"
            path.write_bytes(item.encode())
            self.assertEqual(Incident.read(path), item)
            raw = json.loads(item.encode())
            raw["route"]["tun_events"] = [["probe", item.elapsed + 1]]
            path.write_text(json.dumps(raw), encoding="utf8")
            with self.assertRaises(ValueError):
                Incident.read(path)

    def test_exhausted_budget_clears_success_and_keeps_first_cause(self) -> None:
        current = (17, 6)
        with (
            self.assertRaises(OSError),
            self.attempt.watch(),
            patch.object(runtime, "check_adapter"),
            patch.object(
                runtime,
                "verify_interfaces",
                side_effect=[current, RouteChange("tun_ipv6"), current, RouteChange("tun_both")],
            ),
            patch.object(self.stop, "wait", return_value=False) as wait,
            patch.object(runtime, "check_route") as probe,
        ):
            route_trace.step(Stage.READY, ready=True, web=1)
            runtime.verify_tun(3, self.stop, change=RouteChange("tun_ipv4"))
        self.assertEqual(wait.call_args_list, [call(0.5), call(1.5)])
        self.assertEqual(probe.call_count, 2)
        item = self.history.items()[0]
        assert item.route and item.detail and item.detail.first
        self.assertEqual(item.result, "failed")
        self.assertEqual(item.detail.first.reason, "tun_ipv4")
        self.assertIsNotNone(item.detail.ready_ms)
        self.assertFalse(item.route.ready)
        self.assertEqual(item.route.web, -1)
        self.assertIn("не подтверждена", item.route.fields()["Готовность"])

    def test_retries_off_discard_once(self) -> None:
        with (
            self.assertRaises(OSError),
            self.attempt.watch(),
            patch.object(runtime, "check_adapter"),
            patch.object(runtime, "verify_interfaces", side_effect=[(2, 4), (2, 5)]),
            patch.object(self.stop, "wait") as wait,
            patch.object(runtime, "check_route") as probe,
        ):
            runtime.verify_tun(3, self.stop, retry=False)
        probe.assert_called_once()
        wait.assert_not_called()

    def test_rejected_response_never_causes_a_retry(self) -> None:
        for exc in (
            runtime.TorProofError("tor_exit_direct"),
            runtime.TorProofError("tor_exit_invalid"),
            TimeoutError(),
        ):
            with (
                self.subTest(error=exc),
                patch.object(runtime, "check_adapter"),
                patch.object(runtime, "verify_interfaces", return_value=(1, 7)),
                patch.object(runtime, "check_route", side_effect=exc) as probe,
                patch.object(self.stop, "wait") as wait,
                self.assertRaises(OSError),
            ):
                runtime.verify_tun(7, self.stop)
            probe.assert_called_once()
            wait.assert_not_called()

    def test_lost_helper_revokes_ready(self) -> None:
        with self.assertRaises(OSError), self.attempt.watch():
            route_trace.step(Stage.READY, ready=True, web=1)
            raise tor_tun._adapter_error(1067)
        item = self.history.items()[0]
        assert item.route and item.detail and item.detail.first
        self.assertFalse(item.route.ready)
        self.assertEqual(item.detail.first.reason, "tun_stopped")
        self.assertEqual(item.code, 1067)

    def test_bounded_redacted_history(self) -> None:
        with self.attempt.watch():
            for _ in range(MAX_TUN_EVENTS + 5):
                route_trace.tun_event("probe")
            route_trace.tun_event("private.example")
        item = self.history.items()[0]
        assert item.route
        self.assertEqual(len(item.route.tun_events), MAX_TUN_EVENTS)
        self.assertNotIn(b"private.example", item.encode())
        for data in (
            (("X", 1),),
            (("probe", True),),
            (("probe", 8), ("probe", 2)),
            (("probe", 0),) * (MAX_TUN_EVENTS + 1),
        ):
            with self.assertRaises(ValueError):
                replace(RouteFacts("live"), tun_events=data)
