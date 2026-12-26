"""Check a bounded route recovery with synthetic interface and HTTPS results."""

import ctypes as ct
import sys
import threading
from contextlib import nullcontext
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, call, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import runtime, tor_tun  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.tor_tun import RouteChange  # noqa: E402


class RecheckTests(TestCase):
    """Require both families and a fresh external proof before restoring readiness."""

    def test_both_route_lookups_and_real_error(self) -> None:
        def index(luid: object, target: object) -> int:
            ct.cast(target, ct.POINTER(ct.c_ulong))[0] = 9
            return 0

        with patch.object(tor_tun, "_IP") as api:
            api.ConvertInterfaceAliasToLuid.return_value = 0
            api.ConvertInterfaceLuidToIndex.side_effect = index
            for routes, reason in (
                ((9, 7), "tun_ipv6"),
                ((0, 9), "tun_ipv4"),
                ((2, 7), "tun_both"),
            ):
                with (
                    self.subTest(routes=routes),
                    patch.object(tor_tun, "route_interface", side_effect=routes) as lookup,
                    self.assertRaises(RouteChange) as error,
                ):
                    tor_tun.verify_interfaces()
                self.assertEqual(error.exception.incident_reason, reason)
                self.assertEqual(lookup.call_count, 2)
            api.ConvertInterfaceAliasToLuid.return_value = 1168
            with self.assertRaises(RouteChange) as error:
                tor_tun.verify_interfaces()
            self.assertEqual(error.exception.winerror, 1168)

    def test_recovery_checks_routes_before_and_after_https(self) -> None:
        stop = threading.Event()
        with (
            patch.object(runtime, "check_adapter") as alive,
            patch.object(stop, "wait", return_value=False) as wait,
            patch.object(
                runtime, "verify_interfaces", side_effect=[RouteChange("tun_ipv6"), None, None]
            ) as verify,
            patch.object(runtime, "check_route") as proof,
        ):
            runtime.verify_tun(3, stop, change=RouteChange("tun_both"))
        self.assertEqual(wait.call_args_list, [call(0.5), call(1.5)])
        self.assertEqual(verify.call_count, 3)
        self.assertEqual(alive.call_count, 4)
        proof.assert_called_once_with(runtime.TOR_CHECK, None, tor_check=True, stop=stop)

    def test_exhausted_recheck_keeps_first_reason(self) -> None:
        history = IncidentHistory(ROOT, keep=False)
        attempt = Attempt(history, "tor", "live")
        stop = threading.Event()
        with (
            self.assertRaisesRegex(OSError, "IPv4"),
            attempt.watch(),
            patch.object(runtime, "check_adapter"),
            patch.object(runtime, "verify_interfaces", side_effect=RouteChange("tun_ipv6")),
            patch.object(stop, "wait", return_value=False) as wait,
            patch.object(runtime, "check_route") as proof,
        ):
            runtime.verify_tun(5, stop, change=RouteChange("tun_ipv4"))
        self.assertEqual(wait.call_count, 2)
        proof.assert_not_called()
        item = history.items()[0]
        assert item.detail and item.detail.first
        self.assertEqual(item.detail.first.reason, "tun_ipv4")
        self.assertEqual(item.detail.substage, "tun_recheck")
        self.assertEqual(item.result, "failed")

    def test_no_wait_when_disabled_or_missing(self) -> None:
        stop = threading.Event()
        for retry, reason in ((False, "tun_ipv4"), (True, "tun_missing")):
            with (
                patch.object(runtime, "check_adapter"),
                patch.object(stop, "wait") as wait,
                patch.object(runtime, "verify_interfaces", side_effect=RouteChange(reason)),
                patch.object(runtime, "check_route") as proof,
                self.assertRaises(OSError),
            ):
                runtime.verify_tun(5, stop, retry=retry)
            wait.assert_not_called()
            proof.assert_not_called()

    def test_cancelled_or_dead_guard_never_sends_probe(self) -> None:
        stop = threading.Event()
        for cancel in (True, False):
            with (
                patch.object(
                    runtime,
                    "check_adapter",
                    side_effect=[None, OSError("guard lost"), OSError("guard lost")],
                ),
                patch.object(stop, "wait", return_value=cancel),
                patch.object(runtime, "check_route") as proof,
                self.assertRaises(InterruptedError if cancel else OSError),
            ):
                runtime.verify_tun(3, stop, change=RouteChange("tun_ipv6"))
            proof.assert_not_called()

    def test_proof_requires_status_and_valid_body(self) -> None:
        body = '{"IsTor":true,"IP":"1.1.1.1"}'
        for response, expected in (
            (body + "\n200", ""),
            (body + "\n302", "tor_exit_invalid"),
            (body, "tor_exit_invalid"),
            (body.replace("true", "false") + "\n200", "tor_exit_direct"),
            ("not json\n200", "tor_exit_invalid"),
        ):
            process = Mock(
                returncode=0,
                poll=Mock(return_value=0),
                communicate=Mock(return_value=(response, "")),
            )
            with patch.object(runtime.subprocess, "Popen", return_value=nullcontext(process)):
                if expected:
                    with self.assertRaises(runtime.TorProofError) as error:
                        runtime.check_route(runtime.TOR_CHECK, None, tor_check=True)
                    self.assertEqual(error.exception.incident_reason, expected)
                else:
                    self.assertIn(
                        "подтверждён", runtime.check_route(runtime.TOR_CHECK, None, tor_check=True)
                    )
