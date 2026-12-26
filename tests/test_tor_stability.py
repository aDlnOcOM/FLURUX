"""Checks for stable channel separation and failure handling without live WFP changes."""

import io
import json
import sys
import tempfile
import threading
from contextlib import nullcontext
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tools"))

from update_tor_ru import snapshot  # noqa: E402

from route_manager import VERSION, profile_name, runtime, tor_tun  # noqa: E402
from route_manager.tor_scope import Targets, TorScope, tun_config  # noqa: E402


class StabilizationTests(TestCase):
    """Simulate route transitions without sending application traffic."""

    def test_build_channels(self) -> None:
        good = f"stable-{VERSION}-{'a' * 40}-123"
        for marker in (
            "",
            "dev" + good[6:],
            good[:-6],
            good + "-dev",
            "stable-1.0.1-" + good.split("-", 2)[-1],
        ):
            self.assertNotEqual(profile_name(marker), "FLURUX")
        self.assertNotEqual(profile_name(good, "dev-test"), "FLURUX")
        self.assertEqual(profile_name(good), "FLURUX")
        self.assertEqual(profile_name(good, good), "FLURUX")

    def test_country_binding(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for fields in ({}, {"resource": "DE"}, {"resource": "RU", "country": "US"}):
            file = root / "export.json"
            file.write_text(
                json.dumps(
                    {"status": "ok", "data_call_name": "country-resource-list", "data": fields}
                )
            )
            with self.assertRaisesRegex(ValueError, "RU export"):
                snapshot(file)

    def test_split_probe(self) -> None:
        exe = Path(r"C:\Windows\System32\curl.exe")
        for mode in ("include", "exclude"):
            scope = TorScope(
                mode,
                include=Targets(programs="game.exe"),
                exclude=Targets(sites="example.com"),
                ru_domains=False,
                ru_ips=False,
            )
            config = tun_config(scope, 9001, ["tor.exe"], probe=exe)
            rules = config["route"]["rules"]
            self.assertEqual(rules[2]["action"], "sniff")
            self.assertEqual(
                rules[3],
                dict(
                    process_path=[str(exe)],
                    domain=["check.torproject.org"],
                    network="tcp",
                    port=443,
                    action="route",
                    outbound="tor",
                ),
            )
            self.assertEqual(rules[4]["outbound"], "tor" if mode == "include" else "direct")

    def test_system_probe(self) -> None:
        stop = threading.Event()
        with (
            patch.object(runtime, "check_adapter") as alive,
            patch.object(runtime, "verify_interfaces") as interfaces,
            patch.object(runtime, "check_route") as check,
        ):
            runtime.verify_tun(7, stop)
            check.assert_called_once_with(runtime.TOR_CHECK, None, tor_check=True, stop=stop)
            self.assertEqual(interfaces.call_count, 2)
            self.assertEqual(alive.call_count, 2)
            check.side_effect = ValueError("wrong exit")
            with self.assertRaisesRegex(OSError, "не подтверждён"):
                runtime.verify_tun(7, stop)

    def test_negative_and_invalid_exit(self) -> None:
        for body in (
            '{"IsTor":false}',
            '{"IsTor":"true"}',
            '{"IsTor":true,"IP":"127.0.0.1"}',
            '{"IsTor":true}',
        ):
            process = Mock(
                returncode=0,
                communicate=Mock(return_value=(body + "\n200", "")),
                poll=Mock(return_value=0),
            )
            with (
                patch.object(runtime.subprocess, "Popen", return_value=nullcontext(process)),
                self.assertRaises(ValueError),
            ):
                runtime.check_route(runtime.TOR_CHECK, None, tor_check=True)

    def test_exit_code_survives_secondary_probe_error(self) -> None:
        with (
            patch.object(tor_tun, "wait_handle", side_effect=[False, True]),
            patch.object(tor_tun, "process_exit_code", return_value=740),
            patch.object(runtime, "verify_interfaces"),
            patch.object(runtime, "check_route", side_effect=OSError("probe")),
            patch.object(tor_tun.route_trace, "failure") as failure,
            self.assertRaises(OSError) as error,
        ):
            runtime.verify_tun(7, threading.Event())
        self.assertEqual(error.exception.winerror, 740)
        failure.assert_called_once_with(error.exception, "tun_stopped")

    def test_stop_and_failures(self) -> None:
        for scenario in ("stop", "process", "pipe", "guard", "owner"):
            process = Mock(
                stdout=io.BytesIO(b"sing-box started (0.1s)\n"),
                returncode=101,
                poll=Mock(return_value=101 if scenario == "process" else None),
            )
            tor = 1
            guard = 7

            def wait(handle: int, ms: int = 0) -> bool:
                return (handle == guard and scenario == "guard") or (
                    handle == tor and ms > 0 and scenario == "owner"
                )

            with (
                self.subTest(scenario=scenario),
                patch.object(tor_tun, "_engine", return_value=Path("sing-box.exe")),
                patch.object(tor_tun, "_bypass", return_value=["tor.exe"]),
                patch.object(tor_tun, "_owner", return_value=11),
                patch.object(tor_tun.ct.windll.user32, "MessageBoxW", return_value=6),
                patch.object(tor_tun, "wait_handle", side_effect=wait),
                patch.object(tor_tun, "process_exit_code", return_value=740),
                patch.object(
                    tor_tun,
                    "_receive",
                    side_effect=[None, BrokenPipeError() if scenario == "pipe" else b"stop"],
                ),
                patch.object(tor_tun, "guard_session", return_value=nullcontext(guard)) as lock,
                patch.object(tor_tun, "managed_process", return_value=nullcontext(process)),
                patch.object(tor_tun, "unlock_network") as unlock,
            ):
                if scenario == "pipe":
                    with self.assertRaises(BrokenPipeError):
                        tor_tun._run_tun(3, tor, 11, 9090, TorScope("device"), "")
                else:
                    code = tor_tun._run_tun(3, tor, 11, 9090, TorScope("device"), "")
                    self.assertEqual(
                        code, {"stop": 0, "process": 101, "owner": 1067, "guard": 740}[scenario]
                    )
                self.assertEqual(lock.call_args.args[0], "tor-lock")
                if scenario == "stop":
                    unlock.assert_called_once_with(tor_only=True)
                else:
                    unlock.assert_not_called()
