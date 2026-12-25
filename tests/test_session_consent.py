"""Windows desktop consent, error routing and bounded live IPC checks."""

import ctypes as ct
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import benchmark, security, session_consent, windows  # noqa: E402
from route_manager.config import ZapretConfig  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402

GUARD = Path("FluruxGuard.exe")
COMPONENTS = Path("FLURUX-Components.exe")


class ConsentTests(unittest.TestCase):
    def test_standard_uac_and_unrelated_requests(self) -> None:
        """Keep normal Windows consent and read-only checks outside the new branch."""
        with patch.object(session_consent, "_SESSION", ""):
            self.assertIsNone(session_consent.request_helper(GUARD, ["benchmark"]))
        with patch.object(session_consent, "_SESSION", "invalid"):
            self.assertIsNone(session_consent.request_helper(GUARD, ["verify-flow"]))
            self.assertIsNone(session_consent.request_helper(GUARD, ["unlock"]))
            self.assertIsNone(session_consent.request_helper(Path("other.exe"), ["zapret"]))
            with self.assertRaises(OSError):
                session_consent.request_helper(GUARD, ["zapret"])

    def test_no_replay_after_denial_or_transport_failure(self) -> None:
        """Do not send the same command twice when the first outcome is uncertain."""
        for code in (1223, 5, 740, 109, 1460):
            with (
                self.subTest(code=code),
                patch.object(windows, "request_helper", side_effect=ct.WinError(code)),
                patch.object(windows.SHELL, "ShellExecuteExW") as shell,
                self.assertRaises(OSError) as caught,
            ):
                windows.elevated_process(GUARD, ["benchmark"], ROOT)
            self.assertEqual(caught.exception.winerror, code)
            shell.assert_not_called()

    def test_reject_path_and_argument_injection(self) -> None:
        """Reject separators, NUL, options and unbounded messages before connecting."""
        with (
            patch.object(session_consent, "_SESSION", "123-" + "0" * 32),
            patch.object(session_consent._KERNEL, "CreateFileW") as connect,
        ):
            for arg in ("", "x|y", "x y", "a\0", "--help", "C:\\path", "a" * 4096):
                with self.subTest(arg=arg), self.assertRaises(OSError):
                    session_consent.request_helper(GUARD, ["zapret", arg])
            connect.assert_not_called()

    def test_denied_guard_is_not_an_engine_exit(self) -> None:
        """Record the observed stage and Windows code even after worker cleanup."""
        with tempfile.TemporaryDirectory() as directory:
            history = IncidentHistory(Path(directory), keep=False)
            for raw, reason, code in (
                (0x102E4, "guard_admin", 740),
                (0x461E02E4, "guard_integrity", 740),
                (0x461F0005, "guard_token", 5),
            ):
                with (
                    self.subTest(raw=raw),
                    self.assertRaises(security.GuardRightsError),
                    Attempt(history, "flurux", "live").watch(),
                ):
                    security.check_guard_rights(raw)
                item = history.items()[0]
                self.assertEqual((item.domain, item.code), ("win32", code))
                assert item.detail and item.detail.first
                self.assertEqual(item.detail.first.reason, reason)
                self.assertFalse(item.detail.process_exited)
                self.assertIn("Проверка прав FluruxGuard", item.summary())
                self.assertIn("Токен клиента ·", item.summary())
                self.assertIn(
                    {
                        "guard_admin": "Группа администраторов активна у FluruxGuard · нет",
                        "guard_integrity": "Уровень целостности FluruxGuard · ниже высокого",
                        "guard_token": "Токен FluruxGuard · проверка не удалась",
                    }[reason],
                    item.summary(),
                )
                self.assertNotIn("до проверки токена помощника", item.summary())
            history.flush(5)
        for status in (0, 5, 740, 1223, 0x10005, 0xC0000005):
            security.check_guard_rights(status)

    def test_preflight_refusal_direct_and_benchmark(self) -> None:
        """Both paths close their handles and never declare a route ready."""
        stop = threading.Event()
        for module in (benchmark, security):
            with (
                self.subTest(module=module),
                patch.object(module, "guard_path", return_value=GUARD),
                patch.object(module, "elevated_process", return_value=987),
                patch.object(module, "process_exit_code", return_value=0x102E4),
                patch.object(module, "wait_handle", side_effect=lambda h, ms=0: h == 987),
                patch.object(module, "close_handle", wraps=windows.close_handle) as close,
                ExitStack() as stack,
            ):
                close.side_effect = lambda h: None if h == 987 else windows.close_handle(h)
                with self.assertRaises(security.GuardRightsError):
                    if module is benchmark:
                        cfg = ZapretConfig(GUARD, "split", ())
                        with benchmark.Benchmark(stack).running(cfg, stop):
                            self.fail("No startup confirmation")
                    else:
                        with security.guard_session("zapret", [], stop):
                            self.fail("No startup confirmation")
                stack.close()
                close.assert_any_call(987)


def _client() -> None:
    # The standalone native test owns the server and replies with a handle to
    # our test parent only. No installed file, driver or admin consent required.
    for _ in range(2):
        args = ["benchmark", str(os.getpid()), "a" * 32, "b" * 32]
        handle = session_consent.request_helper(GUARD, args)
        assert handle
        try:
            assert not windows.wait_handle(handle)
            assert windows.process_exit_code(handle) == 259
        finally:
            windows.close_handle(handle)
        try:
            session_consent.request_helper(COMPONENTS, ["/flowseal", "chat-" + "b" * 32])
        except OSError as error:
            assert error.winerror == 1223
        else:
            raise AssertionError("Cancellation was lost")

    for reason, code in (
        ("install_registration", 1610),
        ("install_ancestor", 5),
        ("install_directory", 5),
        ("install_component", 1338),
    ):
        try:
            session_consent.request_helper(GUARD, args)
        except session_consent.InstallCheckError as failure:
            assert (failure.incident_reason, failure.winerror) == (reason, code)
        else:
            raise AssertionError("Missing installation refusal")


if __name__ == "__main__":
    if sys.argv[1:] == ["--consent-client"]:
        subprocess.run(
            [sys.executable, "-I", "-B", __file__, "--consent-worker"],
            env=dict(os.environ, FLURUX_CONSENT_SESSION=session_consent._SESSION),
            check=True,
            timeout=20,
        )
    elif sys.argv[1:] == ["--consent-worker"]:
        _client()
    else:
        unittest.main()
