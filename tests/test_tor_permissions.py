"""Tor must start without reopening its process or asking to elevate it."""

import ctypes as ct
import subprocess
import sys
import tempfile
import unittest
from contextlib import nullcontext
from pathlib import Path
from queue import SimpleQueue
from typing import Any
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import config, runtime, windows  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.tor_access import TorAccessError  # noqa: E402


class TorPermissionTests(unittest.TestCase):
    def test_crt_permission_error_retains_errno(self) -> None:
        """Buffered reads can report errno 13 without a Windows error number."""
        access = TorAccessError("tor_files", "tor_read_denied", PermissionError(13, "sample"))
        self.assertTrue(access.can_repair)
        self.assertEqual(access.errno, 13)
        self.assertFalse(access.winerror)
        self.assertNotIn("Windows", str(access))
        self.assertFalse(
            TorAccessError("tor_files", "tor_read_denied", ct.WinError(740)).can_repair
        )

    def test_tor_file_errors_identify_the_failed_step_without_paths(self) -> None:
        """Record the failed file class without exposing a username or a bridge."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            history = IncidentHistory(root, keep=False)
            (root / "tor.exe").touch()
            (root / "lyrebird.exe").touch()
            settings = config.Settings(tor=str(root / "tor.exe"), transport="snowflake")
            for stage, code in (
                ("tor_files", 5),
                ("tor_transport", 5),
                ("tor_bridges", 5),
                ("tor_files", 32),
            ):
                error = ct.WinError(code)
                error.filename = str(root / "confidential")
                with (
                    self.subTest(stage=stage, code=code),
                    patch.object(
                        config,
                        "verify_external",
                        side_effect=[error] if stage == "tor_files" else [None, error],
                    ),
                    patch.object(
                        config,
                        "bundled_snowflake",
                        side_effect=error if stage == "tor_bridges" else None,
                        return_value=("sample",),
                    ),
                    self.assertRaises(TorAccessError) as caught,
                    Attempt(history, "both", "live", simple=True, transport="snowflake").watch(),
                ):
                    config.prepare_tor(settings)
                item = history.items()[0]
                self.assertEqual((item.domain, item.code), ("win32", code))
                assert item.detail and item.detail.first
                self.assertEqual(item.detail.substage, stage)
                self.assertEqual(
                    item.detail.first.reason, "tor_file_busy" if code == 32 else "tor_read_denied"
                )
                self.assertNotIn(str(root), str(caught.exception) + item.summary())
            history.flush(5)

    def test_tor_runtime_denials_are_distinct_from_bundle_repair(self) -> None:
        """Preserve the first access error without reclassifying the entire Tor session."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            history = IncidentHistory(root, keep=False)
            client = runtime.Session(root, root / "entry", SimpleQueue())
            tor = config.TorConfig(root / "tor.exe", None, "direct", (), 0)
            for stage, reason in (
                ("tor_state", "tor_data_denied"),
                ("tor_session", "tor_data_denied"),
                ("tor_process", "tor_process_denied"),
            ):
                error = ct.WinError(5)
                error.filename = str(root / "private")
                with (
                    self.subTest(stage=stage),
                    patch.object(
                        runtime,
                        "private_directory",
                        return_value=root,
                        side_effect=error if stage == "tor_state" else None,
                    ),
                    patch.object(
                        runtime,
                        "private_session",
                        return_value=nullcontext(root),
                        side_effect=error if stage == "tor_session" else None,
                    ),
                    patch.object(runtime, "managed_process", side_effect=error),
                    self.assertRaises(TorAccessError) as denied,
                    Attempt(history, "tor", "live").watch(),
                ):
                    client._tor(tor, False)
                item = history.items()[0]
                assert item.detail and item.detail.first
                self.assertEqual((item.detail.substage, item.detail.first.reason), (stage, reason))
                self.assertEqual((item.domain, item.code), ("win32", 5))
                self.assertFalse(denied.exception.can_repair)
                self.assertNotIn(str(root), str(denied.exception) + item.summary())
            history.flush(5)

    def test_child_lifetime_without_pid_reopen(self) -> None:
        """Use the existing child handle even when a second OpenProcess is denied."""
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            args = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
            with patch.object(windows.KERNEL, "OpenProcess", return_value=0) as reopen:
                with windows.managed_process(args, path, path / "child.log") as child:
                    self.assertIsNone(child.poll())
                self.assertIsNotNone(child.poll())
                reopen.assert_not_called()

    def test_failed_assignment_stops_child(self) -> None:
        """Stop an unassigned process and propagate the original Windows code."""
        children: list[subprocess.Popen[bytes]] = []
        popen = subprocess.Popen

        def start(*args: Any, **kwargs: Any) -> subprocess.Popen[bytes]:
            process: subprocess.Popen[bytes] = popen(*args, **kwargs)
            children.append(process)
            return process

        with (
            tempfile.TemporaryDirectory() as folder,
            patch.object(subprocess, "Popen", side_effect=start),
            patch.object(windows.KERNEL, "AssignProcessToJobObject", side_effect=ct.WinError(5)),
            self.assertRaises(OSError) as caught,
        ):
            path = Path(folder)
            args = [sys.executable, "-I", "-c", "import time; time.sleep(60)"]
            with windows.managed_process(args, path, path / "child.log"):
                self.fail("An unmanaged child escaped")
        self.assertEqual(caught.exception.winerror, 5)
        self.assertIsNotNone(children[0].poll())
