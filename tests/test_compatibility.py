"""Offline acceptance cases for Dev incident compatibility and release provenance."""

import hashlib
import json
import socket
import sys
import tempfile
import threading
from contextlib import nullcontext
from dataclasses import replace
from itertools import permutations
from pathlib import Path
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch
from urllib.error import HTTPError, URLError

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "src"), str(ROOT / "tools"), str(ROOT / "packaging")]

from build_policy import preflight  # noqa: E402
from build_setup import check_x64  # noqa: E402

from route_manager import readiness, route_trace, tor_bundle  # noqa: E402
from route_manager import youtube_backup as backup  # noqa: E402
from route_manager.browser_bridge import BrowserError  # noqa: E402
from route_manager.component_incident import Incident  # noqa: E402
from route_manager.config import Settings  # noqa: E402
from route_manager.flurux_runtime import YouTubeUnavailable  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.operation_detail import Detail, Finding, classify  # noqa: E402
from route_manager.route_trace import Attempt, StopSignal  # noqa: E402


class CompatibilityTests(TestCase):
    """Exercise the real worker with local fixtures in place of the browser and network."""

    def setUp(self) -> None:
        """Set up one isolated session."""
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.history = IncidentHistory(self.folder, keep=False)
        self.settings = Settings(
            youtube_backup="confirm", youtube_opening="profile", youtube_route="tor"
        )
        self.link = self.enterContext(patch.object(backup, "BrowserLink")).return_value
        self.link.status.return_value = SimpleNamespace(state="ready")
        self.enterContext(patch.object(backup, "listen", return_value=nullcontext()))
        self.sample = self.enterContext(
            patch.object(backup, "http_sample", return_value=(200, None, None, None))
        )

    def _browser(self, owner: StopSignal | None = None) -> backup.BackupRun:
        borrowed = backup.Borrowed("tor", 19050, owner) if owner else None
        run = backup.BackupRun(self.folder, self.settings, borrowed=borrowed)
        run.trace = Attempt(
            self.history, "browser", "profile", owner=borrowed.operation if borrowed else ""
        )
        return run

    def _check_early_failure(self, reason: str) -> None:
        run = self._browser()
        run._run()
        value = self.history.items()[0]
        assert value.route and value.detail and value.detail.first
        self.assertEqual(
            (value.result, value.route.web, value.detail.first.reason), ("failed", -1, reason)
        )
        self.sample.assert_not_called()

    def test_before_web(self) -> None:
        """Identify three distinct errors before a single web request."""
        self._check_early_failure("tor_missing")
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", 0))
            with patch.object(
                backup, "prepare_tor", return_value=SimpleNamespace(port=busy.getsockname()[1])
            ):
                self._check_early_failure("port_busy")
        self.link.status.side_effect = BrowserError("private", "extension_timeout")
        self._check_early_failure("extension_timeout")

    def test_stop_order(self) -> None:
        """Vary first signal, readiness and acknowledgement across 100 complete workers."""
        orders = list(permutations(("user_stop", "owner_stop", "owner_lost")))
        for index in range(100):
            owner = StopSignal()
            run = self._browser(owner)
            signals = {"user_stop": run.stop, "owner_stop": owner, "owner_lost": run.lost}
            order = orders[index % len(orders)]
            first = order[0]
            ready = (index // 6) % 2 == 0
            ack = (index // 12) % 2 == 0
            self.link.reset_mock()
            self.link.revoke.return_value = ack

            def signal(_: float) -> bool:
                for name in order:
                    signals[name].set()
                    signals[name].set()
                return True

            self.link.status.side_effect = (
                [
                    SimpleNamespace(state="ready"),
                    SimpleNamespace(state="active", playback=None, platform="firefox"),
                ]
                if ready
                else [SimpleNamespace(state="waiting")]
            )
            with patch.object(run.stop, "wait", side_effect=signal):
                run._run()
            item = self.history.items()[0]
            d = item.detail
            assert d and item.route
            self.assertEqual(d.owner_operation_id, owner.operation)
            self.assertEqual((d.stop_origin, d.stop_seq), (first, signals[first].sequence))
            self.assertEqual(d.ready_ms is not None, ready)
            expected = (
                "failed"
                if first == "owner_lost"
                else "cancelled"
                if not ready
                else "success"
                if ack
                else "partial"
            )
            self.assertEqual(item.result, expected, order)
            self.assertEqual(self.link.revoke.call_count, int(ready))
            self.assertEqual(d.cleanup is not None, ready and not ack)
            if ready and not ack:
                notices = []
                while not run.messages.empty():
                    notices.append(run.messages.get_nowait())
                self.assertIn("не подтвердил", notices[-1])
                self.assertNotIn("отключён", " ".join(notices))
            if first == "owner_lost":
                self.assertEqual(d.first, Finding("owner_lost"))

    def test_independent_close_and_failed_release(self) -> None:
        """Never stop the borrowed route or lose a prior rule error."""
        owner = StopSignal()
        run = self._browser(owner)
        self.link.status.side_effect = [
            SimpleNamespace(state="ready"),
            SimpleNamespace(state="active", playback=None, platform="firefox"),
        ]
        with patch.object(run.stop, "wait", side_effect=lambda _: run.stop.set()):
            run._run()
        self.assertFalse(owner.is_set())
        self.assertEqual(self.history.items()[0].result, "success")
        self.link.status.side_effect = [
            SimpleNamespace(state="ready"),
            BrowserError("private", "rule_rejected"),
        ]
        self.link.revoke.side_effect = OSError("private")
        self._browser(owner)._run()
        latest = self.history.items()[0]
        assert latest.detail
        self.assertEqual(latest.result, "failed")
        self.assertEqual(latest.detail.first, Finding("rule_rejected"))
        self.assertEqual(latest.detail.cleanup, Finding("release_unconfirmed"))
        self.assertNotIn(b"private", latest.encode())

    def _download(self) -> Detail:
        attempt = Attempt(self.history, "tor", "download")
        with self.assertRaises((OSError, ValueError)), attempt.watch():
            tor_bundle.install_bundle(self.folder, threading.Event(), lambda _: None)
        result = self.history.items()[0]
        assert result.detail and result.detail.first
        self.assertNotIn(b"private", result.encode())
        return result.detail

    def test_transfer_results(self) -> None:
        """Differentiate both timeouts, a denied local file, payload size and digest."""
        with patch(
            "urllib.request.urlopen",
            side_effect=[URLError(TimeoutError("private")), TimeoutError("private")],
        ):
            d = self._download()
            self.assertEqual(d.sources, (Finding("connect_timeout"),) * 2)
            self.assertEqual(d.first, d.sources[-1])
        with patch("urllib.request.urlopen") as request:
            response = request.return_value.__enter__.return_value
            with patch.object(Path, "open", side_effect=PermissionError(13, "private")):
                self.assertEqual(self._download().first, Finding("write_denied", "errno", 13))
            response.read1.side_effect = [b"bad", b""]
            self.assertEqual(self._download().first, Finding("size_mismatch"))
            response.read1.side_effect = [b"bad", b""]
            with patch.object(tor_bundle, "SIZE", 3):
                self.assertEqual(self._download().first, Finding("digest_mismatch"))

    def test_distinct_code_domains(self) -> None:
        """An actual exit zero differs from the absence of a numeric code."""
        trace = Attempt(self.history, "flurux", "live")
        with trace.watch():
            route_trace.process_exit(0)
        item = self.history.items()[0]
        assert item.detail
        self.assertTrue(item.detail.process_exited)
        self.assertEqual(item.detail.first, Finding("process_exit", "process_exit", 0))
        trace = Attempt(self.history, "flurux", "live")
        with self.assertRaises(YouTubeUnavailable), trace.watch():
            route_trace.mark("https")
            raise YouTubeUnavailable("private")
        item = self.history.items()[0]
        assert item.detail
        self.assertFalse(item.detail.process_exited)
        self.assertEqual(item.detail.first, Finding("https_no_success"))
        self.assertEqual(item.domain, "https")
        self.assertEqual(classify(OSError("private"), "", ""), Finding("os_unknown"))
        for attr, kind in (("winerror", "win32"), ("hresult", "hresult"), ("ntstatus", "ntstatus")):
            error = OSError()
            setattr(error, attr, 42)
            self.assertEqual(classify(error, "", ""), Finding("os_unknown", kind, 42))
        self.assertEqual(
            classify(HTTPError("private", 404, "private", None, None), "connect", ""),
            Finding("http_error", "http", 404),
        )

    def test_old_records_and_distinct_builds(self) -> None:
        """Read v1 in place, round-trip v2 and reject unapproved fields."""
        attempt = Attempt(self.history, "browser", "edge")
        attempt.finish()
        current = self.history.items()[0]
        old = replace(current, schema=1, detail=None)
        path = self.folder / f"{current.operation}.json"
        path.write_bytes(old.encode())
        self.assertIn("Сборка неизвестна", Incident.read(path).summary())
        self.assertEqual(path.read_bytes(), old.encode())
        for serial in ("1", "2"):
            marker = "dev-0.9.4-" + "a" * 40 + "-" + serial
            updated = replace(current, detail=Detail(build_id=marker))
            path.write_bytes(updated.encode())
            self.assertIn(marker, Incident.read(path).summary())
        raw = json.loads(path.read_bytes())
        raw["detail"]["substage"] = "private"
        path.write_text(json.dumps(raw), encoding="utf-8")
        with self.assertRaises(ValueError):
            Incident.read(path)

    def test_compile_policy(self) -> None:
        """Reject injected arguments before tools run, including inherited Cargo files."""
        for key in (
            "RUSTFLAGS",
            "CARGO_BUILD_RUSTFLAGS",
            "CARGO_ENCODED_RUSTFLAGS",
            "CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS",
            "CL",
            "_CL_",
        ):
            with self.assertRaises(ValueError):
                preflight(self.folder, {key: "@private.rsp"})
        config = self.folder / ".cargo/config.toml"
        config.parent.mkdir()
        config.write_text(
            '[target.x86_64-pc-windows-msvc]\nrustflags=["-Ctarget-cpu=native"]', encoding="ascii"
        )
        with self.assertRaises(ValueError):
            preflight(self.folder, {})
        binary = self.folder / "foreign.exe"
        binary.write_bytes(b"MZ" + bytes(58) + bytes([64, 0, 0, 0]) + b"PE\0\0\x4c\x01")
        with self.assertRaises(ValueError):
            check_x64(binary)

    def test_driver_error_needs_win32_evidence(self) -> None:
        """Check that identical numbers from different sources have different meanings."""
        trace = Attempt(self.history, "flurux", "live")
        error = OSError()
        error.winerror = 1275
        trace.fail(error)
        trace.finish()
        detail = self.history.items()[0].detail
        assert detail
        self.assertEqual(detail.substage, "driver")
        self.assertEqual(detail.first, Finding("driver_load_failed", "win32", 1275))
        with Attempt(self.history, "flurux", "live").watch():
            route_trace.process_exit(1275)
        detail = self.history.items()[0].detail
        assert detail
        self.assertEqual(detail.first, Finding("process_exit", "process_exit", 1275))

    def test_mixed_builds(self) -> None:
        """Identify an older Core and Desktop without executing the unexpected files."""
        marker = "dev-0.9.4-" + "a" * 40 + "-1"
        hashes = {
            key: "a" * 64
            for key in (
                "Security/FluruxGuard.exe",
                "FLURUX.exe",
                "FLURUX.Core.exe",
                "FLURUX.Desktop.exe",
            )
        }
        metadata = json.dumps({"build_id": marker, "sha256": hashes}).encode("ascii")
        (self.folder / "build-components.json").write_bytes(metadata)
        hashes["build-components.json"] = hashlib.sha256(metadata).hexdigest()
        hashes["src/route_manager/build-id.txt"] = hashlib.sha256(marker.encode()).hexdigest()
        with patch.object(readiness, "BUILD_ID", marker):
            self.assertEqual(readiness._build_mismatch(self.folder, hashes), [])
            hashes["FLURUX.Core.exe"] = "b" * 64
            del hashes["FLURUX.Desktop.exe"]
            self.assertEqual(readiness._build_mismatch(self.folder, hashes), ["Desktop", "Core"])
