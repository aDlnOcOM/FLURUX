"""Regression tests for route telemetry and offline report selection."""

import io
import json
import sys
import tempfile
import threading
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from queue import SimpleQueue
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from route_manager import route_trace, support_report  # noqa: E402
from route_manager.component_incident import Incident  # noqa: E402
from route_manager.component_status import Stage  # noqa: E402
from route_manager.diagnostics import Result  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.runtime import Session, TorProgress  # noqa: E402


class RouteTests(unittest.TestCase):
    def setUp(self) -> None:
        """Use isolated local storage with no live engine or network."""
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.log = IncidentHistory(self.folder, keep=False)
        self.addCleanup(self.log.flush, 5)

    def test_tor_failure_and_successful_test(self) -> None:
        """Verify that timeout, last progress, transport and waiting rules remain distinct."""
        with Attempt(self.log, "tor", "temporary", transport="snowflake", timeout=65).watch():
            route_trace.step(Stage.READY, ready=True)
            route_trace.checked(200)
        session = Session(self.folder, self.folder / "run.pyw", SimpleQueue())
        session.traces["tor"] = Attempt(self.log, "tor", "live", transport="direct", timeout=90)

        def broken() -> None:
            route_trace.step(Stage.BOOTSTRAP, bootstrap=10)
            raise TimeoutError("hidden-token")

        session._run("tor", broken)
        current, old = self.log.items()
        self.assertEqual(current.domain, "timeout")
        self.assertIn("10 %", current.summary())
        self.assertNotIn("hidden-token", current.summary())
        self.assertEqual(support_report.references(current, self.log.items()), (old,))
        diff = support_report.compare(old, current)
        for value in ("65 с", "90 с", "Snowflake", "Прямое подключение"):
            self.assertIn(value, diff)
        self.assertNotIn("Snowflake", current.summary())

    def test_bootstrap_timeline_is_bounded_private_and_backward_compatible(self) -> None:
        """Keep the observed tag, even when the percentage has another meaning."""
        session = Session(self.folder, self.folder / "run.pyw", SimpleQueue())
        progress = TorProgress(0)
        with (
            self.assertRaisesRegex(TimeoutError, "TLS"),
            Attempt(self.log, "tor", "live", transport="direct", timeout=90).watch(),
        ):
            for n, tag in ((0, "starting"), (5, "private_tag"), (10, "conn_done")):
                self.assertTrue(progress.advance(f"Bootstrapped {n}% ({tag}): hidden", n))
                session.emit("tor", "log", "hidden", tor_step=(n, progress.tag))
            route_trace.tor_progress(10, "handshake")
            route_trace.tor_progress(5, "conn")
            progress.delay(100, "direct")
        item = self.log.items()[0]
        assert item.route
        self.assertEqual(
            [(n, tag) for n, tag, _ in item.route.tor_steps],
            [(0, "starting"), (5, ""), (10, "conn_done")],
        )
        self.assertIn("TLS", item.advice())
        self.assertIn("Tor · 5 %", item.summary())
        self.assertNotIn(b"private_tag", item.encode())
        self.assertNotIn(b"hidden", item.encode())
        path = self.folder / f"{item.operation}.json"
        path.write_bytes(item.encode())
        self.assertEqual(Incident.read(path), item)
        legacy = json.loads(item.encode())
        del legacy["route"]["tor_steps"]
        path.write_text(json.dumps(legacy), encoding="utf-8")
        self.assertNotIn("TLS", Incident.read(path).advice())
        for invalid in ([[10, "secret", 0]], [[10, "conn", -1]], [[10, "", 0], [5, "", 1]]):
            legacy["route"]["tor_steps"] = invalid
            path.write_text(json.dumps(legacy), encoding="utf-8")
            with self.assertRaises(ValueError):
                Incident.read(path)

    def test_stop_before_ready_and_after_ready(self) -> None:
        """Treat early cancellation separately from stopping a working process."""
        for kind in ("vpn", "dns", "cascade", "mesh", "flurux", "zapret", "browser", "tor"):
            with self.subTest(kind=kind):
                stop = threading.Event()
                with Attempt(self.log, kind, "live").watch(stop):
                    stop.set()
                self.assertEqual(self.log.items()[0].result, "cancelled")
                with Attempt(self.log, kind, "live").watch(stop):
                    route_trace.step(Stage.READY, ready=True)
                item = self.log.items()[0]
                self.assertEqual(item.result, "success")
                self.assertEqual(item.route.stop, "request")
                self.assertEqual(item.route.cleanup, "returned")
                self.assertEqual(item.route.web, -1)

    def test_each_archive_isolated_and_optional(self) -> None:
        """Verify all combinations of selected sections against the exact preview."""
        self.log.set_persistent(True)
        with Attempt(self.log, "mesh", "peers").watch():
            pass
        with self.assertRaises(ValueError), Attempt(self.log, "dns", "adapter").watch():
            raise ValueError(
                r"C:\Users\private\bridge-secret 192.0.2.1 https://example.invalid/token"
            )
        entry, other = self.log.items()
        self.assertTrue(self.log.flush(5))
        path = self.log.root / f"{entry.operation}.json"
        self.assertEqual(Incident.read(path), entry)
        for mask in range(8):
            sections = frozenset(
                name for i, name in enumerate(support_report.OPTIONAL) if mask & (1 << i)
            )
            preview = support_report.prepare(entry, sections)
            with patch("socket.create_connection", side_effect=AssertionError):
                payload = support_report.archive(entry, preview)
            with zipfile.ZipFile(io.BytesIO(payload)) as archive:
                self.assertEqual(
                    set(archive.namelist()), sections | {"manifest.json", "summary.txt"}
                )
                for name in archive.namelist():
                    self.assertEqual(archive.read(name), preview[name])
                self.assertEqual(json.loads(archive.read("manifest.json"))["omitted_events"], 0)
            for secret in (
                "private",
                "bridge-secret",
                "192.0.2.1",
                "example.invalid",
                other.operation[:8],
                entry.session,
            ):
                self.assertNotIn(
                    secret.encode(),
                    b"".join(preview.values()) + path.read_bytes()
                    if secret != entry.session
                    else b"".join(preview.values()),
                )
        preview["summary.txt"] += b"secret"
        with self.assertRaises(ValueError):
            support_report.archive(entry, preview)
        with self.assertRaises(ValueError):
            support_report.prepare(entry, frozenset({"../extra"}))

    def test_private_and_cleared_operations_stay_private(self) -> None:
        """Prevent late completions from reappearing after a privacy change."""
        private = Attempt(self.log, "vpn", "live")
        self.log.set_persistent(True)
        private.finish()
        old = Attempt(self.log, "mesh", "live")
        self.log.clear()
        old.finish()
        self.assertTrue(self.log.flush(5))
        self.assertEqual(self.log.items(), ())
        self.assertFalse(list(self.log.root.glob("*.json")))

    def test_process_exit_and_cleanup_preserve_primary_error(self) -> None:
        """Retain the engine exit code through cleanup and a second exception."""
        with self.assertRaises(ValueError), Attempt(self.log, "vpn", "live").watch():
            route_trace.step(Stage.READY, ready=True)
            route_trace.process_exit(74)
            route_trace.step(Stage.CLEANUP, cleanup="failed")
            raise ValueError("private")
        item = self.log.items()[0]
        self.assertEqual((item.result, item.domain, item.code), ("failed", "exit", 74))
        self.assertEqual(item.route.cleanup, "failed")
        with self.assertRaises(ValueError):
            replace(item.route, transport="password")

    def test_measurements_do_not_score_absent_tasks(self) -> None:
        """Keep a mixed result distinct from a skipped case."""
        attempt = Attempt(self.log, "direct", "temporary")
        with attempt.watch():
            attempt.measured([Result("secret", http=200, mbps=2)])
        item = self.log.items()[0]
        self.assertEqual(item.result, "partial")
        self.assertEqual((item.route.web, item.route.video, item.route.game), (1, 0, -1))
        attempt = Attempt(self.log, "direct", "temporary")
        with attempt.watch():
            attempt.measured([Result("secret", status="Не измерено")])
        self.assertEqual(self.log.items()[0].result, "skipped")

    def test_discord_and_youtube_are_independent(self) -> None:
        """Represent a working voice channel, a failed website and absent HTTP/3 separately."""
        attempt = Attempt(self.log, "flurux", "active")
        with attempt.watch():
            attempt.update(Stage.CHECK, ready=True)
            attempt.service("Сайт · YouTube", "Сбой")
            attempt.service("Сайт · Discord", "Успешно")
            attempt.service("Голос · STUN", "Успешно")
            attempt.service("HTTP/3 · YouTube", "Не измерено")
            attempt.outcome = "partial"
        item = self.log.items()[0]
        self.assertEqual(
            (item.route.youtube, item.route.discord, item.route.voice, item.route.http3),
            (0, 1, 1, -1),
        )
        self.assertEqual(item.route.web, 2)
        content = support_report.prepare(item, frozenset())["summary.txt"].decode()
        self.assertIn("Сайт YouTube · сбой", content)
        self.assertIn("Сайт Discord · успешно", content)
        self.assertNotIn("HTTP/3 · сбой", content)
