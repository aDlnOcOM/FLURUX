"""Synthetic policy events for FLURUX. No policy, audit or elevation changes."""

import ctypes as ct
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path, PureWindowsPath
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager import event_checks as checks
from route_manager import event_log, incident_history
from route_manager.component_incident import Environment, Incident, record
from route_manager.component_status import Stage
from route_manager.event_checks import Evidence, Target
from route_manager.incident_history import IncidentHistory
from route_manager.operation_detail import Detail, Finding
from route_manager.theme import VERSION

IMAGE = PureWindowsPath(r"C:\PrivateName\FLURUX-Components.exe")
FOLDER = PureWindowsPath(r"C:\PrivateName\flowseal.stage")
TARGET = Target((IMAGE,), (FOLDER,))
TIME = 1_735_689_600_000


def _xml(source: str, code: int, fields: dict[str, str], version: int = 0) -> str:
    channel = event_log.CHANNELS[source]
    data = "".join(f'<Data Name="{name}">{value}</Data>' for name, value in fields.items())
    if source == "applocker":
        payload = (
            '<UserData><RuleAndFileData xmlns="urn:applocker">'
            + "".join(f"<{key}>{val}</{key}>" for key, val in fields.items())
            + "</RuleAndFileData></UserData>"
        )
    else:
        payload = f"<EventData>{data}</EventData>"
    return (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
        f'<Provider Name="{channel.provider}"/><EventID>{code}</EventID><Version>{version}</Version>'
        f'<TimeCreated SystemTime="2025-01-01T00:00:00.0000000Z"/><Channel>{channel.name}</Channel>'
        f"</System>{payload}<RenderingInfo><Message>PrivateName</Message></RenderingInfo></Event>"
    )


def _attempt(session: str = "a" * 16, stage: Stage = Stage.LAUNCH) -> Incident:
    return Incident(
        "b" * 16,
        session,
        VERSION,
        "install-chat",
        True,
        int(time.time()),
        Environment(22631, 1, 64, 3, 0, 2),
        ((int(Stage.BEGIN), 0), (int(stage), 100)),
        elapsed=200,
        result="failed",
        domain="win32",
        code=5,
    )


class MatchingTests(unittest.TestCase):
    def test_cleanup_delay_does_not_move_policy_window(self) -> None:
        history = IncidentHistory(Path("."), keep=False)
        failure = replace(
            _attempt(history.session),
            elapsed=5100,
            detail=Detail(first=Finding("process_exit", "process_exit", 5), first_error_ms=200),
        )
        with patch.object(time, "time_ns", return_value=(TIME + 4900) * 1_000_000):
            history.publish(failure)
        end, _ = history._recent[failure.operation]
        self.assertEqual(end, TIME)

        def visit(
            source: str, start: int, upper: int, consume: Callable[[str], None], deadline: float
        ) -> str:
            consume("sample")
            return "ok"

        with (
            patch.object(checks, "read_events", side_effect=visit),
            patch.object(checks, "_match", return_value=None) as match,
            patch.object(Target, "for_attempt", return_value=TARGET),
        ):
            checks.collect(failure, Path("."), end, time.monotonic() + 3)
        self.assertEqual(match.call_count, 2)
        self.assertEqual(match.call_args.args[-2:], (TIME - 100, TIME))

    def test_wrapped_download_errors_are_not_file_failures(self) -> None:
        for problem, domain, code in [
            (urllib.error.URLError(socket.gaierror(11001, "private")), "dns", 11001),
            (urllib.error.URLError(ssl.SSLError(1, "private")), "tls", 1),
            (urllib.error.URLError(TimeoutError("private")), "timeout", 0),
            (
                urllib.error.HTTPError("https://private.invalid", 403, "private", None, None),
                "http",
                403,
            ),
        ]:
            items: list[Incident] = []
            with self.assertRaises(OSError):
                with record("install", False, "b" * 16, VERSION, items.append):
                    raise problem
            self.assertEqual((items[-1].domain, items[-1].code), (domain, code))
            self.assertNotIn("private", items[-1].summary())

    def test_audit_is_not_block_and_export_never_contains_xml(self) -> None:
        for number, other in [(3076, 8003), (3077, 8004)]:
            with self.subTest(code=number):

                def visit(
                    source: str,
                    start: int,
                    end: int,
                    consume: Callable[[str], None],
                    deadline: float,
                ) -> str:
                    self.assertEqual((start, end), (TIME - 30_000, TIME + 10_000))
                    if source == "integrity":
                        consume(
                            _xml(
                                source,
                                number,
                                {"File Name": str(IMAGE), "Process Name": "private"},
                                5,
                            )
                        )
                    else:
                        consume(_xml(source, other, {"FullFilePath": str(IMAGE).lower()}))
                    return "ok"

                item = _attempt()
                with (
                    patch.object(checks, "read_events", side_effect=visit),
                    patch.object(Target, "for_attempt", return_value=TARGET),
                ):
                    evidence = checks.collect(item, Path("."), TIME, time.monotonic() + 3)
                result = replace(item, phase="finished", evidence=evidence)
                self.assertEqual(evidence[0].events, (number,))
                self.assertEqual(evidence[1].events, (other,))
                self.assertEqual("аудит" in result.summary(), number == 3076)
                self.assertEqual("зафиксировала запрет" in result.advice(), number == 3077)
                self.assertNotIn(
                    "privatename", (result.summary() + result.encode().decode()).lower()
                )

    def test_unrelated_events_never_establish_a_block(self) -> None:
        entry = _xml("integrity", 3077, {"File Name": str(IMAGE)})
        for data in (
            entry.replace("PrivateName", "DifferentFolder"),
            entry.replace("Microsoft-Windows-CodeIntegrity", "Other", 1),
            entry.replace("Operational", "Other"),
            entry.replace("3077", "3001"),
            entry.replace("00:00:00", "00:00:01"),
            entry.replace("2025-01-01", "2024-12-31"),
        ):
            self.assertIsNone(checks._match(data, "integrity", TARGET, TIME - 50, TIME))
        with self.assertRaises(ValueError):
            checks._match(
                entry.replace("<Version>0", "<Version>7"), "integrity", TARGET, TIME - 50, TIME
            )
        with self.assertRaises(ValueError):
            checks._match("<!DOCTYPE a>" + entry, "integrity", TARGET, TIME - 50, TIME)

    def test_folder_requires_path_and_writer(self) -> None:
        for path, exe, expected in [
            (FOLDER / "component", IMAGE, 1123),
            (FOLDER / ".." / "ignored", IMAGE, None),
            (FOLDER.with_name("flowseal.stage.old") / "file", IMAGE, None),
            (FOLDER, IMAGE.with_name("other.exe"), None),
        ]:
            xml = _xml("folders", 1123, {"Process Name": str(exe), "Path": str(path)})
            self.assertEqual(checks._match(xml, "folders", TARGET, TIME - 5, TIME), expected)
        self.assertIn("аудит", Evidence("folders", "ok", (1124,)).lines()[0])

    def test_network_needs_same_process_direction_protocol_and_port(self) -> None:
        original = {
            "ProcessID": str(os.getpid()),
            "Application": str(IMAGE),
            "Direction": "%%14593",
            "Protocol": "6",
            "DestPort": "443",
            "DestAddress": "192.0.2.88",
        }
        for field, value in [
            ("ProcessID", "0"),
            ("Application", r"C:\Other\FLURUX-Components.exe"),
            ("Direction", "%%14592"),
            ("Protocol", "17"),
            ("DestPort", "80"),
            ("", ""),
        ]:
            data = original | ({field: value} if field else {})
            xml = _xml("network", 5157, data, 1)
            self.assertEqual(
                checks._match(xml, "network", TARGET, TIME - 5, TIME), None if field else 5157
            )
        result = Evidence("network", "ok", (5157,)).lines()[0]
        self.assertNotIn(original["DestAddress"], result)
        self.assertIn("возможна", result)

    def test_channel_failure_and_unknown_format_preserve_original_error(self) -> None:
        item = replace(_attempt(stage=Stage.DOWNLOAD), code=740)

        def read(
            source: str, start: int, end: int, consume: Callable[[str], None], deadline: float
        ) -> str:
            if source == "network":
                return "denied"
            consume("<not-xml")
            return "ok"

        with (
            patch.object(checks, "read_events", side_effect=read),
            patch.object(Target, "for_attempt", return_value=TARGET),
        ):
            results = checks.collect(item, Path("."), TIME, time.monotonic() + 3)
        report = replace(item, phase="finished", evidence=results).summary()
        for label in ("740", "нет прав", "неизвестный формат", "не исключает"):
            self.assertIn(label, report)
        with self.assertRaises(ValueError):
            Evidence("network", "ok", (3077,))
        with self.assertRaises(ValueError):
            replace(item, phase="finished", evidence=(Evidence("integrity", "ok"),))


class LogReaderTests(unittest.TestCase):
    def test_bounded_read_closes_events_and_query(self) -> None:
        api = Mock()
        api.EvtNext.return_value = True
        api.EvtRender.return_value = True
        consume = Mock()
        with (
            patch.object(event_log, "_library", return_value=api),
            patch.object(event_log, "_enabled", return_value=True),
        ):
            status = event_log.read_events(
                "integrity", TIME - 30_000, TIME, consume, time.monotonic() + 3
            )
        self.assertEqual(status, "limited")
        self.assertEqual(consume.call_count, 50)
        self.assertEqual(api.EvtClose.call_count, 52)
        self.assertIn("EventID=3077", api.EvtQuery.call_args.args[2])

    def test_disabled_timeout_no_permission_and_unavailable(self) -> None:
        with patch.object(event_log, "_library") as api:
            self.assertEqual(event_log.read_events("network", TIME, TIME, Mock(), 0), "timeout")
            api.assert_not_called()
            with patch.object(event_log, "_enabled", return_value=False):
                self.assertEqual(
                    event_log.read_events("network", TIME, TIME, Mock(), time.monotonic() + 1),
                    "disabled",
                )
            for code, status in [
                (5, "denied"),
                (15007, "missing"),
                (1460, "timeout"),
                (31, "unavailable"),
            ]:
                with patch.object(event_log, "_enabled", side_effect=ct.WinError(code)):
                    self.assertEqual(
                        event_log.read_events("network", TIME, TIME, Mock(), time.monotonic() + 1),
                        status,
                    )
            with self.assertRaises(ValueError):
                event_log.read_events("network", TIME - 40_001, TIME, Mock(), time.monotonic() + 1)


class SessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.history = IncidentHistory(self.data, keep=True)
        self.addCleanup(self.history.flush, 4)
        self.addCleanup(self.history.stop_extended)
        self.item = _attempt(self.history.session)
        self.empty = (Evidence("integrity", "ok"), Evidence("applocker", "ok"))

    def _wait(self, phase: str) -> Incident:
        limit = time.monotonic() + 3
        while time.monotonic() < limit:
            item = self.history.items()[0]
            if item.phase == phase:
                return item
            time.sleep(0.01)
        self.fail(f"Не получен этап {phase}")

    def test_recent_selected_only_and_delayed_result_persist(self) -> None:
        first = (Evidence("integrity", "ok", (3076,)), self.empty[1])
        second = (self.empty[0], Evidence("applocker", "ok", (8004,)))
        with (
            patch.object(incident_history, "collect", side_effect=[first, second]) as collect,
            patch.object(incident_history, "RETRY_SECONDS", 0.15),
        ):
            self.history.publish(self.item)
            collect.assert_not_called()
            self.history.start_extended(self.item.operation)
            final = self._wait("finished")
            self.assertEqual(collect.call_count, 2)
            self.assertEqual(final.evidence, (first[0], second[1]))
        self.assertTrue(self.history.flush(4))
        path = self.history.root / f"{self.item.operation}.json"
        self.assertEqual(Incident.read(path), final)
        restarted = IncidentHistory(self.data, keep=True)
        self.assertTrue(restarted.flush(4))
        self.assertEqual(restarted.remaining(), 0)
        with patch.object(incident_history, "collect") as collect:
            restarted.start_extended(final.operation)
            collect.assert_not_called()
        restarted.stop_extended()

    def test_no_automatic_collection_after_expiry_or_cancel(self) -> None:
        with patch.object(incident_history, "collect") as collect:
            self.history.start_extended()
            self.history.publish(replace(self.item, result="cancelled", code=1223))
            self.history.publish(_attempt(self.history.session, Stage.HASH))
            with patch.object(
                incident_history.time, "monotonic", return_value=time.monotonic() + 901
            ):
                self.assertEqual(self.history.remaining(), 0)
                self.history.publish(self.item)
            collect.assert_not_called()

    def test_stop_and_clear_ignore_late_results(self) -> None:
        started, release, finished = threading.Event(), threading.Event(), threading.Event()

        def slow(*args: object) -> tuple[Evidence, ...]:
            started.set()
            release.wait(3)
            finished.set()
            return self.empty

        with patch.object(incident_history, "collect", side_effect=slow):
            self.history.start_extended()
            self.history.publish(self.item)
            self.assertTrue(started.wait(2))
            self.history.stop_extended()
            self.assertEqual(self.history.items()[0].phase, "interrupted")
            self.history.clear()
            release.set()
            self.assertTrue(finished.wait(2))
            self.assertTrue(self.history.flush(4))
            self.assertEqual(self.history.items(), ())
            self.assertFalse(list(self.history.root.glob("*.json")))
