import sys
import tempfile
import threading
import unittest
from pathlib import Path
from queue import SimpleQueue
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import (  # noqa: E402
    Settings,
    TorConfig,
    ZapretConfig,
    load_settings,
    parse_bridge_lines,
    parse_domains,
    save_settings,
    torrc,
    validated_url,
    webtunnel_domains,
    zapret_args,
)
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.runtime import Session, Update, probe_args  # noqa: E402


class RouteTests(unittest.TestCase):
    def test_bridge_sets_survive_restart(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            settings_file = Path(directory) / "settings.json"
            settings = Settings(
                webtunnel_bridges="один", obfs4_bridges="другой", socks_port="19051"
            )
            save_settings(settings_file, settings)
            self.assertEqual(load_settings(settings_file), settings)

    def test_bridge_lines_cannot_inject_tor_settings(self) -> None:
        bridge = "webtunnel 192.0.2.1:443 " + "A" * 40 + " url=https://bridge.example.org/path"
        self.assertEqual(parse_bridge_lines(f"Bridge {bridge}\n{bridge}", "webtunnel"), (bridge,))
        with self.assertRaises(ValueError):
            parse_bridge_lines(f"{bridge}\nSocksPort 0.0.0.0:9050", "webtunnel")

    def test_cascade_uses_webtunnel_tls_name(self) -> None:
        bridge = (
            "webtunnel 192.0.2.1:443 "
            + "A" * 40
            + " url=https://a.example.org/path servername=b.example.org"
        )
        config = TorConfig(Path("tor.exe"), Path("lyrebird.exe"), "webtunnel", (bridge,), 19050)
        self.assertEqual(webtunnel_domains(config), ("b.example.org",))
        text = torrc(config)
        self.assertIn("SocksPort 127.0.0.1:19050", text)
        self.assertIn(f"Bridge {bridge}\n", text)

    def test_cascade_stops_when_zapret_fails_to_start(self) -> None:
        """The missing entry must prevent Tor startup without a second reported fault."""
        events: SimpleQueue[Update] = SimpleQueue()
        session = Session(Path("."), Path("run.pyw"), events)
        tor = TorConfig(Path("tor.exe"), Path("lyrebird.exe"), "webtunnel", (), 19050)
        zapret = ZapretConfig(Path("winws2.exe"), "split", ("example.org",))
        with (
            patch.object(session, "_zapret", side_effect=OSError("test")),
            patch("route_manager.runtime.managed_process") as start,
        ):
            session.start(zapret, tor, cascade=True)
            messages = []
            finished: set[str] = set()
            while len(finished) < 2:
                event = events.get(timeout=3)
                messages.append(event)
                if event.kind == "done":
                    finished.add(event.engine)
        start.assert_not_called()
        self.assertEqual(session.stop.origin, "owner_lost")
        self.assertFalse(session.zapret_ready.is_set())
        self.assertEqual([e.engine for e in messages if e.message.startswith("Ошибка")], ["zapret"])
        self.assertTrue(
            any(event.engine == "tor" and "сначала" in event.message for event in messages)
        )

    def test_tor_failure_only_releases_a_dependent_entry(self) -> None:
        """Use real session workers and independent traces without contacting a network."""
        for cascade in (True, False):
            with self.subTest(cascade=cascade), tempfile.TemporaryDirectory() as folder:
                events: SimpleQueue[Update] = SimpleQueue()
                session = Session(Path(folder), Path("run.pyw"), events)
                session.history = IncidentHistory(Path(folder), keep=False)
                tor = TorConfig(Path("tor.exe"), None, "webtunnel", (), 19050)
                zapret = ZapretConfig(Path("winws2.exe"), "split", ("example.org",))
                released = threading.Event()

                def entry(config: ZapretConfig) -> None:
                    session.zapret_ready.set()
                    session.emit("zapret", "status", "Работает", ready=True)
                    if session.stop.wait(5):
                        released.set()

                def failed_exit(config: TorConfig, dependent: bool) -> None:
                    if not session.zapret_ready.wait(2):
                        raise TimeoutError("Entry did not start")
                    raise PermissionError(13, "tor failure")

                with (
                    patch.object(session, "_zapret", side_effect=entry),
                    patch.object(session, "_tor", side_effect=failed_exit),
                ):
                    session.start(zapret, tor, cascade=cascade)
                    finished: set[str] = set()
                    try:
                        while "tor" not in finished:
                            event = events.get(timeout=3)
                            if event.kind == "done":
                                finished.add(event.engine)
                        self.assertEqual(session.stop.is_set(), cascade)
                        if not cascade:
                            self.assertTrue(session.zapret_ready.is_set())
                            self.assertFalse(released.is_set())
                    finally:
                        session.stop.set()
                    while "zapret" not in finished:
                        event = events.get(timeout=3)
                        if event.kind == "done":
                            finished.add(event.engine)
                self.assertTrue(released.is_set())
                self.assertFalse(session.zapret_ready.is_set())
                self.assertTrue(session.zapret_finished.is_set())
                origin = "owner_lost" if cascade else "user_stop"
                self.assertEqual(session.stop.origin, origin)
                entry_report = session.traces["zapret"].item
                tor_report = session.traces["tor"].item
                assert entry_report and entry_report.detail and tor_report
                self.assertEqual(entry_report.detail.stop_origin, origin)
                self.assertIsNone(entry_report.detail.first)
                self.assertEqual(tor_report.result, "failed")
                self.assertEqual(entry_report.result, "cancelled" if cascade else "success")
                session.history.flush(3)

    def test_user_stop_wins_over_later_cascade_cleanup(self) -> None:
        """Repeated teardown must keep the first stop cause and sequence number."""
        session = Session(Path("."), Path("run.pyw"), SimpleQueue())
        session.cascade = True
        session.stop.set()
        sequence = session.stop.sequence
        session._run("tor", lambda: None)
        self.assertEqual((session.stop.origin, session.stop.sequence), ("user_stop", sequence))

    def test_quic_profile_has_host_scope_for_both_protocols(self) -> None:
        scope = Path("a folder") / "hosts.txt"
        config = ZapretConfig(Path("winws2.exe"), "quic", ("example.org",))
        args = zapret_args(config, scope)
        self.assertEqual(args.count(f"--hostlist={scope}"), 2)
        self.assertIn("--wf-udp-out=443", args)

    def test_domains_are_normalized(self) -> None:
        self.assertEqual(
            parse_domains("пример.рф, EXAMPLE.COM. example.com"),
            ("xn--e1afmkfd.xn--p1ai", "example.com"),
        )
        with self.assertRaises(ValueError):
            parse_domains("https://example.org/a")

    def test_route_check_uses_remote_dns_only_for_tor(self) -> None:
        self.assertIn("socks5h://127.0.0.1:19050", probe_args("https://example.org", 19050))
        direct = probe_args("https://example.org", None)
        self.assertEqual(direct[direct.index("--proxy") + 1], "")
        self.assertEqual(validated_url("example.org/a"), "https://example.org/a")
        with self.assertRaises(ValueError):
            validated_url("https://user:secret@example.org/")
