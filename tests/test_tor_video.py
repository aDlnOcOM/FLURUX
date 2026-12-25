"""Offline Tor controller, exit scoring and video protocol regressions."""

import hmac
import io
import secrets
import sys
import threading
import time
from contextlib import nullcontext
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.browser_bridge import BrowserLink, pairing_key  # noqa: E402
from route_manager.config import TorConfig, torrc  # noqa: E402
from route_manager.exits import ExitIP  # noqa: E402
from route_manager.playback import Playback  # noqa: E402
from route_manager.tor_channels import ChannelMonitor, CircuitWindow  # noqa: E402
from route_manager.tor_exits import TorExits, video_speed  # noqa: E402
from route_manager.tor_video import TorVideo, recommended  # noqa: E402

LEGACY = "1080:1920:344:2:451:1:66:5:1000:request:1080,720"


class VideoTests(TestCase):
    """Check degraded operation as well as sample delivery."""

    def test_preferences_and_torrc(self) -> None:
        for mode in ("0", "1", "auto"):
            for ux in ("latency", "throughput"):
                prefs = TorVideo("video", mode, ux, adaptive=True, maximum=True)
                self.assertEqual(TorVideo.read(prefs.encode()), prefs)
                cfg = TorConfig(Path("tor.exe"), None, "direct", (), 9050, video=prefs)
                self.assertIn(f"ConfluxEnabled {mode}\nConfluxClientUX {ux}\n", torrc(cfg))
        for raw in (
            '{"conflux":"1\\nExitNodes x"}',
            '{"adaptive":"on"}',
            '{"priority":[]}',
            "null",
            "",
        ):
            self.assertEqual(TorVideo.read(raw), TorVideo())
        self.assertEqual(TorVideo().directives(), [])
        self.assertEqual(
            [recommended(n) for n in (1.43, 3.25, 6.49, 6.5, 26)],
            ["480p", "720p", "720p", "1080p", "2160p"],
        )

    def test_playback_legacy_missing_waiting_and_rejected_values(self) -> None:
        self.assertIsNone(Playback.parse(LEGACY).buffer_ms)
        self.assertEqual(Playback.parse(LEGACY + ":d12345678").stream, "d12345678")
        sample = Playback.parse("v3:0:waiting:" + LEGACY)
        self.assertEqual((sample.state, sample.buffer_ms), ("waiting", 0))
        self.assertIsNone(Playback.parse("v3:-:seeking:" + LEGACY).buffer_ms)
        for field in ("-2:paused", "0:playing:foo", "10:untrusted", "1000000000:waiting"):
            with self.assertRaises(ValueError):
                Playback.parse(f"v3:{field}:" + LEGACY)

    def test_signed_options_revision_and_player_only_scope(self) -> None:
        code = "FLX1-" + "a4" * 32
        link = BrowserLink(code, player_only=True)

        def report(state: str, lease: str, sample: str) -> list[str]:
            msg = f"v3|{int(time.time())}|{secrets.token_hex(16)}|firefox|{state}|{lease}|{sample}".encode()
            reply = link.exchange(
                msg + b"." + hmac.digest(pairing_key(code), msg, "sha256").hex().encode()
            )
            assert reply
            body, signature = reply.split(b".")
            self.assertEqual(
                hmac.digest(pairing_key(code), body, "sha256").hex().encode(), signature
            )
            return body.decode().split("|")

        link.set_quality(0, adaptive=True, maximum=True)
        hello = report("ready", "-", "-")
        self.assertEqual(hello[3:], ["0", "0", "1", "2", "3"])
        sample = "1:v3:24300:playing:" + LEGACY + ":d12345678"
        report("watch", hello[2], sample)
        self.assertEqual(link.status().playback.buffer_ms, 24300)
        link.set_quality(0, maximum=True)
        self.assertEqual(report("watch", hello[2], sample)[5:], ["2", "2", "2"])
        self.assertEqual(link.status().playback, Playback())
        self.assertTrue(link.revoke())

    def test_only_confirmed_sets_and_recent_activity_are_counted(self) -> None:
        w = CircuitWindow(0)
        first, second = "01" * 16, "A4" * 32
        for key, group in [(1, first), (2, second), (3, first), (4, second)]:
            w.observe(f"{key} BUILT $PRIVATE CONFLUX_ID={group}", 0)
        w.observe("5 BUILT $PRIVATE", 0)
        w.observe("6 BUILT CONFLUX_ID=bad", 0)
        self.assertIsNone(w.reading(1).total)
        for key, size in ((1, 1500000), (3, 500000), (2, 40), (5, 99999999), (1, 1000000)):
            w.observe(f"650 CIRC_BW ID={key} READ={size} WRITTEN=100", 3)
        reading = w.reading(4)
        self.assertEqual(reading.built, 6)
        self.assertEqual(reading.rates, (5, 1))
        self.assertEqual(reading.total, 6)
        self.assertNotIn(first, repr(reading))
        self.assertNotIn("PRIVATE", repr(reading))
        self.assertIsNone(w.reading(7).total)
        w.observe("650 CIRC 1 CLOSED", 7)
        w.observe("650 CIRC 4 FAILED", 7)
        self.assertEqual(w.reading(8).rates, ())

    def test_monitor_subscribes_on_demand_and_discards_state_on_close(self) -> None:
        ctl = Mock()
        ctl.command.side_effect = [
            ["1 BUILT CONFLUX_ID=" + "a" * 32, "2 BUILT CONFLUX_ID=" + "a" * 32],
            [],
        ]
        busy = threading.Event()
        end = threading.Event()
        raw = io.BytesIO(b"650 CIRC_BW ID=1 READ=125000 WRITTEN=0\r\n")

        def read(limit: int) -> bytes:
            row = raw.readline(limit)
            if not row:
                busy.set()
                end.wait(3)
            return row

        ctl.stream.readline.side_effect = read
        monitor = ChannelMonitor(Path("private"))
        with patch("route_manager.tor_channels.connect", return_value=nullcontext(ctl)) as connect:
            connect.assert_not_called()
            monitor.snapshot()
            try:
                self.assertTrue(busy.wait(2))
                self.assertIsNotNone(monitor.snapshot().total)
                ctl.command.assert_any_call("SETEVENTS CIRC CIRC_BW BW")
                connect.assert_called_once()
            finally:
                monitor.close()
                end.set()
            self.assertIsNone(monitor.snapshot().total)

    def test_video_selection_rewards_sustained_speed_and_rechecks_exit(self) -> None:
        ctl = Mock()
        ctl.command.side_effect = lambda cmd: (
            ['net/listeners/socks="127.0.0.1:10053"'] if "net/listeners" in cmd else []
        )
        candidates = ["a" * 40, "b" * 40, "c" * 40]
        selection = TorExits("DE")
        a, b, c = (
            ExitIP("1.1.1.1", "DE", 12),
            ExitIP("8.8.8.8", "DE", 440),
            ExitIP("9.9.9.9", "DE", 22),
        )
        with (
            patch("route_manager.tor_exits.connect", return_value=nullcontext(ctl)),
            patch("route_manager.tor_exits.candidates", return_value=candidates),
            patch("route_manager.tor_exits.probe", side_effect=[a, b, c, b]),
            patch(
                "route_manager.tor_exits.http_sample",
                side_effect=[(200, None, n, "") for n in (31, 1, 9, 8, 3, 2)],
            ) as http,
        ):
            selection.select(
                Path("."), 19050, "DE", lambda: False, lambda _: None, video_stop=threading.Event()
            )
        self.assertEqual(selection.current, b)
        self.assertEqual(selection.mbps, 8)
        self.assertEqual(http.call_count, 6)
        self.assertTrue(
            all(call.args[1] == 10053 and not call.kwargs["follow"] for call in http.call_args_list)
        )

    def test_cancel_and_invalid_speeds(self) -> None:
        stop = threading.Event()
        with patch("route_manager.tor_exits.http_sample") as http:
            for speed in (None, 0, -1, float("inf"), float("nan")):
                http.return_value = (200, 0, speed, "")
                self.assertIsNone(video_speed(1234, stop))
            http.reset_mock()
            stop.set()
            with self.assertRaises(InterruptedError):
                video_speed(1234, stop)
            http.assert_not_called()
