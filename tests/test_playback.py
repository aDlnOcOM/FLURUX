"""Quality claims require actual playback evidence. No network or browser profile involved."""

import hmac
import secrets
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.browser_bridge import BrowserError, BrowserLink, pairing_key  # noqa: E402
from route_manager.playback import Playback  # noqa: E402

NODE = shutil.which("node")
CODE = "FLX1-" + "b4" * 32


def signed(state: str, lease: str = "-", report: str = "-") -> bytes:
    """Produce one report from a synthetic paired profile."""
    message = (
        f"v2|{int(time.time())}|{secrets.token_hex(16)}|chromium|{state}|{lease}|{report}".encode()
    )
    return message + b"." + hmac.digest(pairing_key(CODE), message, "sha256").hex().encode()


class PlayerTests(TestCase):
    def test_outcomes_are_measured_and_not_inferred(self) -> None:
        self.assertEqual(Playback().verdict(2160), "Не измерено")
        self.assertEqual(Playback(height=2160).verdict(2160), "Не измерено")
        report = Playback.parse("1080:1920:415:1:1270:2:700:7:4512:request:720,1080,2160")
        self.assertEqual(report.verdict(0), "Авто")
        self.assertEqual(report.verdict(1080), "Цель достигнута")
        self.assertEqual(report.verdict(2160), "Качество снизилось")
        self.assertEqual(report.formats, (2160, 1080, 720))
        self.assertIn("1920 × 1080", report.summary(2160)[0])
        self.assertIn("7 из 4512", report.summary(2160)[2])
        self.assertNotIn("Цель достигнута", report.summary(2160)[0])
        limited = Playback.parse("1080:1920:-:0:0:0:-:-:-:limited:1080,720")
        self.assertEqual(limited.verdict(2160), "Формат недоступен")
        self.assertEqual(
            Playback(width=1080, height=2160, action="readonly").verdict(2160), "Качество снизилось"
        )

    def test_bad_measurements_are_not_silently_treated_as_success(self) -> None:
        for report in (
            "https://example.org/",
            "1080:1920:-:0:0:0:-:9:1:request:720",
            "720:1280:-:0:0:0:-:-:-:limited:700",
            "720:1280:-:0:0:0:-:-:-:readonly:720,720",
            "720:1280:-:0:0:0:-:-:-:sensitive:-",
            "720:1280:-:0:0:0:-:0:-:auto:-",
        ):
            with self.assertRaises(ValueError):
                Playback.parse(report)

    def test_live_quality_and_shutdown_acknowledgement_are_session_scoped(self) -> None:
        link = BrowserLink(CODE)
        first = link.exchange(signed("ready"))
        assert first
        lease = first.split(b"|")[2].decode()
        link.activate(19051)
        link.set_quality(2160)
        report = "1080:1920:-:0:0:0:-:-:-:limited:1080,720"
        reply = link.exchange(signed("active", lease, "1:" + report))
        assert reply
        self.assertIn(b"|19051|2160|1|0.", reply)
        self.assertEqual(link.status().playback.verdict(2160), "Формат недоступен")
        link.set_quality(720)
        stale = link.exchange(signed("active", lease, "1:" + report))
        assert stale
        self.assertIn(b"|19051|720|2|0.", stale)
        self.assertEqual(link.status().playback, Playback())
        self.assertIsNotNone(link.exchange(signed("active", lease, "2:bad")))
        self.assertEqual(link.status().state, "active")
        self.assertIsNone(link.exchange(signed("released", lease)))
        result: list[bool] = []
        thread = threading.Thread(target=lambda: result.append(link.revoke()))
        thread.start()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline:
            response = link.exchange(signed("active", lease))
            if response and b"|0|720|2|1." in response:
                break
            time.sleep(0.02)
        self.assertIsNone(link.exchange(signed("released", "f" * 32)))
        self.assertTrue(thread.is_alive())
        self.assertIsNotNone(link.exchange(signed("released", lease)))
        thread.join(2)
        self.assertEqual(result, [True])
        self.assertEqual(link.status().state, "closed")

    def test_only_direct_player_windows_can_guide_the_primary_route(self) -> None:
        link = BrowserLink(CODE, player_only=True)
        first = link.exchange(signed("ready"))
        assert first
        lease = first.split(b"|")[2].decode()
        report = "0:720:1280:-:0:0:0:-:0:40:auto:-:s12345678"
        with patch("route_manager.browser_bridge.windows_direct", side_effect=[False, True]):
            for stream in ("", "s12345678"):
                self.assertIsNotNone(link.exchange(signed("watch", lease, report)))
                self.assertEqual(link.status().playback.height, 720)
                self.assertEqual(link.status().playback.stream, stream)
        route = BrowserLink(CODE)
        opening = route.exchange(signed("ready"))
        assert opening
        route.activate(19051)
        route.exchange(signed("active", opening.split(b"|")[2].decode(), report))
        self.assertEqual(route.status().playback.stream, "")
        self.assertEqual(route.status().playback.height, 720)

    def test_shutdown_during_proxy_installation_waits_for_release(self) -> None:
        link = BrowserLink(CODE)
        link.exchange(signed("ready"))
        link.activate(19051)
        offer = link.exchange(signed("ready"))
        assert offer
        self.assertIn(b"|19051|", offer)
        lease = offer.split(b"|")[2].decode()
        self.assertEqual(link.status().state, "ready")
        result: list[bool] = []
        thread = threading.Thread(target=lambda: result.append(link.revoke()))
        thread.start()
        deadline = time.monotonic() + 2
        while time.monotonic() < deadline and link.status().state == "ready":
            link.exchange(signed("ready"))
            time.sleep(0.01)
        self.assertTrue(thread.is_alive())
        self.assertIsNotNone(link.exchange(signed("released", lease)))
        thread.join(2)
        self.assertEqual(result, [True])

    def test_changed_windows_proxy_requests_release_and_preserves_reason(self) -> None:
        link = BrowserLink(CODE)
        with patch("route_manager.browser_bridge.windows_direct", side_effect=[True, True, False]):
            link.exchange(signed("system"))
            link.activate(19051)
            offer = link.exchange(signed("system"))
            assert offer
            lease = offer.split(b"|")[2].decode()
            revoke = link.exchange(signed("active", lease))
            assert revoke
            self.assertIn(b"|0|0|0|1.", revoke)
            self.assertIsNotNone(link.exchange(signed("released", lease)))
            with self.assertRaisesRegex(BrowserError, "Прокси"):
                link.status()
            self.assertTrue(link.revoke())

    @skipUnless(NODE, "Node.js required to run the real content script")
    def test_content_script_handles_seeking_waiting_and_user_override(self) -> None:
        assert NODE
        result = subprocess.run(
            [NODE, str(ROOT / "tests/player.cjs")], capture_output=True, text=True, timeout=8
        )
        self.assertEqual(result.returncode, 0, result.stderr)
