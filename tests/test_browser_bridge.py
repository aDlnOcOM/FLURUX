"""Browser integration without installing a browser, changing the PC's proxy or calling YouTube."""

import hmac
import http.client
import json
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import nullcontext
from pathlib import Path
from unittest import TestCase, skipUnless
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.browser_bridge import (  # noqa: E402
    HOST,
    PATH,
    BrowserError,
    BrowserLink,
    BrowserStatus,
    listen,
    pairing_key,
)
from route_manager.browser_extension import (  # noqa: E402
    FILES,
    export_extension,
    launch_browser,
    local_browser,
)
from route_manager.config import Settings  # noqa: E402
from route_manager.playback import Playback  # noqa: E402
from route_manager.youtube_backup import BackupRun  # noqa: E402

CODE = "FLX1-" + "a4" * 32
NODE = shutil.which("node")


def packet(state: str, lease: str = "-", age: int = 0) -> bytes:
    """Sign a minimal test report with no URL or tunnel data."""
    message = (
        f"v1|{int(time.time()) - age}|{secrets.token_hex(16)}|chromium|{state}|{lease}|0".encode()
    )
    return message + b"." + hmac.digest(pairing_key(CODE), message, "sha256").hex().encode()


class BrowserTests(TestCase):
    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.link = BrowserLink(CODE)

    def test_reject_unpaired_unexpected_or_stale_reports(self) -> None:
        for code in ("", "FLX1-", "FLX1-" + "a" * 63, "https://example.org/"):
            with self.assertRaises(BrowserError):
                BrowserLink(code)
        original = packet("ready")
        for value in (
            original[:-1],
            b"",
            b"a" * 257,
            packet("ready", age=20),
            packet("active"),
            packet("ready", "0" * 32),
            packet("load"),
            packet("ready", age=-50),
        ):
            self.assertIsNone(self.link.exchange(value))
        other = BrowserLink("FLX1-" + "aa" * 32)
        self.assertIsNone(other.exchange(original))
        self.assertEqual(self.link.status().state, "waiting")
        reply = self.link.exchange(original)
        assert reply
        self.assertNotIn(CODE.encode(), reply)
        self.assertEqual(reply.split(b".")[0].split(b"|")[-1], b"0")
        self.assertIsNone(self.link.exchange(original))
        self.link.activate(19051)
        lease = reply.split(b"|")[2].decode()
        self.assertIsNotNone(self.link.exchange(packet("active", lease)))
        self.assertEqual(self.link.status().state, "active")
        self.link.exchange(packet("closed", lease))
        self.assertEqual(self.link.status().state, "closed")
        with self.assertRaises(BrowserError):
            self.link.activate(19051)

    def test_legacy_revoke_requires_a_terminal_status_after_port_delivery(self) -> None:
        """A legacy browser cannot acknowledge an explicit revoke while still active."""
        for state in ("offered", "active", "closed"):
            with self.subTest(state=state):
                link = BrowserLink(CODE)
                link.exchange(packet("ready"))
                link.activate(19051)
                reply = link.exchange(packet("ready"))
                assert reply
                self.assertIn(b"|19051.", reply)
                lease = reply.split(b"|")[2].decode()
                if state != "offered":
                    link.exchange(packet("active", lease))
                if state == "closed":
                    link.exchange(packet("closed", lease))
                self.assertEqual(link.revoke(), state == "closed")
                self.assertEqual(link.revoke(), state == "closed")

    def test_revoke_before_port_delivery_needs_no_ack(self) -> None:
        """Do not warn when the extension never received a rule."""
        self.link.exchange(packet("ready"))
        self.link.activate(19051)
        self.assertTrue(self.link.revoke())
        reply = self.link.exchange(packet("ready"))
        assert reply
        self.assertNotIn(b"|19051.", reply)

    def test_windows_proxy_change_revokes_chromium_without_publishing_a_new_port(self) -> None:
        with patch("route_manager.browser_bridge.windows_direct", side_effect=[True, False]):
            reply = self.link.exchange(packet("system"))
            assert reply
            self.link.activate(19051)
            lease = reply.split(b"|")[2].decode()
            revoked = self.link.exchange(packet("active", lease))
            assert revoked
            self.assertNotIn(b"19051", revoked)
            with self.assertRaisesRegex(BrowserError, "Прокси"):
                self.link.status()

    def test_localhost_only_rejects_cross_origin_and_busy_listener(self) -> None:
        with listen(self.link, 0) as port:
            with self.assertRaises(BrowserError), listen(self.link, port):
                self.fail("Cannot share a port")
            for headers, expected in (
                ({"Origin": "https://example.org", "X-Flurux": "1"}, 403),
                ({"Host": "other.example", "X-Flurux": "1"}, 403),
                ({}, 403),
                ({"Origin": "chrome-extension://" + "a" * 32, "X-Flurux": "1"}, 200),
                ({"Origin": "moz-extension://aacdef-0123", "X-Flurux": "1"}, 200),
            ):
                client = http.client.HTTPConnection(HOST, port, timeout=2)
                try:
                    client.request("POST", PATH, packet("ready"), headers=headers)
                    result = client.getresponse()
                    self.assertEqual(result.status, expected)
                    self.assertIsNone(result.getheader("Access-Control-Allow-Origin"))
                    result.read()
                finally:
                    client.close()
        with self.assertRaises(OSError):
            socket.create_connection((HOST, port), timeout=1)

    def test_ambiguous_headers_and_truncated_bodies_never_reach_pairing(self) -> None:
        with listen(self.link, 0) as port, patch.object(self.link, "exchange") as exchange:
            for extra, content in (
                ("Content-Length: 3\r\n", b""),
                ("Transfer-Encoding: chunked\r\n", b""),
                ("Host: other.example\r\n", b"abc"),
                ("Origin: moz-extension://abc\r\nOrigin: https://example.org\r\n", b"abc"),
                ("X-Flurux: 1\r\n", b"abc"),
                ("", b"ab"),
            ):
                with (
                    self.subTest(header=extra),
                    socket.create_connection((HOST, port), timeout=2) as client,
                ):
                    request = (
                        f"POST {PATH} HTTP/1.0\r\nHost: {HOST}:{port}\r\nX-Flurux: 1\r\n"
                        f"Content-Length: 3\r\n{extra}\r\n"
                    )
                    client.sendall(request.encode("ascii") + content)
                    client.shutdown(socket.SHUT_WR)
                    with http.client.HTTPResponse(client) as response:
                        response.begin()
                        self.assertEqual(response.status, 403)
            exchange.assert_not_called()

    def test_confirmation_timeout_cannot_start_a_route(self) -> None:
        with patch("route_manager.browser_bridge.monotonic", return_value=time.monotonic() + 55):
            with self.assertRaises(BrowserError):
                self.link.status()
        with (
            patch("route_manager.youtube_backup.edge_path") as edge,
            patch.object(BackupRun, "_connect") as tunnel,
        ):
            for opening in ("profile", "broken"):
                run = BackupRun(self.data, Settings(youtube_backup="auto", youtube_opening=opening))
                run._run()
                self.assertEqual(run.windows, 0)
                self.assertFalse(run.messages.empty())
            edge.assert_not_called()
            tunnel.assert_not_called()

    def test_local_check_never_opens_tor_and_unsupported_profile_has_no_fallback(self) -> None:
        for state, expected in (("ready", "подтверждена"), ("unsupported", "разрешения")):
            link = BrowserLink(CODE)
            link.exchange(packet(state))
            with (
                patch("route_manager.youtube_backup.BrowserLink", return_value=link),
                patch("route_manager.youtube_backup.listen", return_value=nullcontext()),
                patch("route_manager.youtube_backup.edge_path") as edge,
                patch.object(BackupRun, "_connect") as tunnel,
                patch("route_manager.youtube_backup.http_sample") as http,
            ):
                cfg = Settings(youtube_opening="profile", youtube_pair=CODE, youtube_backup="auto")
                run = BackupRun(self.data, cfg, check_only=state == "ready")
                run._run()
                run.messages.get_nowait()
                self.assertIn(expected, run.messages.get_nowait())
                edge.assert_not_called()
                tunnel.assert_not_called()
                http.assert_not_called()

    def test_regular_browser_borrows_tunnel_only_until_tabs_close(self) -> None:
        import threading

        from route_manager.youtube_backup import Borrowed

        owner = Borrowed(object(), 19051, threading.Event())
        ready = self.link.exchange(packet("ready"))
        assert ready
        lease = ready.split(b"|")[2].decode()
        with (
            patch("route_manager.youtube_backup.BrowserLink", return_value=self.link),
            patch("route_manager.youtube_backup.listen", return_value=nullcontext()),
            patch("route_manager.youtube_backup.edge_path") as edge,
            patch(
                "route_manager.youtube_backup.http_sample", return_value=(200, 50, None, "HTTP/2")
            ) as http,
        ):
            cfg = Settings(youtube_opening="profile", youtube_pair=CODE, youtube_backup="confirm")
            run = BackupRun(self.data, cfg, borrowed=owner)
            run.thread.start()
            try:
                deadline = time.monotonic() + 3
                while time.monotonic() < deadline:
                    reply = self.link.exchange(packet("ready"))
                    if reply and b"|19051." in reply:
                        break
                    time.sleep(0.025)
                self.assertEqual(run.windows, 0)
                self.link.exchange(packet("active", lease))
                while not run.windows and time.monotonic() < deadline:
                    time.sleep(0.025)
                self.assertEqual(run.windows, 1)
                self.link.exchange(packet("closed", lease))
                run.thread.join(3)
                self.assertFalse(run.thread.is_alive())
                self.assertFalse(owner.stopped.is_set())
                self.assertEqual(run.windows, 0)
                edge.assert_not_called()
                http.assert_called_once()
                self.assertEqual(http.call_args.args[1], 19051)
            finally:
                run.stop.set()
                run.thread.join(3)

    def test_player_only_accepts_v2_without_opening_a_route(self) -> None:
        old = BrowserLink(CODE, player_only=True)
        self.assertIsNotNone(old.exchange(packet("ready")))
        with self.assertRaisesRegex(BrowserError, "обновите"):
            old.status()
        run = BackupRun(
            self.data, Settings(youtube_pair=CODE, youtube_quality="720"), player_only=True
        )
        sample = Playback(height=720, width=1280)
        with (
            patch("route_manager.youtube_backup.listen", return_value=nullcontext()),
            patch("route_manager.youtube_backup.BrowserLink") as bridge,
            patch.object(run, "_connect") as connect,
            patch("route_manager.youtube_backup.http_sample") as http,
            patch("route_manager.youtube_backup.edge_path") as edge,
        ):
            bridge.return_value.status.return_value = BrowserStatus(
                "chromium", "watch", 720, time.monotonic(), sample
            )
            run.thread.start()
            try:
                until = time.monotonic() + 3
                while run.playback != sample and time.monotonic() < until:
                    time.sleep(0.02)
                self.assertEqual(run.playback, sample)
                bridge.assert_called_once_with(CODE, player_only=True)
                bridge.return_value.set_quality.assert_called_with(
                    720, adaptive=False, maximum=False
                )
            finally:
                run.stop.set()
                run.thread.join(3)
            self.assertFalse(run.thread.is_alive())
            bridge.return_value.activate.assert_not_called()
            connect.assert_not_called()
            edge.assert_not_called()
            http.assert_not_called()

    def test_packages_have_minimal_hosts_and_no_credentials(self) -> None:
        for firefox in (True, False):
            folder = export_extension(self.data, firefox=firefox)
            manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
            self.assertEqual(set(manifest["permissions"]), {"alarms", "storage", "proxy"})
            self.assertNotIn("<all_urls>", manifest["host_permissions"])
            self.assertNotIn("https://*.googleapis.com/*", manifest["host_permissions"])
            self.assertEqual("scripts" in manifest["background"], firefox)
            self.assertEqual(manifest["incognito"], "not_allowed")
            for name in FILES:
                self.assertNotIn(CODE, (folder / name).read_text(encoding="utf-8"))

    def test_custom_exe_is_only_launched_explicitly_without_any_arguments(self) -> None:
        with patch("route_manager.browser_extension.subprocess.Popen") as popen:
            for path in ("file.exe", r"\\server\app.exe", "C:/app.exe --proxy", "C:/app.bat"):
                with self.assertRaises(ValueError):
                    local_browser(path)
            with self.assertRaises(OSError):
                local_browser(str(self.data / "missing.exe"))
            popen.assert_not_called()
            exe = self.data / "Мой браузер.exe"
            exe.write_bytes(b"fixture")
            launch_browser(str(exe))
            self.assertEqual(popen.call_args.args[0], [str(exe.resolve())])

    @skipUnless(NODE, "Node.js required to exercise the real extension worker")
    def test_extension_worker_and_proxy_lifecycle_over_real_loopback(self) -> None:
        assert NODE
        for firefox in (False, True):
            folder = export_extension(self.data, firefox=firefox)
            for job in ("closed", "conflict", "offline", "watch"):
                link = BrowserLink(CODE, player_only=job == "watch")
                with self.subTest(firefox=firefox, job=job), listen(link, 0) as port:
                    cmd = [
                        NODE,
                        str(ROOT / "tests/browser_profile.cjs"),
                        str(folder),
                        f"http://{HOST}:{port}{PATH}",
                        job,
                    ]
                    with subprocess.Popen(
                        cmd,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        text=True,
                        encoding="utf-8",
                    ) as process:
                        try:
                            until = time.monotonic() + 5
                            while process.poll() is None and time.monotonic() < until:
                                if job != "watch" and link.status().state == "ready":
                                    link.activate(19051)
                                    break
                                time.sleep(0.01)
                            output, _ = process.communicate(timeout=8)
                        finally:
                            if process.poll() is None:
                                process.kill()
                    self.assertEqual(process.returncode, 0, output)
                    if job == "conflict":
                        with self.assertRaises(BrowserError):
                            link.status()
                    elif job == "watch":
                        self.assertEqual(link.status().state, "watch")
                        self.assertEqual(link.status().height, 1080)
                        with self.assertRaises(BrowserError):
                            link.activate(19051)
                    elif job == "closed":
                        self.assertEqual(link.status().state, "closed")
                    else:
                        self.assertEqual(link.status().height, 1080)
                        self.assertEqual(link.status().state, "active")
