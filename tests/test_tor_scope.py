"""Exercise the TOR policy, UAC handoff and guarded Windows adapter without changing routes."""

import ctypes as ct
import json
import os
import secrets
import socket
import sys
import tempfile
from contextlib import nullcontext
from dataclasses import replace
from pathlib import Path
from queue import SimpleQueue
from unittest import TestCase
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import tor_tun as tun  # noqa: E402
from route_manager.config import Settings, TorConfig, torrc  # noqa: E402
from route_manager.simple_mode import SimpleOptions  # noqa: E402
from route_manager.tor_scope import RU_DOMAINS, Targets, TorScope, ru_networks, tun_config  # noqa: E402
from route_manager.tor_video import TorVideo  # noqa: E402

TOR = [r"C:\Tor\tor.exe"]


class PolicyTests(TestCase):
    """Exercise policies with both families and all three independent target types."""

    def test_default_never_intercepts(self) -> None:
        scope = TorScope.read(Settings().tor_scope)
        self.assertEqual(scope.mode, "local")
        with self.assertRaises(ValueError):
            tun_config(scope, 9050, TOR)
        for p in (0, 1023, 65536, True):
            with self.assertRaises(ValueError):
                tun_config(TorScope("device"), p, TOR)

    def test_device(self) -> None:
        policy = TorScope("device", exclude=Targets("edge.exe", "example.org"))
        config = tun_config(policy, 9050, TOR)
        self.assertNotIn("example.org", json.dumps(config))
        self.assertIn('"strict_route": true', json.dumps(config))
        self.assertEqual(config["dns"]["servers"][0]["detour"], "tor")
        self.assertEqual(config["route"]["final"], "tor")
        rules = config["route"]["rules"]
        self.assertEqual(rules[0], {"port": 53, "action": "hijack-dns"})
        self.assertEqual(rules[1]["process_path"], TOR)
        self.assertEqual(rules[-1], {"action": "reject", "network": ["udp", "icmp"]})
        self.assertEqual(len(rules), 3)
        self.assertEqual(config["outbounds"][0]["server"], "127.0.0.1")
        self.assertEqual(config["outbounds"][0]["network"], "tcp")

    def test_include_or_reject(self) -> None:
        draft = Targets(
            "firefox.exe\nC:\\Мои программы\\Chat.exe", "*.Пример.рф\n203.0.113.1\n2001:db8::/32"
        )
        scope = TorScope("include", draft, Targets("other.exe", "example.net"))
        self.assertEqual(TorScope.read(scope.encode()), scope)
        config = tun_config(scope, 9050, TOR)
        self.assertEqual(config["route"]["final"], "direct")
        rules = config["route"]["rules"][3:]
        self.assertEqual(len(rules), 6)
        for idx in range(0, 6, 2):
            self.assertEqual(rules[idx]["network"], "tcp")
            self.assertEqual(rules[idx]["outbound"], "tor")
            self.assertEqual(rules[idx + 1]["action"], "reject")
        name, path = rules[0]["process_path_regex"]
        self.assertRegex(r"C:\Apps\FIREFOX.EXE", name)
        self.assertNotRegex(r"C:\Apps\myfirefox.exe", name)
        self.assertRegex(r"c:\мои программы\chat.exe", path)
        self.assertNotRegex(r"c:\мои программы\chatXexe", path)
        self.assertEqual(rules[2]["domain_suffix"], ["xn--e1afmkfd.xn--p1ai"])
        self.assertEqual(rules[4]["ip_cidr"], ["203.0.113.1/32", "2001:db8::/32"])
        self.assertNotIn("example.net", json.dumps(config))

    def test_ru_lists_independent(self) -> None:
        policy = TorScope("exclude", exclude=Targets("steam.exe", "private.example"))
        self.assertTrue({"ru", "xn--p1ai", "vk.com", "yandex.net"}.issubset(RU_DOMAINS))
        nets = ru_networks()
        self.assertTrue(any(":" in net for net in nets))
        self.assertTrue(any("." in net for net in nets))
        for domains, ips in ((True, True), (False, True), (True, False), (False, False)):
            scope = replace(policy, ru_domains=domains, ru_ips=ips)
            config = tun_config(scope, 19050, TOR)
            self.assertEqual(config["route"]["final"], "tor")
            rules = config["route"]["rules"][3:-1]
            self.assertEqual(any("ru" in r.get("domain_suffix", []) for r in rules), domains)
            self.assertEqual(any(nets[0] in r.get("ip_cidr", []) for r in rules), ips)
            self.assertTrue(all(r["outbound"] == "direct" for r in rules))
            self.assertRegex("STEAM.EXE", rules[0]["process_path_regex"][0])

    def test_validation(self) -> None:
        for bad in (
            "{}",
            "null",
            "[]",
            '{"mode":"device"}',
            "{",
            '{"mode":[],"include":{},"exclude":{}}',
        ):
            with self.assertRaises(ValueError):
                TorScope.read(bad)
        for invalid in (
            "https://site.example/",
            "123.456.789.0",
            "0.0.0.0/0",
            "::/0",
            " bad/path",
            "192.168.2.2/24",
            "a" * 48001,
        ):
            with self.assertRaises(ValueError):
                TorScope("include", Targets("", invalid)).validate()
        for exe in (
            "*.exe",
            "file.cmd",
            r"\\remote\bin\bad.exe",
            r"..\test.exe",
            "attempt.exe --port",
        ):
            with self.assertRaises(ValueError):
                TorScope("include", Targets(exe)).validate()
        with self.assertRaises(ValueError):
            TorScope("include").validate()

    def test_simple_conflux_and_scope(self) -> None:
        scope = TorScope("device")
        base = TorVideo("video", "auto", "latency", True)
        for enable in (False, True):
            video = base.with_paths(enable)
            saved = Settings(tor_video=video.encode(), tor_scope=scope.encode())
            prefs = SimpleOptions().template(saved, "", "tor.exe")
            self.assertEqual(prefs.mode, "tor")
            self.assertEqual(TorScope.read(prefs.tor_scope), scope)
            cfg = TorConfig(
                Path("tor.exe"), None, "direct", (), 9050, video=TorVideo.read(prefs.tor_video)
            )
            self.assertIn(f"ConfluxEnabled {int(enable)}\n", torrc(cfg))
            self.assertTrue(cfg.video.adaptive)
            self.assertIn("ConfluxClientUX latency", torrc(cfg))


class AdapterTests(TestCase):
    """Use local Windows IPC only. No UAC or external connection is needed."""

    def test_no_ready_before_adapter(self) -> None:
        """A 100% Tor bootstrap and a verified exit cannot mask TUN startup failure."""
        from route_manager import runtime

        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            events: SimpleQueue[runtime.Update] = SimpleQueue()
            client = runtime.Session(root, root / "run.pyw", events)
            client.scope = TorScope("device")
            client.exits = Mock(current=None, region="", select=Mock(return_value="Exit OK"))
            tor = TorConfig(root / "tor.exe", None, "direct", (), 0)
            process = Mock(pid=421, poll=Mock(return_value=None))
            with (
                patch.object(runtime, "private_directory", return_value=root),
                patch.object(runtime, "private_session", return_value=nullcontext(root)),
                patch.object(runtime, "managed_process", return_value=nullcontext(process)),
                patch.object(runtime.LogTail, "read", return_value=["Bootstrapped 100% (done)"]),
                patch.object(runtime, "adapter", side_effect=OSError("TUN refused")) as activate,
                self.assertRaisesRegex(OSError, "TUN refused"),
            ):
                client._tor(tor, False)
            activate.assert_called_once()
            self.assertFalse(any(events.get().ready for _ in range(events.qsize())))

    def test_owner_and_pipe(self) -> None:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            self.assertEqual(tun._owner(listener.getsockname()[1]), os.getpid())
        token = secrets.token_hex(16)
        server = tun._serve(token)
        self.addCleanup(tun.close_handle, server)
        with self.assertRaises(OSError):
            tun._serve(token)
        client = tun.KERNEL.CreateFileW(tun._PIPE + token, 0xC0000000, 0, None, 3, 0x100000, None)
        self.assertNotEqual(client, ct.c_void_p(-1).value)
        try:
            tun._peer(server, os.getpid(), client=True)
            tun._peer(client, os.getpid(), client=False)
            with self.assertRaises(OSError):
                tun._peer(client, os.getpid() + 1, client=False)
            self.assertIsNone(tun._receive(server))
            tun._send(server, b"x" * 48000)
            self.assertEqual(tun._receive(client), b"x" * 48000)
            tun._send(client, b"ready")
            self.assertEqual(tun._receive(server), b"ready")
        finally:
            tun.close_handle(client)
        with self.assertRaises(OSError):
            tun._receive(server)

    def test_untrusted_tokens(self) -> None:
        for item in ("", "a", "1-/path", "123-ffffff"):
            self.assertEqual(tun.run_helper(item), 5)

    def test_exit_before_ready(self) -> None:
        with (
            patch.object(tun, "wait_handle", return_value=True),
            patch.object(tun, "process_exit_code", return_value=1067),
        ):
            with self.assertRaisesRegex(OSError, "остановлен"):
                tun.check_adapter(1)

    def test_cancel_before_elevation(self) -> None:
        with (
            patch.object(tun, "preflight", return_value=Path("ignored")),
            patch.object(tun, "elevated_process") as start,
        ):
            with (
                self.assertRaises(InterruptedError),
                tun.adapter(Path("unused"), TorScope("device"), 32, 9050, "", lambda: True),
            ):
                self.fail("cancelled adapter")
            start.assert_not_called()
