"""Exercise real loopback sockets and simulated Windows DNS changes, without elevation."""

import ctypes as ct
import io
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from collections.abc import Callable, Iterator
from contextlib import AbstractContextManager, contextmanager
from pathlib import Path
from queue import SimpleQueue
from unittest.mock import Mock, patch
from uuid import UUID, uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager import dns_session as dns  # noqa: E402
from route_manager import dns_windows as win  # noqa: E402
from route_manager.dns_catalog import Resolver  # noqa: E402
from route_manager.dns_probe import dns_sample  # noqa: E402


class SessionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.file = self.data / dns.JOURNAL
        self.adapter = win.Adapter(uuid4(), "Test LAN")
        self.other = win.Adapter(uuid4(), "Test Wi-Fi")
        self.network: dict[UUID, win.Servers] = {
            self.adapter.guid: (),
            self.other.guid: ("192.0.2.4",),
        }
        self.events: list[str] = []
        self.stop = threading.Event()
        self.child = Mock()
        self.child.poll.return_value = None

        @contextmanager
        def watchdog() -> Iterator[Mock]:
            yield self.child

        self.enterContext(patch.object(dns, "_directory", return_value=self.data))
        self.enterContext(patch.object(dns, "_watchdog", watchdog))
        self.enterContext(patch.object(dns, "_system_check", lambda name, queue: queue.put(True)))
        self.read = self.enterContext(
            patch.object(dns, "read_servers", side_effect=self.network.__getitem__)
        )
        self.write = self.enterContext(
            patch.object(dns, "write_servers", side_effect=self.network.__setitem__)
        )
        self.probe = self.enterContext(patch.object(dns, "dns_sample"))
        self.verify = self.enterContext(patch.object(dns, "verify_listeners"))
        self.adapters = self.enterContext(
            patch.object(dns, "adapters", return_value=[self.adapter, self.other])
        )

    def session(self) -> AbstractContextManager[Callable[[], None]]:
        """Build a session using the fake network only."""
        return dns.adapter_session(
            self.adapter, 1234, self.stop, self.events.append, dns.challenge_name()
        )

    def test_automatic_and_ordered_static_round_trip(self) -> None:
        for previous in ((), ("192.0.2.2", "192.0.2.1")):
            self.network[self.adapter.guid] = previous
            with self.session() as check:
                self.assertTrue(self.file.is_file())
                self.assertEqual(self.network[self.adapter.guid], win.LOOPBACK)
                self.assertEqual(self.network[self.other.guid], ("192.0.2.4",))
                check()
                with self.assertRaisesRegex(ValueError, "Другой сеанс"):
                    dns.recover_dns()
            self.assertFalse(self.file.exists())
            self.assertEqual(self.network[self.adapter.guid], previous)
        self.assertEqual([c.kwargs["tcp"] for c in self.probe.call_args_list], [False, True] * 2)

    def test_stop_listener_loss_and_disconnected_adapter_are_safe(self) -> None:
        for failure in ("stop", "port", "tcp", "disconnected"):
            with self.subTest(failure=failure):
                self.stop.clear()
                self.verify.side_effect = None
                self.probe.side_effect = None
                if failure == "stop":
                    self.stop.set()
                elif failure == "port":
                    self.verify.side_effect = ValueError("Wrong PID")
                elif failure == "tcp":
                    self.probe.side_effect = [1.0, TimeoutError()]
                else:
                    self.adapters.return_value = [self.other]
                with self.assertRaises(ValueError), self.session():
                    self.fail()
                self.write.assert_not_called()
                self.assertFalse(self.file.exists())

    def test_conflicting_changes_before_during_and_after(self) -> None:
        self.read.side_effect = [(), win.LOOPBACK]
        with self.assertRaisesRegex(ValueError, "до подключения"), self.session():
            self.fail()
        self.write.assert_not_called()
        self.read.side_effect = self.network.__getitem__
        with self.assertRaisesRegex(ValueError, "изменился"), self.session() as check:
            self.network[self.adapter.guid] = ("192.0.2.7",)
            check()
        self.assertEqual(self.network[self.adapter.guid], ("192.0.2.7",))
        self.assertFalse(self.file.exists())
        self.assertEqual(self.write.call_count, 1)
        self.network[self.adapter.guid] = win.LOOPBACK
        with self.assertRaisesRegex(ValueError, "уже есть"), self.session():
            self.fail()
        self.assertEqual(self.write.call_count, 1)

    def test_watchdog_exit_restores_before_session_ends(self) -> None:
        with self.assertRaisesRegex(ValueError, "Помощник"), self.session() as check:
            self.child.poll.return_value = 1
            check()
        self.assertEqual(self.network[self.adapter.guid], ())
        self.assertFalse(self.file.exists())

    def test_lost_adapter_before_first_write_releases_journal(self) -> None:
        """Do not leave a recovery request when the confirmation read fails."""
        self.read.side_effect = [(), ct.WinError(5)]
        with self.assertRaises(PermissionError), self.session():
            self.fail("No adapter")
        self.write.assert_not_called()
        self.assertFalse(self.file.exists())

    def test_busy_adapter_rechecked_under_lock_before_retry(self) -> None:
        """Re-read adapter state before retrying the previous DNS server list."""
        previous = ("192.0.2.2", "192.0.2.3")
        self.network[self.adapter.guid] = previous
        for code in (32, 33, 170, 1237):
            with self.subTest(code=code), patch.object(dns, "sleep") as pause:
                with self.session():
                    self.write.reset_mock()

                    def busy(guid: UUID, servers: win.Servers) -> None:
                        self.write.side_effect = self.network.__setitem__
                        raise ct.WinError(code)

                    self.write.side_effect = busy
                pause.assert_called_once()
                self.assertEqual(self.network[self.adapter.guid], previous)
                self.assertEqual(self.write.call_count, 2)
                self.assertFalse(self.file.exists())

    def test_watchdog_retry_respects_external_change_or_completed_write(self) -> None:
        """Keep a new external choice even when the first write reports a busy device."""
        guid = self.adapter.guid
        for final in ((), ("192.0.2.5",)):
            with self.subTest(final=final), patch.object(dns, "sleep") as pause:
                dns._save(self.file, guid, ())
                self.network[guid] = win.LOOPBACK
                self.write.reset_mock()

                def partial(target: UUID, servers: win.Servers) -> None:
                    self.network[target] = final
                    raise ct.WinError(170)

                self.write.side_effect = partial
                dns.watch_dns(io.BytesIO(), io.BytesIO())
                pause.assert_called_once()
                self.write.assert_called_once_with(guid, ())
                self.assertEqual(self.network[guid], final)
                self.assertFalse(self.file.exists())

    def test_retries_are_bounded_and_permission_denial_is_final(self) -> None:
        """Preserve the backup for later recovery on permanent failure."""
        dns._save(self.file, self.adapter.guid, ())
        self.network[self.adapter.guid] = win.LOOPBACK
        original = self.file.read_bytes()
        for code, calls in ((5, 1), (170, 3)):
            with self.subTest(code=code), patch.object(dns, "sleep") as pause:
                self.write.reset_mock()
                self.write.side_effect = ct.WinError(code)
                with self.assertRaisesRegex(ValueError, "Вернуть DNS"):
                    dns.recover_dns()
                self.assertEqual(self.write.call_count, calls)
                self.assertEqual(pause.call_count, calls - 1)
                self.assertEqual(self.file.read_bytes(), original)

    def test_failure_immediately_after_windows_write(self) -> None:
        def failing_write(guid: UUID, servers: win.Servers) -> None:
            self.assertTrue(self.file.exists())
            self.network[guid] = servers
            if servers == win.LOOPBACK:
                raise OSError("partial write")

        self.write.side_effect = failing_write
        with self.assertRaisesRegex(OSError, "partial write"), self.session():
            self.fail()
        self.assertEqual(self.network[self.adapter.guid], ())
        self.assertFalse(self.file.exists())

    def test_rollback_retry_does_not_overwrite_journal(self) -> None:
        with self.assertRaisesRegex(ValueError, "Вернуть DNS"), self.session():
            self.write.side_effect = OSError("lost adapter")
        self.assertTrue(self.file.exists())
        self.write.side_effect = self.network.__setitem__
        with self.assertRaisesRegex(ValueError, "незавершённый"):
            dns._save(self.file, self.other.guid, ())
        dns.recover_dns()
        self.assertEqual(self.network[self.adapter.guid], ())
        self.assertFalse(self.file.exists())

    def test_pipe_loss_and_clean_exit(self) -> None:
        dns._save(self.file, self.adapter.guid, ("192.0.2.3",))
        self.network[self.adapter.guid] = win.LOOPBACK
        ready = io.BytesIO()
        dns.watch_dns(io.BytesIO(b"0"), ready)
        self.assertEqual(ready.getvalue(), b"1")
        self.write.assert_not_called()
        dns.watch_dns(io.BytesIO(), ready)
        self.assertEqual(self.network[self.adapter.guid], ("192.0.2.3",))
        self.assertFalse(self.file.exists())

    def test_corrupt_journal_preserved(self) -> None:
        """Reject impossible records before reading or modifying the adapter."""
        guid = str(self.adapter.guid)
        for record in (
            {"version": 1, "guid": "bad", "ipv4": []},
            {"version": True, "guid": guid, "ipv4": []},
            {"version": 1, "guid": str(UUID(int=0)), "ipv4": []},
            {"version": 1, "guid": guid, "ipv4": ["192.0.2.1", "127.0.0.1"]},
        ):
            with self.subTest(record=record):
                original = json.dumps(record)
                self.file.write_text(original, encoding="ascii")
                with self.assertRaisesRegex(ValueError, "Повреждена"):
                    dns.recover_dns()
                self.read.assert_not_called()
                self.write.assert_not_called()
                self.assertEqual(self.file.read_text(encoding="ascii"), original)


class DnsSocketTests(unittest.TestCase):
    def test_pythonw_detects_abrupt_parent_exit_over_pipe(self) -> None:
        """Use a real console-free subprocess, with the adapter functions replaced by files."""
        root = Path(__file__).resolve().parents[1] / "src"
        pythonw = Path(sys.executable).with_name("pythonw.exe")
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            helper = folder / "watch.py"
            helper.write_text(
                "import sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0,{str(root)!r})\n"
                "from route_manager import dns_session as dns\n"
                "dns._directory = Path.cwd\n"
                "dns.read_servers = lambda guid: dns.LOOPBACK if not Path('restored').exists() else ()\n"
                "dns.write_servers = lambda guid, ips: Path('restored').write_text(str(ips))\n"
                "sys.exit(dns.watch_dns(sys.stdin.buffer,sys.stdout.buffer))\n",
                encoding="utf-8",
            )
            dns._save(folder / dns.JOURNAL, uuid4(), ())
            with subprocess.Popen(
                [str(pythonw), "-I", "-B", str(helper)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=folder,
                creationflags=subprocess.CREATE_NO_WINDOW,
            ) as child:
                # communicate() sends EOF. No clean shutdown marker is sent.
                ready, errors = child.communicate(timeout=10)
            self.assertEqual(child.returncode, 0, errors)
            self.assertEqual(ready, b"1")
            self.assertEqual((folder / "restored").read_text(), "()")
            self.assertFalse((folder / dns.JOURNAL).exists())

    def test_reject_recursion(self) -> None:
        with self.assertRaises(ValueError):
            dns.validate_upstream(Resolver())
        for ip in ("127.0.0.1", "127.1.2.3", "::1", "::ffff:127.0.0.1", "0.0.0.0", "ff02::1", "::"):
            with self.subTest(address=ip), self.assertRaises(ValueError):
                dns.validate_upstream(Resolver("test", "udp", ip, 53))
        dns.validate_upstream(
            Resolver("test", "https", "192.0.2.1", 443, "example.com", "/dns-query")
        )

    def test_pid_match_for_both_sockets(self) -> None:
        with socket.socket() as tcp, socket.socket(type=socket.SOCK_DGRAM) as udp:
            for _ in range(32):
                try:
                    with socket.socket() as test:
                        test.bind(("127.0.0.1", 0))
                        port = test.getsockname()[1]
                        udp.bind(("127.0.0.1", port))
                        break
                except OSError:
                    continue
            else:
                self.fail("No free loopback port")
            with self.assertRaises(ValueError):
                win.verify_listeners(os.getpid(), port)
            tcp.bind(("127.0.0.1", port))
            tcp.listen()
            win.verify_listeners(os.getpid(), port)
            with self.assertRaises(ValueError):
                win.verify_listeners(os.getpid() + 1, port)

    def test_windows_query_uses_new_fqdn_and_checks_the_answer(self) -> None:
        name = dns.challenge_name()
        self.assertNotEqual(name, dns.challenge_name())
        self.assertEqual(dns.challenge_rule(name)["domain"], [name])
        queue: SimpleQueue[bool] = SimpleQueue()
        for ip, expected in (("192.0.2.53", True), ("192.0.2.4", False)):
            with patch.object(
                socket, "getaddrinfo", return_value=[(0, 0, 0, "", (ip, 0))]
            ) as lookup:
                dns._system_check(name, queue)
                lookup.assert_called_once_with(name + ".", None, socket.AF_INET, socket.SOCK_STREAM)
                self.assertIs(queue.get_nowait(), expected)

    def test_reject_truncated_or_wrong_question(self) -> None:
        with patch("route_manager.dns_probe.socket.socket") as create:
            sock = create.return_value.__enter__.return_value

            def reply(size: int) -> bytes:
                query = sock.send.call_args.args[0]
                return (
                    query[:2]
                    + b"\x81\x80\0\1\0\1\0\0\0\0"
                    + query[12:].replace(b"test", b"fail")
                    + b"x"
                )

            sock.recv.side_effect = reply
            with self.assertRaises(OSError):
                dns_sample(5353, "test.invalid")
            sock.recv.side_effect = None
            sock.recv.return_value = b""
            with self.assertRaises(OSError):
                dns_sample(5353, "test.invalid", tcp=True)
