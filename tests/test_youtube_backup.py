"""Offline ownership, cancellation and profile checks for the isolated Edge route."""

import socket
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import Settings  # noqa: E402
from route_manager.profiles import save_profiles, template  # noqa: E402
from route_manager.runtime import Update  # noqa: E402
from route_manager.youtube_backup import (  # noqa: E402
    PAGE,
    BackupError,
    BackupRun,
    Borrowed,
    _tor,
    eligible,
    selected_profile,
)

MODULE = "route_manager.youtube_backup."


class BackupTests(TestCase):
    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.data / "profiles.dpapi"
        self.profile = template("ssh_single")
        self.profile["nodes"][0]["host"] = "server.example"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.profile["local_port"] = sock.getsockname()[1]
        save_profiles(self.path, [self.profile])
        self.cfg = Settings(youtube_backup="auto", youtube_route=self.profile["id"])
        self.check = self.enterContext(
            patch(MODULE + "http_sample", return_value=(200, 10, None, "HTTP/2"))
        )
        self.edge = self.enterContext(
            patch(MODULE + "edge_path", return_value=self.data / "msedge.exe")
        )
        self.clients: list[Mock] = []
        self.alive = Mock()
        self.released = threading.Event()

        @contextmanager
        def tunnel(*args: object) -> Iterator[Mock]:
            try:
                yield self.alive
            finally:
                self.released.set()

        @contextmanager
        def browser(*args: object) -> Iterator[Mock]:
            process = Mock()
            process.poll.return_value = None
            self.clients.append(process)
            try:
                yield process
            finally:
                process.closed()

        self.start = self.enterContext(patch(MODULE + "profile_session", side_effect=tunnel))
        self.browser = self.enterContext(patch(MODULE + "managed_process", side_effect=browser))

    def _wait(self, condition: Callable[[], bool]) -> None:
        deadline = time.monotonic() + 4
        while not condition() and time.monotonic() < deadline:
            time.sleep(0.02)
        self.assertTrue(condition())

    def _start(self, run: BackupRun) -> None:
        run.thread.start()
        self.addCleanup(run.thread.join, 4)
        self.addCleanup(run.stop.set)

    def test_only_local_socks_profiles_and_one_matching_id(self) -> None:
        for kind in ("dns_catalog", "mesh_exit", "awg", "relay_udp", "ech"):
            self.assertFalse(eligible(template(kind)))
        for flag in ("system_tun", "network_lock"):
            self.assertFalse(eligible({**self.profile, flag: True}))
        self.assertEqual(selected_profile(self.path, self.profile["id"]), self.profile)
        save_profiles(self.path, [self.profile, self.profile])
        with self.assertRaises(BackupError):
            selected_profile(self.path, self.profile["id"])

    def test_disabled_never_checks_or_launches(self) -> None:
        recheck = Mock()
        for mode in ("off", "unrecognized"):
            run = BackupRun(self.data, replace(self.cfg, youtube_backup=mode), recheck=recheck)
            run._run()
        self.edge.assert_not_called()
        self.check.assert_not_called()
        self.start.assert_not_called()
        recheck.assert_not_called()

    def test_removed_changed_and_busy_routes_do_not_switch_server(self) -> None:
        for profiles in ([], [template("ssh_single")], [{**self.profile, "name": "Changed"}]):
            save_profiles(self.path, profiles)
            BackupRun(self.data, self.cfg, expected=self.profile)._run()
        save_profiles(self.path, [self.profile])
        with socket.socket() as busy:
            busy.bind(("127.0.0.1", self.profile["local_port"]))
            busy.listen()
            run = BackupRun(self.data, self.cfg, expected=self.profile)
            run._run()
            self.assertIn("занят", run.messages.get_nowait())
        self.start.assert_not_called()
        self.check.assert_not_called()
        self.browser.assert_not_called()

    def test_return_during_wait_or_connection_prevents_browser(self) -> None:
        for before in (False, True):
            recheck = Mock(side_effect=[before, False])
            run = BackupRun(self.data, self.cfg, expected=self.profile, recheck=recheck)
            run._run()
            self.assertEqual(recheck.call_count, 1 + int(before))
            self.assertEqual(self.check.call_count, int(before))
            self.assertEqual(self.released.is_set(), before)
        self.browser.assert_not_called()

    def test_disappearing_profile_during_probe_cancels_opening(self) -> None:
        def remove(*args: object, **kwargs: object) -> tuple[int, int, None, str]:
            save_profiles(self.path, [])
            return 200, 31, None, "HTTP/2"

        self.check.side_effect = remove
        run = BackupRun(self.data, self.cfg, expected=self.profile)
        run._run()
        self.assertIn("недоступен", run.messages.get_nowait())
        self.assertTrue(self.released.is_set())
        self.browser.assert_not_called()

    def test_negative_probe_and_tunnel_failure_are_private(self) -> None:
        self.check.return_value = (302, 10, None, "HTTP/2")
        run = BackupRun(self.data, self.cfg, expected=self.profile)
        run._run()
        self.assertIn("не ответил", run.messages.get_nowait())
        self.assertTrue(self.released.is_set())
        self.alive.side_effect = OSError("private.example:secret")
        run._run()
        self.assertNotIn("secret", run.messages.get_nowait())
        self.browser.assert_not_called()
        self.check.assert_called_once()

    def test_two_profiles_hold_one_tunnel_until_last_window_exits(self) -> None:
        run = BackupRun(self.data, self.cfg, expected=self.profile)
        self._start(run)
        self._wait(lambda: run.windows == 1)
        run.more.set()
        self._wait(lambda: run.windows == 2)
        self.start.assert_called_once()
        first, second = [call.args[0] for call in self.browser.call_args_list]
        self.assertNotEqual(first[1], second[1])
        for args, call in zip((first, second), self.check.call_args_list, strict=True):
            self.assertEqual(args[-1], PAGE)
            self.assertIn(f"--proxy-server=socks5://127.0.0.1:{self.profile['local_port']}", args)
            self.assertEqual(call.args, (PAGE, self.profile["local_port"], run.stop))
            self.assertFalse(call.kwargs["follow"])
            self.assertTrue(call.kwargs["require_body"])
        self.clients[0].poll.return_value = 0
        self._wait(lambda: run.windows == 1)
        self.assertFalse(self.released.is_set())
        self.clients[1].closed.assert_not_called()
        self.clients[1].poll.return_value = 0
        run.thread.join(4)
        self.assertFalse(run.thread.is_alive())
        self.assertTrue(self.released.is_set())
        for client in self.clients:
            client.closed.assert_called_once()
        self.assertFalse(list((self.data / "youtube-sessions").glob("session-*")))

    def test_borrowed_tunnel_survives_stop_and_loss_closes_browser(self) -> None:
        for lost in (True, False):
            owner = Borrowed(self.profile, self.profile["local_port"], threading.Event())
            run = BackupRun(self.data, self.cfg, borrowed=owner, expected=self.profile)
            self._start(run)
            self._wait(lambda: run.windows == 1)
            (run.lost if lost else run.stop).set()
            run.thread.join(4)
            self.assertFalse(run.thread.is_alive())
            self.clients[-1].closed.assert_called_once()
            self.assertFalse(owner.stopped.is_set())
            self.start.assert_not_called()

    def test_tor_session_is_owned_and_shutdown_on_failure_or_release(self) -> None:
        with patch(MODULE + "prepare_tor") as prepare, patch(MODULE + "Session") as session:
            prepare.return_value.port = self.profile["local_port"]
            worker = session.return_value
            for failure in (True, False):
                worker.stop.reset_mock()

                def emit(*args: object) -> None:
                    events = session.call_args.args[-1]
                    if failure:
                        events.put(Update("tor", "done", ""))
                    else:
                        events.put(Update("tor", "status", "", ready=True))
                        worker.stop.set.side_effect = lambda: events.put(Update("tor", "done", ""))

                worker.start.side_effect = emit
                if failure:
                    with (
                        self.assertRaises(BackupError),
                        _tor(Settings(), self.data, threading.Event()),
                    ):
                        self.fail("Failed tunnel must never be borrowed")
                else:
                    with _tor(Settings(), self.data, threading.Event()) as (local, alive):
                        self.assertEqual(local, self.profile["local_port"])
                        alive()
                        worker.stop.set.assert_not_called()
                worker.stop.set.assert_called_once()
