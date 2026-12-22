"""Exercise crash recovery with disposable Windows jobs and private directories."""

import os
import subprocess
import sys
import tempfile
import time
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from route_manager import windows  # noqa: E402
from route_manager.private_files import clean_sessions, private_session  # noqa: E402


class SessionRecoveryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root = self.base / "sessions-v3"

    def test_locked_payload_is_retried_after_the_file_is_released(self) -> None:
        """Keep the marker after partial cleanup and remove other data immediately."""
        with ExitStack() as handles:
            with private_session(self.root) as folder:
                nested = folder / "Default"
                nested.mkdir()
                busy = nested / "browser.log"
                handles.enter_context(busy.open("wb"))
                (folder / "route.json").write_bytes(b"test")
            self.assertTrue(busy.exists())
            self.assertFalse((folder / "route.json").exists())
            self.assertTrue((folder / "lease").is_file())
            clean_sessions(self.root)
            self.assertTrue((folder / "lease").is_file())
        with private_session(self.root) as live:
            self.assertFalse(folder.exists())
            clean_sessions(self.root)
            self.assertTrue(live.exists())
        self.assertEqual(list(self.root.iterdir()), [])

    def test_missing_or_foreign_marker_is_not_a_session(self) -> None:
        """Preserve ambiguous data in recognized and nonstandard folder names."""
        self.root.mkdir()
        for name, marker in (
            ("session-" + uuid4().hex, None),
            ("session-" + uuid4().hex, b"other"),
            ("session-backup", b"1"),
        ):
            folder = self.root / name
            folder.mkdir()
            if marker is not None:
                (folder / "lease").write_bytes(marker)
            document = folder / "notes.txt"
            document.write_bytes(b"keep")
            clean_sessions(self.root)
            self.assertEqual(document.read_bytes(), b"keep")

    def test_failed_lease_publication_does_not_leave_an_empty_session(self) -> None:
        """Remove the staging file when the filesystem refuses a hard link."""
        with (
            patch.object(os, "link", side_effect=PermissionError()),
            self.assertRaises(PermissionError),
            private_session(self.root),
        ):
            self.fail("Lease not acquired")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_abrupt_owner_exit_releases_job_and_private_session(self) -> None:
        """Observe the worker and its child exit when the owner skips all cleanup."""
        # A one-byte gate lets the worker spawn its own child only after job assignment.
        worker = """
import os, subprocess, sys, time
from pathlib import Path
assert sys.stdin.buffer.read(1) == b'1'
leaf = subprocess.Popen([sys.executable, '-I', '-B', '-c', 'import time; time.sleep(20)'])
Path('pids.tmp').write_text(f'{os.getpid()} {leaf.pid}', encoding='ascii')
Path('pids.tmp').rename('pids')
time.sleep(20)
"""
        owner = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from route_manager.private_files import private_session
from route_manager.windows import managed_process
with private_session(Path('sessions-v3')) as folder:
    (folder / 'route.json').write_bytes(b'test')
    command = [sys.executable, '-I', '-B', '-c', sys.argv[2]]
    with managed_process(command, Path.cwd(), folder / 'worker.log', input_data=b'1'):
        sys.stdin.buffer.read(1)
        os._exit(41)
"""
        # Use the interpreter directly. The venv launcher adds an intermediate
        # process and its returned PID is not the Python process holding the cwd.
        interpreter = Path(sys.base_prefix) / "python.exe"
        with (
            subprocess.Popen(
                [interpreter, "-I", "-B", "-c", owner, str(SRC), worker],
                stdin=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW,
                cwd=self.base,
            ) as controller,
            ExitStack() as handles,
        ):
            assert controller.stdin is not None
            pids = self.base / "pids"
            deadline = time.monotonic() + 8
            while not pids.is_file() and controller.poll() is None and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(pids.exists())
            children = []
            for pid in pids.read_text(encoding="ascii").split():
                handle = windows.parent_handle(int(pid))
                handles.callback(windows.close_handle, handle)
                self.assertFalse(windows.wait_handle(handle))
                children.append(handle)
            self.assertEqual(len(children), 2)
            clean_sessions(self.root)
            self.assertEqual(len(list(self.root.glob("session-*/route.json"))), 1)
            controller.stdin.close()
            self.assertEqual(controller.wait(timeout=5), 41)
            for handle in children:
                self.assertTrue(windows.wait_handle(handle, 5000))
        clean_sessions(self.root)
        self.assertEqual(list(self.root.iterdir()), [])
