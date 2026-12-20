import hashlib
import io
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import URLError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from route_manager import tor_bundle
from route_manager.config import Settings
from route_manager.runtime import TorProgress


class TorProgressTests(unittest.TestCase):
    def test_repeated_stage_never_delays_the_timeout(self) -> None:
        state = TorProgress(0)
        line = "Bootstrapped 10% (conn_done): Connected to a relay"
        self.assertTrue(state.advance(line, 1))
        self.assertIn("Узел доступен", state.label())
        self.assertFalse(state.advance(line, 25))
        self.assertFalse(state.advance("Bootstrapped 5% (conn)", 26))
        self.assertEqual(state.delay(30, "direct"), "")
        self.assertIn("30 с", state.delay(31, "direct"))
        self.assertEqual(state.delay(32, "direct"), "")
        with self.assertRaisesRegex(TimeoutError, "Прямое подключение.*10 %"):
            state.delay(91, "direct")

    def test_unknown_tag_and_finished_bootstrap(self) -> None:
        state = TorProgress(0)
        self.assertFalse(state.advance("Bootstrapped 101% (bad)", 0))
        self.assertTrue(state.advance("Bootstrapped 10% (future_tag)", 1))
        self.assertIn("Подключение", state.label())
        self.assertTrue(state.advance("Bootstrapped 63%", 87))
        self.assertEqual(state.delay(95, "snowflake"), "")
        self.assertTrue(state.advance("Bootstrapped 100% (done)", 102))
        self.assertFalse(state.advance("Bootstrapped 100% (done)", 105))
        self.assertEqual(state.delay(10000, "direct"), "")


class TorDownloadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.stop = threading.Event()
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w:gz") as stream:
            for name in tor_bundle.FILES:
                data = name.encode()
                item = tarfile.TarInfo(name)
                item.size = len(data)
                stream.addfile(item, io.BytesIO(data))
        self.archive = archive.getvalue()
        self.enterContext(
            patch.object(
                tor_bundle,
                "HASHES",
                {name: hashlib.sha256(name.encode()).hexdigest() for name in tor_bundle.FILES},
            )
        )
        self.enterContext(patch.object(tor_bundle, "SIZE", len(self.archive)))
        self.enterContext(
            patch.object(tor_bundle, "SHA256", hashlib.sha256(self.archive).hexdigest())
        )

    def test_download_retries_and_reuses_verified_bundle(self) -> None:
        progress = []
        with patch(
            "route_manager.tor_bundle.urllib.request.urlopen",
            side_effect=[URLError("offline"), io.BytesIO(self.archive)],
        ) as fetch:
            path = tor_bundle.install_bundle(self.root, self.stop, progress.append)
            self.assertEqual(path.read_bytes(), b"tor/tor.exe")
            self.assertEqual(progress[-1], 100)
            self.assertEqual(tor_bundle.install_bundle(self.root, self.stop, progress.append), path)
            self.assertEqual(fetch.call_count, 2)

    def test_partial_bundle_repair_and_rollback(self) -> None:
        with patch(
            "route_manager.tor_bundle.urllib.request.urlopen",
            side_effect=lambda *a, **kw: io.BytesIO(self.archive),
        ):
            exe = tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
            folder = exe.parents[1]
            for name in tor_bundle.FILES:
                with self.subTest(name=name):
                    file = folder / name
                    file.unlink()
                    self.assertEqual(tor_bundle.bundle_issues(folder), [f"{name} — отсутствует"])
                    tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
                    self.assertEqual(tor_bundle.bundle_issues(folder), [])
            exe.write_bytes(b"bad")
            self.assertEqual(tor_bundle.bundle_issues(folder), ["tor/tor.exe — изменён"])
            rename = Path.rename

            def fail_publish(path: Path, dest: Path) -> Path:
                if path.name == "unpacked":
                    raise PermissionError("busy")
                return rename(path, dest)

            with patch.object(Path, "rename", fail_publish), self.assertRaises(PermissionError):
                tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
            self.assertEqual(exe.read_bytes(), b"bad")

    def test_failed_hash_never_publishes(self) -> None:
        with (
            patch.object(tor_bundle, "SHA256", "0" * 64),
            patch(
                "route_manager.tor_bundle.urllib.request.urlopen",
                return_value=io.BytesIO(self.archive),
            ),
        ):
            with self.assertRaisesRegex(ValueError, "SHA-256"):
                tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_cancel_before_request_leaves_clean_directory(self) -> None:
        self.stop.set()
        with (
            patch("route_manager.tor_bundle.urllib.request.urlopen") as fetch,
            self.assertRaises(InterruptedError),
        ):
            tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
        fetch.assert_not_called()
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual((Settings().mode, Settings().transport), ("tor", "direct"))
