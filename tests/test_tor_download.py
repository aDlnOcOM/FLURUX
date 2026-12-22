import ctypes as ct
import hashlib
import io
import os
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
from route_manager.config import Settings, load_settings, prepare_tor, save_settings
from route_manager.incident_history import IncidentHistory
from route_manager.route_trace import Attempt
from route_manager.runtime import TorProgress
from route_manager.tor_access import TorAccessError, TorPackageError, tor_file_access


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

    def _full(self) -> Path:
        self.enterContext(patch.object(tor_bundle.offline, "ROOT", self.root / "application"))
        self.enterContext(patch("urllib.request.urlopen", side_effect=AssertionError("network")))
        runtime = tor_bundle.packaged_tor().parents[1]
        for name in tor_bundle.FILES:
            file = runtime / name
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(name.encode())
        (runtime.parent / "SOURCES.md").touch()
        return runtime

    def test_standalone_does_not_touch_the_old_cache(self) -> None:
        """Migrate only known managed paths even if the old directory is inaccessible."""
        runtime = self._full()
        path = self.root / "settings.json"
        previous = tor_bundle.cached_tor(self.root)
        current = runtime / "tor/tor.exe"
        self.assertEqual(load_settings(path).tor, str(current))
        save_settings(path, Settings(tor=str(previous), transport="snowflake", exit_country="NL"))
        stat = Path.stat

        def reject_cache(file: Path, *, follow_symlinks: bool = True) -> os.stat_result:
            if file.is_relative_to(previous.parents[1]):
                raise AssertionError("opened old cache")
            return stat(file, follow_symlinks=follow_symlinks)

        with (
            patch.object(Path, "stat", reject_cache),
            patch.object(Path, "rename", side_effect=AssertionError("rename")),
            patch.object(tor_bundle, "_scratch", side_effect=AssertionError("temp")),
        ):
            settings = load_settings(path)
            self.assertEqual(
                (settings.tor, settings.transport, settings.exit_country),
                (str(current), "snowflake", "NL"),
            )
            self.assertEqual(
                tor_bundle.install_bundle(self.root, self.stop, lambda _: None), current
            )
        custom = self.root / "my-tor/tor.exe"
        save_settings(path, Settings(tor=str(custom)))
        self.assertEqual(load_settings(path).tor, str(custom))
        with patch.object(tor_bundle.offline, "enabled", return_value=False):
            self.assertEqual(tor_bundle.preferred_tor(self.root, str(current)), "")
            self.assertEqual(tor_bundle.preferred_tor(self.root, str(custom)), str(custom))

    def test_standalone_rejects_tampering_and_never_downloads(self) -> None:
        """All five MSI files must match, even when the active route is direct."""
        runtime = self._full()
        settings = load_settings(self.root / "settings.json")
        with patch("route_manager.config.verify_external") as validate:
            for name in tor_bundle.FILES:
                target = runtime / name
                target.write_bytes(b"changed")
                with self.subTest(name=name), self.assertRaises(TorPackageError):
                    prepare_tor(settings)
                self.assertEqual(target.read_bytes(), b"changed")
                target.write_bytes(name.encode())
            validate.assert_not_called()
        with patch.object(tor_bundle, "safe_directory", return_value=False):
            with self.assertRaises(TorPackageError):
                tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
        (runtime / "tor/tor.exe").unlink()
        with self.assertRaisesRegex(TorPackageError, "установщик Full-STANDALONE"):
            tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
        self.stop.set()
        with self.assertRaises(InterruptedError):
            tor_bundle.install_bundle(self.root, self.stop, lambda _: None)

    def test_standalone_read_denial_is_not_a_repair_loop(self) -> None:
        """An inaccessible program file is distinct from an inaccessible cache."""
        self._full()
        history = IncidentHistory(self.root, keep=False)
        self.addCleanup(history.flush, 3)
        with (
            patch.object(tor_bundle, "bundle_issues", side_effect=ct.WinError(5)),
            self.assertRaises(TorAccessError) as denied,
            Attempt(history, "tor", "download").watch(),
            tor_file_access("tor_repair"),
        ):
            tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
        self.assertFalse(denied.exception.can_repair)
        item = history.items()[0]
        assert item.detail and item.detail.first
        self.assertEqual(item.detail.substage, "tor_packaged")
        self.assertEqual(item.detail.first.reason, "tor_packaged_denied")
        self.assertEqual((item.domain, item.code), ("win32", 5))
        self.assertNotIn(str(self.root), str(denied.exception) + item.summary())

    def test_cache_rename_denial_preserves_first_step_and_original(self) -> None:
        """The old bundle must survive a failed move with the exact failing step recorded."""
        original = tor_bundle.cached_tor(self.root)
        original.parent.mkdir(parents=True)
        original.write_bytes(b"old")
        history = IncidentHistory(self.root, keep=False)
        self.addCleanup(history.flush, 3)
        with (
            patch("urllib.request.urlopen", return_value=io.BytesIO(self.archive)),
            patch.object(Path, "rename", side_effect=ct.WinError(5)),
            self.assertRaises(TorAccessError) as denied,
            Attempt(history, "tor", "download").watch(),
            tor_file_access("tor_repair"),
        ):
            tor_bundle.install_bundle(self.root, self.stop, lambda _: None)
        self.assertEqual(denied.exception.stage, "tor_repair_backup")
        item = history.items()[0]
        assert item.detail and item.detail.first
        self.assertEqual(item.detail.substage, "tor_repair_backup")
        self.assertEqual((item.domain, item.code), ("win32", 5))
        self.assertEqual(original.read_bytes(), b"old")
        self.assertFalse(list(self.root.glob("tor-download-*")))

    def test_download_retries_and_reuses_verified_bundle(self) -> None:
        progress: list[int] = []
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
