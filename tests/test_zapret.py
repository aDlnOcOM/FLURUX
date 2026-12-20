"""Standalone zapret2 settings, bounded package import and GUI lifecycle regressions."""

import hashlib
import io
import mmap
import os
import struct
import sys
import tempfile
import threading
import tkinter as tk
import unittest
import zipfile
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))
from route_manager import flowseal as feed  # noqa: E402
from route_manager import flowseal_install as packages  # noqa: E402
from route_manager import zapret_bundle as bundle  # noqa: E402
from route_manager.config import (  # noqa: E402
    MODES,
    STRATEGIES,
    Settings,
    load_settings,
    zapret_options,
)
from route_manager.gui import App  # noqa: E402
from route_manager.private_files import current_sid  # noqa: E402
from route_manager.runtime import Update  # noqa: E402


class ZapretTests(unittest.TestCase):
    def test_maintenance_errors_identify_the_failed_installation_check(self) -> None:
        with (
            patch.object(bundle, "installed_desktop", return_value=PROJECT),
            patch.object(bundle, "protected_path"),
            patch.object(bundle, "elevated_process", return_value=17),
            patch.object(bundle, "wait_handle"),
            patch.object(bundle, "close_handle") as close,
            patch.object(bundle, "process_exit_code") as exit_code,
        ):
            for code, reason in ((5, "права папки"), (1338, "защиту файлов"), (1610, "путь")):
                with self.subTest(code=code):
                    exit_code.return_value = code
                    with self.assertRaisesRegex(OSError, reason) as error:
                        bundle._maintenance("rollback")
                    self.assertNotIn("VPN", str(error.exception))
            self.assertEqual(close.call_count, 3)

    def test_options_and_cascade_scope(self) -> None:
        draft = Settings(
            domains="ПРИМЕР.РФ example.org",
            tcp_ports="443, 8443,443",
            exclude_domains="cdn.example.org",
        )
        names, excluded, tcp, udp = zapret_options(draft)
        self.assertEqual(
            (names, excluded, tcp, udp),
            (("xn--e1afmkfd.xn--p1ai", "example.org"), ("cdn.example.org",), "443,8443", "443"),
        )
        for bad in ("-1", "443-8443", "0", "65536", ""):
            with self.assertRaises(ValueError):
                zapret_options(replace(draft, tcp_ports=bad))
        with self.assertRaises(ValueError):
            zapret_options(replace(draft, domains="x.example.org", exclude_domains="example.org"))
        with self.assertRaises(ValueError):
            zapret_options(replace(draft, tcp_ports="8443"), ("bridge.example.org",))
        with self.assertRaises(ValueError):
            zapret_options(replace(draft, exclude_domains="example.org"), ("bridge.example.org",))

    def test_zip_import_checks_before_elevation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            archive = root / "upstream.zip"
            with zipfile.ZipFile(archive, "w") as z:
                z.writestr("zapret-discord-youtube-2.0.0/bin/winws2.exe", b"altered")
            with patch.object(bundle, "_maintenance") as elevate:
                with self.assertRaisesRegex(ValueError, "SHA-256"):
                    bundle.install(archive, threading.Event(), lambda _: None)
                elevate.assert_not_called()

    def test_archive_transfer_matches_protected_receiver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "fixture.zip"
            with zipfile.ZipFile(path, "w") as archive:
                archive.writestr("zapret-discord-youtube-2.0.0/bin/winws2.exe", b"fixture")
            raw = path.read_bytes()
            received = []

            def read_transfer(nonce: str) -> None:
                with mmap.mmap(
                    -1,
                    feed.MAX_ARCHIVE + 4,
                    tagname="Local\\FLURUX-flow-" + nonce,
                    access=mmap.ACCESS_READ,
                ) as packet:
                    size = struct.unpack("<I", packet.read(4))[0]
                    received.append(packet.read(size))

            with (
                patch.object(feed, "expected_hash", return_value=hashlib.sha256(raw).hexdigest()),
                patch.object(bundle, "_maintenance", side_effect=read_transfer),
            ):
                bundle.install(path, threading.Event(), lambda _: None)
            self.assertEqual(received, [raw])

    def test_verified_download_is_atomic_and_reuses_cache(self) -> None:
        payload = b"release-fixture"
        item = feed.Release("2.0.1", hashlib.sha256(payload).hexdigest(), len(payload))
        with tempfile.TemporaryDirectory() as tmp:
            cache = Path(tmp)
            with patch.object(feed, "_open", return_value=io.BytesIO(b"wrong")):
                with self.assertRaises(ValueError):
                    feed.download(cache, item, threading.Event(), lambda _: None)
            self.assertIsNone(feed.cached(cache))
            self.assertEqual(list(cache.iterdir()), [])
            with patch.object(feed, "_open", return_value=io.BytesIO(payload)) as fetch:
                saved = feed.download(cache, item, threading.Event(), lambda _: None)
                self.assertEqual(
                    feed.download(cache, item, threading.Event(), lambda _: None), saved
                )
                self.assertEqual(fetch.call_count, 1)
            self.assertEqual(saved.read_bytes(), payload)

    def test_reject_downgrade_and_recover_prior_install(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "flowseal"
            sid = current_sid()
            with (
                patch.object(packages, "PACKAGE_ACL", f"O:{sid}D:P(A;OICI;FA;;;{sid})"),
                patch.object(packages, "_verify_stage"),
            ):
                packages.activate(root, {"version.txt": b"2.0.2"}, "2.0.2")
            root.rename(root.with_name("flowseal.previous"))
            with self.assertRaisesRegex(ValueError, "новая"):
                packages.activate(root, {"version.txt": b"2.0.0"}, "2.0.0")
            self.assertEqual(packages.installed_version(root), "2.0.2")


class StandaloneGuiTests(unittest.TestCase):
    def test_standalone_and_restart_share_one_worker(self) -> None:
        with tempfile.TemporaryDirectory() as scratch, patch.dict(os.environ, LOCALAPPDATA=scratch):
            root = tk.Tk()
            try:
                directory = Path(scratch)
                folder = directory / "FLURUX Dev" / "Security" / "engine"
                for name in (
                    "winws2.exe",
                    "lua/zapret-lib.lua",
                    "lua/zapret-antidpi.lua",
                    "WinDivert.dll",
                    "WinDivert64.sys",
                    "cygwin1.dll",
                    "files/quic_initial_www_google_com.bin",
                ):
                    path = folder / name
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b"fixture")
                with (
                    patch("route_manager.config.program_files", return_value=directory),
                    patch.object(packages, "folder", return_value=folder.parent / "flowseal"),
                ):
                    app = App(root, directory / "legacy", PROJECT / "run.pyw")
                    root.update()
                    app.show_zapret()
                    app.zapret._custom_profile()
                    app.port.set("invalid-tor-port")
                    app.zapret.domains.delete("1.0", "end")
                    app.zapret.domains.insert("1.0", "example.org")
                    with (
                        patch("route_manager.gui.Session.start", autospec=True) as run,
                        patch.object(app, "_get_tor") as tor,
                    ):
                        app.zapret.run.invoke()
                        self.assertEqual(app.pending, {"zapret"})
                        self.assertEqual(app.mode.get(), MODES["zapret"])
                        self.assertEqual(run.call_args.args[1].domains, ("example.org",))
                        self.assertEqual(run.call_args.args[2:], (None, False))
                        app.zapret.tcp.set("invalid")
                        app.zapret.run.invoke()
                        self.assertFalse(app.session.stop.is_set())
                        self.assertEqual(run.call_count, 1)
                        app.strategy.set(STRATEGIES["quic"])
                        app.zapret.tcp.set("443,8443")
                        app.zapret.run.invoke()
                        self.assertTrue(app.session and app.session.stop.is_set())
                        self.assertEqual(run.call_count, 1)
                        app.events.put(Update("zapret", "done", ""))
                        app._poll()
                        self.assertEqual(run.call_count, 2)
                        self.assertEqual(run.call_args.args[1].tcp_ports, "443,8443")
                        tor.assert_not_called()
                        self.assertEqual(load_settings(app.settings_path).strategy, "quic")
                        self.assertTrue(app.zapret.verify.instate(["disabled"]))
                        app.zapret.stop.invoke()
                        app.events.put(Update("zapret", "done", ""))
                        app._poll()
                        self.assertFalse(app.pending)
                        self.assertTrue(app.zapret.verify.instate(["disabled"]))
                        self.assertFalse(app.zapret.setup.instate(["disabled"]))
            finally:
                for job in root.tk.call("after", "info"):
                    root.after_cancel(job)
                root.destroy()
