"""Exercise component diagnostics with simulated Windows failures and isolated storage."""

import ctypes as ct
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import flowseal_install, zapret_bundle  # noqa: E402
from route_manager.component_incident import MAX_STEPS, Environment, Incident, record  # noqa: E402
from route_manager.component_status import Stage, decode_status, encode_status, mark  # noqa: E402
from route_manager.incident_history import MAX_AGE, IncidentHistory  # noqa: E402
from route_manager.theme import VERSION  # noqa: E402


class ComponentReports(unittest.TestCase):
    def setUp(self) -> None:
        self.items: list[Incident] = []
        self.session = "a" * 16
        self.enterContext(patch.object(zapret_bundle, "installed_desktop", return_value=ROOT))
        self.enterContext(patch.object(zapret_bundle, "protected_path"))
        self.spawn = self.enterContext(
            patch.object(zapret_bundle, "elevated_process", return_value=7)
        )
        self.enterContext(patch.object(zapret_bundle, "wait_handle"))
        self.enterContext(patch.object(zapret_bundle, "close_handle"))
        self.code = self.enterContext(patch.object(zapret_bundle, "process_exit_code"))

    def test_same_number_at_different_stages(self) -> None:
        explanations = set()
        for raw, stage in (
            (0, Stage.LAUNCH),
            (0x10000 | 740, Stage.RIGHTS),
            (0x20000 | 740, Stage.RUNTIME),
        ):
            with self.subTest(raw=raw):
                self.spawn.side_effect = None if raw else ct.WinError(740)
                self.code.return_value = raw
                with self.assertRaises(zapret_bundle.MaintenanceError):
                    with record("install-chat", True, self.session, VERSION, self.items.append):
                        zapret_bundle._maintenance("chat-" + "c" * 32)
                item = self.items[-1]
                self.assertEqual(
                    (item.result, item.code, item.raw_exit, item.stage), ("failed", 740, raw, stage)
                )
                explanations.add(item.advice())
                self.assertEqual(
                    item.last_completed(),
                    "Запуск помощника" if raw else "Проверка пути к помощнику",
                )
                self.assertIn("740", item.summary())
        self.assertEqual(len(explanations), 3)

    def test_verifier_status_is_not_a_helper_exit(self) -> None:
        with (
            patch.object(zapret_bundle, "guard_path", return_value="verifier"),
            patch.object(zapret_bundle, "folder", return_value=ROOT),
            patch.object(zapret_bundle.subprocess, "run") as verify,
        ):
            verify.return_value.returncode = 23
            with self.assertRaises(ValueError):
                with record("verify", False, self.session, VERSION, self.items.append):
                    zapret_bundle.verify_installed()
        self.assertEqual(self.items[-1].raw_exit, 23)
        self.assertIn("код завершения проверки файлов", self.items[-1].summary())

    def test_logging_failure_does_not_change_component_result(self) -> None:
        def unavailable(entry: Incident) -> None:
            raise OSError("disk error")

        with self.assertRaisesRegex(ValueError, "original"):
            with record("verify", False, self.session, VERSION, unavailable):
                mark(Stage.VERIFY)
                raise ValueError("original")
        with patch.object(Environment, "current", side_effect=OSError):
            with record("verify", False, self.session, VERSION, unavailable) as operation:
                self.assertEqual(operation, "")

    def test_verifier_exit_is_not_a_win32_cancellation(self) -> None:
        with self.assertRaises(ValueError):
            with record("verify", False, self.session, VERSION, self.items.append):
                mark(Stage.VERIFY)
                raise zapret_bundle.VerificationError(1223, "private")
        self.assertEqual(self.items[-1].result, "failed")
        self.assertEqual(self.items[-1].domain, "exit")

    def test_cancel_does_not_become_failure(self) -> None:
        for exc in (ct.WinError(1223), InterruptedError("private")):
            with self.assertRaises(OSError):
                with record("install", False, self.session, VERSION, self.items.append):
                    raise exc
            self.assertEqual(self.items[-1].result, "cancelled")

    def test_helper_failure_keeps_original_code(self) -> None:
        with (
            patch.object(flowseal_install, "folder", return_value=ROOT / "flowseal"),
            patch.object(flowseal_install, "protected_path"),
            patch.object(flowseal_install, "_received_archive", return_value=b"invalid"),
        ):
            status = flowseal_install.maintenance_result("chat-" + "d" * 32)
        self.assertEqual(decode_status(status), (Stage.HASH, 23))
        self.code.return_value = status
        with self.assertRaises(zapret_bundle.MaintenanceError):
            with record("install-chat", False, self.session, VERSION, self.items.append):
                zapret_bundle._maintenance("chat-" + "d" * 32)
        self.assertEqual(self.items[-1].stage, Stage.HASH)
        self.assertEqual(self.items[-1].raw_exit, status)
        self.assertEqual(self.items[-1].code, 23)
        with patch.object(flowseal_install, "maintenance", return_value=23):
            self.assertEqual(flowseal_install.maintenance_result("chat-prepare"), 23)
        for code in (0, 0xC0000005, 0x7FFF0123):
            self.assertEqual(encode_status(Stage.ACTIVATE, code), code)
            self.assertEqual(decode_status(code), (Stage.HELPER, code))

    def test_bounded_steps_and_missing_token(self) -> None:
        with patch("route_manager.component_incident._token", side_effect=PermissionError):
            with record("verify", False, self.session, VERSION, self.items.append):
                for _ in range(MAX_STEPS):
                    mark(Stage.VERIFY)
                    mark(Stage.PATH)
        item = self.items[-1]
        self.assertEqual(item.environment.elevated, -1)
        self.assertEqual(item.result, "success")
        self.assertEqual(item.steps[0], (int(Stage.BEGIN), 0))
        self.assertEqual(len(item.steps), MAX_STEPS)
        self.assertEqual(item.skipped, MAX_STEPS + 1)
        self.assertNotIn("Ход операции", item.summary(timeline=False))
        self.assertIn("Ход операции", item.summary())

    def test_environment_keeps_categories_only(self) -> None:
        env = Environment.current()
        self.assertIn(env.admin_group, (0, 1))
        self.assertGreater(env.build, 0)
        self.assertIn(env.elevated, (0, 1))
        self.assertIn(env.token, (1, 2, 3))
        self.assertIn(env.integrity, (1, 2, 3, 4))

    def test_medium_client_with_elevation_flag_is_not_helper_evidence(self) -> None:
        self.code.return_value = 66276
        with self.assertRaises(zapret_bundle.MaintenanceError):
            with record("install", False, self.session, VERSION, self.items.append):
                zapret_bundle._maintenance("f" * 32)
        row = replace(self.items[-1], environment=Environment(26200, 8246, 64, 1, 1, 2))
        self.assertEqual(
            (row.last_completed(), row.stage, row.code), ("Запуск помощника", Stage.RIGHTS, 740)
        )
        self.assertIn("у клиента · нет данных", row.summary())
        self.assertIn("«Zapret»", row.advice())
        self.assertNotIn("Zapret-FLURUX", row.advice())
        self.assertIn("Права группы", row.advice())


class HistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.history = self.open_history()
        self.sample = Incident(
            "1" * 16,
            self.history.session,
            VERSION,
            "install",
            False,
            int(time.time()),
            Environment(22631, 0, 64, 3, 0, 2),
            ((int(Stage.BEGIN), 0),),
        )

    def open_history(self, *, keep: bool = True) -> IncidentHistory:
        """Open a test store and ensure background work finishes before cleanup."""
        history = IncidentHistory(self.data, keep=keep)
        self.addCleanup(history.flush, 5)
        self.assertTrue(history.flush(5))
        return history

    def test_no_untrusted_text_in_file_or_preview(self) -> None:
        secrets = [
            r"C:\Users\Someone\file.zip",
            "https://example.invalid/?token=private",
            "192.0.2.8",
            "S-1-5-2222",
            "bridge-secret",
        ]
        with self.assertRaises(ValueError):
            with record("install-chat", True, self.history.session, VERSION, self.history.publish):
                mark(Stage.CHECK_ARCHIVE)
                raise ValueError(" ".join(secrets))
        self.assertTrue(self.history.flush(5))
        item = self.history.items()[0]
        path = self.history.root / f"{item.operation}.json"
        self.assertEqual(Incident.read(path), item)
        for secret in secrets:
            self.assertNotIn(secret, path.read_text(encoding="utf-8") + item.summary())
        with self.assertRaises(ValueError):
            replace(item, action=secrets[0])
        obj = json.loads(path.read_bytes())
        obj["extra"] = secrets
        path.write_text(json.dumps(obj), encoding="utf-8")
        other = self.open_history()
        self.assertEqual(other.items(), ())
        self.assertTrue(other.warning)

    def test_private_attempt_is_never_backfilled(self) -> None:
        self.history.set_persistent(False)
        self.history.publish(self.sample)
        self.assertFalse(self.history.root.exists())
        self.history.set_persistent(True)
        self.assertTrue(self.history.flush(5))
        self.assertEqual(self.open_history().items(), ())
        self.history.publish(replace(self.sample, operation="2" * 16))
        self.assertTrue(self.history.flush(5))
        self.assertEqual([i.operation for i in self.open_history().items()], ["2" * 16])
        self.assertEqual(self.open_history(keep=False).items(), ())

    def test_interrupted_clear_and_unrelated_files(self) -> None:
        self.history.publish(self.sample)
        self.assertTrue(self.history.flush(5))
        other = self.open_history()
        self.assertEqual(other.items()[0].result, "incomplete")
        files = (
            self.data / "settings.json",
            self.data / "dns-recovery.json",
            other.root / "extra.json",
        )
        for path in files:
            path.write_bytes(b"keep")
        other.clear()
        self.assertTrue(other.flush(5))
        self.assertEqual(self.open_history().items(), ())
        for path in files:
            self.assertEqual(path.read_bytes(), b"keep")

    def test_expiry_and_size_limit(self) -> None:
        self.history.publish(self.sample)
        self.assertTrue(self.history.flush(5))
        path = self.history.root / f"{self.sample.operation}.json"
        interrupted = path.with_suffix(".part")
        interrupted.write_bytes(b"partial")
        old = time.time() - MAX_AGE - 100
        os.utime(path, (old, old))
        self.assertEqual(self.open_history().items(), ())
        self.assertFalse(path.exists())
        self.assertFalse(interrupted.exists())
        with patch("route_manager.incident_history.MAX_BYTES", 1):
            self.history.publish(replace(self.sample, result="success"))
            self.assertTrue(self.history.flush(5))
            self.assertFalse(path.exists())

    def test_disk_error_keeps_result_and_original_exception(self) -> None:
        with patch(
            "route_manager.incident_history.private_directory", side_effect=ct.WinError(112)
        ):
            with self.assertRaisesRegex(ValueError, "original"):
                with record(
                    "verify-base", False, self.history.session, VERSION, self.history.publish
                ):
                    mark(Stage.VERIFY)
                    raise ValueError("original")
            self.assertTrue(self.history.flush(5))
            self.assertTrue(self.history.warning)
            self.assertEqual(self.history.items()[0].stage, Stage.VERIFY)
            self.assertEqual(self.history.items()[0].domain, "validation")

    def test_clear_while_disk_busy_preserves_next_attempt(self) -> None:
        started, release = threading.Event(), threading.Event()
        write = self.history._write

        def slow(item: Incident) -> None:
            started.set()
            release.wait(3)
            write(item)

        with patch.object(self.history, "_write", side_effect=slow):
            self.history.publish(self.sample)
            self.assertTrue(started.wait(2))
            self.history.clear()
            self.history.publish(replace(self.sample, operation="2" * 16, result="success"))
            release.set()
            self.assertTrue(self.history.flush(5))
        self.assertEqual(self.open_history().items(), self.history.items())
        self.assertEqual(len(self.history.items()), 1)
