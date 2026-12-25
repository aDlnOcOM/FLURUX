"""Offline reproduction of the shared Guard refusal in a 123-case comparison."""

import ctypes as ct
import socket
import struct
import sys
import tempfile
import threading
from collections import Counter
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from pathlib import Path
from queue import SimpleQueue
from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import diagnostic_routes as routes  # noqa: E402
from route_manager import flowseal, session_consent, zapret_bundle  # noqa: E402
from route_manager.benchmark import Benchmark  # noqa: E402
from route_manager.config import Settings, ZapretConfig  # noqa: E402
from route_manager.diagnostics import Result, Targets  # noqa: E402
from route_manager.diagnostics_gui import DiagnosticsPanel, suggested_tor  # noqa: E402
from route_manager.incident_history import IncidentHistory  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.security import GuardFileError, GuardRightsError  # noqa: E402
from route_manager.session_consent import InstallCheckError  # noqa: E402


class GuardDiagnosticsTests(TestCase):
    """Check the native reply boundary, regression cases and per-run lifetime."""

    def setUp(self) -> None:
        self.data = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.targets = Targets.parse("https://youtube.com", "", "")
        self.panel = DiagnosticsPanel.__new__(DiagnosticsPanel)
        self.panel.app = SimpleNamespace(
            events=SimpleQueue(), incidents=None, data=self.data, entry=ROOT, admin=False
        )
        self.panel.cancel = threading.Event()
        self.panel.queue = SimpleQueue()

    def _compare(self, cases: list[routes.Case]) -> list[Result]:
        self.panel._work(cases, self.targets, "all")
        results: list[Result] = []
        while True:
            index, rows, _ = self.panel.queue.get_nowait()
            if index == -1:
                return results
            results.extend(rows)

    def test_installation_refusal_retains_code_and_stage(self) -> None:
        history = IncidentHistory(self.data, keep=False)
        for tag, code, reason, hint in (
            (1, 1610, "install_registration", "Windows Installer"),
            (2, 5, "install_ancestor", "родительской"),
            (3, 5, "install_directory", "папки FLURUX"),
            (4, 1338, "install_component", "защиту файлов"),
            (0, 1610, "install_unknown", "Проверьте регистрацию"),
        ):
            with (
                self.subTest(tag=tag),
                self.assertRaisesRegex(InstallCheckError, hint),
                Attempt(history, "zapret", "temporary").watch(),
            ):
                session_consent._decode_reply(struct.pack("<QQ", tag << 32 | code, 0))
            item = history.items()[0]
            self.assertEqual((item.domain, item.code), ("win32", code))
            assert item.detail and item.detail.first
            self.assertEqual(item.detail.first.reason, reason)
            self.assertEqual(item.detail.substage, "install_check")
            self.assertFalse(item.detail.process_exited)
            self.assertIn(hint, item.summary())
            self.assertIn("до проверки токена помощника", item.summary())
        history.flush(5)

    def test_ambiguous_or_untagged_codes_do_not_claim_an_acl_error(self) -> None:
        for encoded, handle, expected in ((5, 0, 5), (2 << 32 | 1610, 0, 13), (5, 100, 13)):
            with self.assertRaises(OSError) as raised:
                session_consent._decode_reply(struct.pack("<QQ", encoded, handle))
            self.assertNotIsInstance(raised.exception, InstallCheckError)
            self.assertEqual(raised.exception.winerror, expected)

    def test_global_comparison_retains_independent_results_and_prerequisites(self) -> None:
        with (
            patch.object(routes.flowseal_install, "folder", return_value=self.data),
            patch.object(routes.flowseal_install, "active", return_value=self.data),
            patch.object(routes.flowseal_install, "profile_names", return_value=flowseal.STANDARD),
        ):
            cases = routes.catalogue(Settings(), [], "all")
        self.assertEqual(len(cases), 123)

        @contextmanager
        def temporary(cfg: Settings, *_: object) -> Iterator[Callable[[], None]]:
            self.assertEqual(cfg.mode, "tor")
            if cfg.transport == "direct":
                raise routes.TorBootstrapTimeout("10 %")
            if cfg.transport != "snowflake":
                raise ValueError("Нужен мост")
            yield lambda: None

        with (
            patch.object(routes, "basic_session", side_effect=temporary),
            patch.object(routes, "prepare_tor", side_effect=ValueError("Нужен мост")),
            patch.object(routes, "prepare_zapret", return_value=ZapretConfig(ROOT, "split", ())),
            patch("route_manager.probe_scope._lookup", side_effect=socket.gaierror(11001, "DNS")),
            patch.object(
                Benchmark, "_open", side_effect=InstallCheckError("install_ancestor", 5)
            ) as launch,
            patch.object(
                routes,
                "measure",
                side_effect=[
                    Result("Система", "Системный", "Частично", http=0),
                    Result("Snowflake", "Tor SOCKS5", "Доступен", http=200),
                ],
            ) as measure,
        ):
            rows = self._compare(cases)
        launch.assert_called_once()
        self.assertEqual(measure.call_count, 2)
        self.assertEqual(
            Counter(r.status for r in rows),
            {
                "Частично": 1,
                "Помощник недоступен": 1,
                "Пропущено": 52,
                "Вне фильтра": 24,
                "Нет адреса IPv6": 12,
                "Нужен профиль": 27,
                "Нужна настройка": 4,
                "WEB доступен": 1,
                "Тайм-аут Tor": 1,
            },
        )
        tested = {str(i): c.base for i, c in enumerate(cases) if c.base and c.base.mode == "tor"}
        by_key = {str(i): row for i, row in enumerate(rows)}
        suggestion = suggested_tor(by_key, tested)
        assert suggestion is not None
        self.assertEqual(tested[suggestion].transport, "snowflake")
        by_key[suggestion].http = 403
        self.assertIsNone(suggested_tor(by_key, tested))
        for row in rows:
            if row.status == "Пропущено":
                self.assertEqual(row.cells()[2:], ("—",) * 4)
                self.assertIn("№ 2", row.describe())

    def test_refusal_does_not_outlive_the_run_or_block_active_checks(self) -> None:
        case = routes.Case("A", Settings(mode="zapret", domains="youtube.com"))
        active = routes.Case("Активный", case.base, active=True)
        for error in (GuardFileError("files"), GuardRightsError("guard_admin", 740)):
            with (
                patch.object(
                    routes, "prepare_zapret", return_value=ZapretConfig(ROOT, "split", ())
                ),
                patch.object(Benchmark, "_open", side_effect=error) as launch,
                patch.object(routes, "measure", return_value=Result("Активный", http=200)),
            ):
                first = self._compare([case, case, active])
                second = self._compare([case])
                self.assertEqual(launch.call_count, 2)
                self.assertEqual(first[1].status, "Пропущено")
                self.assertEqual(first[2].http, 200)
                self.assertEqual(second[0].status, "Помощник недоступен")

    def test_unrelated_windows_errors_do_not_block_more_checks(self) -> None:
        case = routes.Case("A", Settings(mode="zapret"))
        with (
            patch.object(routes, "prepare_zapret", return_value=ZapretConfig(ROOT, "split", ())),
            patch.object(
                Benchmark, "_open", side_effect=[ct.WinError(5), ct.WinError(1610)]
            ) as launch,
        ):
            self.assertEqual([r.status for r in self._compare([case, case])], ["Ошибка"] * 2)
            self.assertEqual(launch.call_count, 2)

    def test_temporary_worker_preserves_typed_refusal(self) -> None:
        cfg = Settings(mode="zapret")
        with (
            patch.object(routes, "prepare_zapret", return_value=ZapretConfig(ROOT, "split", ())),
            patch.object(
                routes.Session, "_zapret", side_effect=InstallCheckError("install_ancestor", 5)
            ),
            self.assertRaisesRegex(InstallCheckError, "родительской"),
            routes.basic_session(cfg, self.data, ROOT, self.panel.cancel),
        ):
            self.fail("Unexpected readiness")

    def test_temporary_tor_carries_milestones_to_the_comparison(self) -> None:
        history = IncidentHistory(self.data, keep=False)
        self.panel.app.incidents = history

        def start(session: routes.Session, *_args: object) -> None:
            sent = threading.Event()

            def worker() -> None:
                session.emit("tor", "log", "private", tor_step=(10, "conn_done"))
                session.emit("tor", "status", "10 %")
                sent.set()
                session.stop.wait(3)

            # Match the production queue boundary without starting Tor.
            threading.Thread(target=session._run, args=("tor", worker), daemon=True).start()
            self.assertTrue(sent.wait(2))

        with (
            patch.object(routes, "prepare_tor", return_value=object()),
            patch.object(routes.Session, "start", start),
            patch.object(routes, "monotonic", side_effect=(0, 66)),
        ):
            rows = self._compare([routes.Case("Tor", Settings(mode="tor", transport="direct"))])
        self.assertEqual(rows[0].status, "Тайм-аут Tor")
        item = history.items()[0]
        assert item.route
        self.assertEqual((item.route.bootstrap, item.route.timeout), (10, 65))
        self.assertIn("TLS", item.advice())
        self.assertNotIn("private", item.summary())
        history.flush(5)

    def test_maintenance_preserves_tagged_refusal(self) -> None:
        with (
            patch.object(zapret_bundle, "installed_desktop", return_value=self.data),
            patch.object(zapret_bundle, "protected_path"),
            patch.object(
                zapret_bundle,
                "elevated_process",
                side_effect=InstallCheckError("install_directory", 5),
            ),
            self.assertRaisesRegex(InstallCheckError, "папки FLURUX"),
        ):
            zapret_bundle._maintenance("rollback")
