"""Offline acceptance cases for real time, partial data and bounded site sampling."""

import sys
import threading
import unittest
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import Settings  # noqa: E402
from route_manager.flurux_checks import Reading, service_home  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402
from route_manager.playback import Playback  # noqa: E402
from route_manager.stability import (  # noqa: E402
    CALL,
    PRESETS,
    SITES,
    Plan,
    Probe,
    Stability,
    clock,
    write_report,
)
from route_manager.stability_run import Monitor  # noqa: E402


def trial(plan: Plan) -> Stability:
    """Start a deterministic test with the reserve turned off."""
    return Stability(plan, backup_off=True, protect=True, started=datetime(2026, 1, 1, tzinfo=UTC))


def screen(t: int) -> Playback:
    """Produce a 30 fps sample, one seek and one change of quality."""
    return Playback(
        width=1280 if t < 80 else 1920,
        height=720 if t < 80 else 1080,
        first_ms=310,
        seeks=int(t >= 40),
        seek_ms=180 if t >= 40 else None,
        frames=10 + t * 30,
        dropped=0,
        stream="s12345678",
    )


class StabilityTests(unittest.TestCase):
    def test_overview_distinguishes_datagrams_sites_and_user_activity(self) -> None:
        run = trial(Plan("custom", 1, ("udp", "discord", "messages", "listen"), 60))
        run.probe(Probe("udp", 0, 0.2, "ok", datagrams=(3, 4, 5, 6)))
        run.probe(Probe("discord", 0, 0.2, "ok", ms=0))
        run.manual("messages", "confirm")
        run.finish(60)
        run.manual("listen", "confirm")
        report = run.report()
        self.assertIn("Сообщения Discord · Подтверждено вручную", report)
        self.assertIn("Звонок Discord · Нет подтверждения · Собеседник слышит меня", report)
        self.assertIn("Игра · Не выбрано", report)
        self.assertIn("TOR · Не проверялся", report)
        self.assertNotIn("первый байт 0 мс", report)
        self.assertLess(report.index("Следующий шаг"), report.index("Сеть ·"))

    def test_overview_tracks_both_directions_and_game_outages(self) -> None:
        run = trial(Plan("custom", 1, ("listen", "speak", "game", "chat"), 60))
        run.manual("game", "fail")
        run.tick(3)
        run.manual("game", "restore")
        run.finish(60)
        for task in run.plan.tasks:
            run.manual(task, "confirm")
        self.assertIn("Звонок Discord · Подтверждено вручную", run.report())
        self.assertIn("Игровой чат · Подтверждено вручную", run.report())
        self.assertEqual(run.findings()[0].title, "Игра")
        self.assertIn("Были сбои", run.findings()[0].result)

    def test_overview_distinguishes_conflux_request_from_observations(self) -> None:
        from route_manager.tor_channels import Channels

        run = trial(Plan("custom", 1, ("video",), 60))
        run.paths = "Несколько путей"
        run.circuits.add(Channels(2, (None, None)))
        self.assertIn("TOR · Нет измерений цепочек", run.report())
        run.circuits.add(Channels(2, (1, 0)))
        self.assertIn("Два пути и более · 0 из 1", run.report())
        run.circuits.add(Channels(2, (2, 1)))
        self.assertIn("Два пути и более · 1 из 2", run.report())
        self.assertIn("Видео · Нет подтверждения", run.report())
        run.route_changed = True
        self.assertIn("TOR · Условия изменились", run.report())
        run.finish(5)
        self.assertIn("Видео · Тест прерван", run.report())

    def test_presets_and_custom_plan(self) -> None:
        plans = [Plan(k, int(k), tasks) for k, tasks in PRESETS.items()]
        plans.append(
            Plan(
                "custom",
                1,
                ("video", "youtube", "messages", "seek"),
                15,
                "Wi-Fi",
                "Edge",
                "130.0.1",
            )
        )
        for plan in plans:
            with self.subTest(preset=plan.preset):
                run = trial(plan)
                for t in range(plan.seconds + 1):
                    run.tick(t)
                    if t % plan.interval == 0 and t < plan.seconds:
                        for site in SITES:
                            run.probe(Probe(site, t, t + 0.2, "ok", "IPv4", 50))
                    if t % 2 == 0:
                        run.player(t, screen(t))
                    if t == 4:
                        for key in ("messages", "screen", "reconnect"):
                            run.manual(key, "confirm")
                        run.manual("simulation", "simulate")
                    if t == 10:
                        run.manual("reconnect", "confirm")
                run.finish(plan.seconds)
                if plan.preset != "custom":
                    self.assertEqual(run.verdict, "Не завершено")
                    for key in CALL:
                        run.manual(key, "confirm")
                self.assertEqual(run.verdict, "Пройдено")
                self.assertEqual(run.video.last_seek, 180)
                self.assertEqual(run.video.peak, 720 if plan.minutes == 1 else 1080)
                report = run.report()
                self.assertEqual(report, run.report())
                self.assertNotIn("s12345678", report)
                self.assertIn(clock(plan.seconds), report)
                self.assertIn("310 мс", report)
                self.assertIn("180 мс", report)
                if plan.preset == "60":
                    self.assertIn("Возврат подтверждён через 6.0 с", report)
                    self.assertIn("1280 × 720 → 1920 × 1080", report)
                    self.assertIn("[Имитация]", report)
                if plan.preset == "custom":
                    self.assertIn("4/4 проб · 0.8 с", report)
                    self.assertIn("Edge 130.0.1", report)
                    self.assertNotIn("Сайт Discord", report)

    def test_discord_loss_survives_restore_and_does_not_count_as_simulation(self) -> None:
        run = trial(Plan("custom", 1, ("discord", "listen", "simulation")))
        run.probe(Probe("discord", 0, 0.2, "ok"))
        run.manual("simulation", "simulate")
        run.tick(5)
        self.assertEqual(run.tasks["listen"].failures, 0)
        run.manual("listen", "fail")
        run.tick(13)
        run.manual("listen", "restore")
        run.tick(30)
        run.probe(Probe("discord", 30, 30.1, "ok"))
        run.finish(60)
        run.manual("listen", "confirm")
        self.assertEqual(run.verdict, "Обнаружены сбои")
        self.assertEqual(run.tasks["discord"].failures, 0)
        self.assertIn("резерв YouTube был выключен", run.report())
        self.assertIn("обрыв в режиме «Беречь Discord»", run.report())
        self.assertIn("Восстановление через 8.0 с", run.report())
        self.assertIn("Восстановление через 5.0 с", run.report())

    def test_cancellation_preserves_local_evidence_and_seals_report(self) -> None:
        run = trial(Plan("custom", 2, ("youtube", "listen", "messages")))
        run.tick(10)
        run.manual("listen", "fail")
        run.probe(Probe("youtube", 1, 3, "failed", "https://private.invalid"))
        run.finish(16, cancelled=True)
        snapshot = run.report()
        self.assertIn("неполный отчёт", snapshot)
        self.assertIn("Возврат не подтверждён", snapshot)
        self.assertNotIn("private", snapshot)
        run.manual("listen", "restore")
        run.manual("messages", "confirm")
        run.probe(Probe("youtube", 31, 33, "ok"))
        run.finish(120)
        self.assertEqual(run.report(), snapshot)
        with TemporaryDirectory() as folder:
            out = Path(folder) / "отчёт.txt"
            write_report(out, "старый")
            with patch.object(Path, "replace", side_effect=OSError), self.assertRaises(OSError):
                write_report(out, snapshot)
            self.assertEqual(out.read_text("utf-8-sig"), "старый")
            write_report(out, snapshot)
            self.assertEqual(out.read_text("utf-8-sig"), snapshot)
            self.assertEqual(list(out.parent.iterdir()), [out])

    def test_incomplete_tasks_and_sleep_never_pass(self) -> None:
        run = trial(Plan("custom", 1, ("simulation",)))
        run.manual("simulation", "simulate")
        run.tick(5)
        run.tick(30)
        run.finish(60)
        self.assertEqual(run.verdict, "Только имитация")
        run = trial(Plan("custom", 1, ("messages",)))
        run.manual("messages", "confirm")
        run.finish(60)
        self.assertIn("Пропуск наблюдений", run.report())
        self.assertEqual(run.verdict, "Не завершено")
        run = trial(Plan("custom", 1, ("youtube",)))
        run.tick(30)
        for t in (0, 2, 4):
            run.probe(Probe("youtube", t, t + 1, "ok"))
        run.probe(Probe("youtube", 30, 31, "missing"))
        run.finish(60)
        self.assertEqual(run.verdict, "Не завершено")
        self.assertIn("1/2 проб", run.report())

    def test_player_observation_gaps_resets_and_stalls(self) -> None:
        run = trial(Plan("custom", 1, ("video", "stable", "quality")))
        run.player(0, screen(0))
        run.player(2, screen(2))
        run.player(2, screen(82))
        run.player(3, Playback())
        run.player(15, screen(90))
        run.route(True)
        run.player(17, screen(0), backup=True)
        run.player(
            19,
            Playback(720, 1280, waits=1, waiting_ms=450, frames=38, stream="s12345678"),
            backup=True,
        )
        run.tick(30)
        run.finish(60)
        self.assertFalse(run.complete("quality"))
        self.assertEqual(run.tasks["video"].observed, 4)
        self.assertEqual(run.video.stalls, 1)
        self.assertEqual(run.video.waiting, 450)
        self.assertEqual(run.verdict, "Не завершено")
        self.assertIn("Резерв включён", run.report())

    def test_seek_in_progress_temporarily_hides_stream_identity(self) -> None:
        run = trial(Plan("custom", 1, ("seek", "video")))
        run.player(0, screen(38))
        run.player(2, Playback(720, 1280, seeks=1, frames=1160))
        run.player(4, screen(42))
        self.assertTrue(run.complete("seek"))
        self.assertIn("После перемотки · 180 мс", run.report())
        self.assertIn("Данные плеера вернулись через 2.0 с", run.report())
        self.assertEqual(run.tasks["video"].observed, 0)
        run.player(6, screen(44))
        self.assertEqual(run.tasks["video"].observed, 2)
        self.assertNotIn("s12345678", run.report())

    def test_plan_validation(self) -> None:
        for minutes, tasks in (
            (0, ("video",)),
            (241, ("video",)),
            (5, ()),
            (2, ("video", "video")),
            (1, ("other",)),
        ):
            with self.assertRaises(ValueError):
                Plan("custom", minutes, tasks)
        with self.assertRaises(ValueError):
            Plan("10", 10, ("listen",))
        with self.assertRaises(ValueError):
            Plan("custom", 1, ("listen",), browser_version="user@home")

    def test_timeout_recovery_without_leaking_request_details(self) -> None:
        run = trial(Plan("custom", 1, SITES))
        run.probe(Probe("youtube", 1, 4, "failed", stage="Согласование TLS"))
        run.probe(Probe("discord", 1, 1.1, "ok", stage="https://example.invalid/token"))
        run.tick(30)
        for key in SITES:
            run.probe(Probe(key, 30, 31, "ok"))
        run.finish(60)
        self.assertEqual(run.verdict, "Обнаружены сбои")
        self.assertEqual(run.tasks["discord"].failures, 0)
        self.assertIn("Согласование TLS", run.report())
        self.assertIn("Восстановление через 27.0 с", run.report())
        self.assertNotIn("token", run.report())

    def test_observation_pauses_and_sparse_frames_invalidate_success(self) -> None:
        run = trial(Plan("custom", 1, ("stable",)))
        for t in range(0, 61, 2):
            run.tick(t)
            run.player(t, Playback(720, 1280, frames=t, dropped=0))
        run.finish(60)
        self.assertEqual(run.video.peak, 0)
        self.assertEqual(run.verdict, "Не завершено")
        run = trial(Plan("custom", 1, ("video",)))
        for t in range(0, 61, 2):
            run.tick(t)
            if t == 10:
                run.engine(False)
            elif t == 12:
                run.engine(True)
            if t != 24:
                run.player(t, screen(t))
        run.finish(60)
        self.assertEqual(run.verdict, "Не завершено")
        self.assertIn("основной профиль не готов", run.report())


class SamplerTests(unittest.TestCase):
    def test_site_limits_and_disabled_scopes(self) -> None:
        cfg = Settings(
            mode="zapret", flow_profile=MODE, flurux_options=Policy(discord=False).encode()
        )
        plan = Plan("custom", 1, SITES)
        run = trial(plan)
        monitor = Monitor(plan, cfg, run, start=0)
        limited = Reading("YouTube", "IPv4", "Не измерено", "—", "private", limited=True)
        with (
            patch("route_manager.flurux_checks._measure", return_value=limited) as measure,
            patch("route_manager.stability_run.monotonic", return_value=1),
        ):
            self.assertEqual(service_home(cfg, "discord", monitor.stop).status, "Пропущено")
            with self.assertRaises(ValueError):
                service_home(cfg, "external", monitor.stop)
            monitor.poll(0, ready=False)
            self.assertFalse(monitor.workers)
            monitor.poll(1)
            monitor.workers["youtube"].join(3)
            monitor.poll(2)
            monitor.poll(30)
            self.assertTrue(monitor.poll(60))
            measure.assert_called_once()
            self.assertEqual(measure.call_args.args[1], "https://www.youtube.com/")
        self.assertIn("HTTP 429", run.report())
        self.assertIn("Выключено в профиле", run.report())
        self.assertNotIn("private", run.report())
        self.assertEqual(monitor.blocked, set(SITES))

    def test_cancel_in_flight_and_no_duplicate_workers(self) -> None:
        plan = Plan("custom", 2, ("youtube",))
        run = trial(plan)
        cfg = Settings(mode="zapret", flow_profile=MODE)
        monitor = Monitor(plan, cfg, run, start=0)
        entered = threading.Event()

        def delayed(settings: Settings, key: str, stop: threading.Event) -> Reading:
            entered.set()
            stop.wait(4)
            return Reading("YouTube", "IPv4", "Успешно", "—", "")

        with (
            patch("route_manager.stability_run.service_home", side_effect=delayed) as check,
            patch("route_manager.stability_run.monotonic", side_effect=[0.0, 36.0]),
        ):
            monitor.poll(0)
            self.assertTrue(entered.wait(2))
            monitor.poll(30)
            monitor.stop.set()
            monitor.workers["youtube"].join(3)
            self.assertTrue(monitor.poll(31))
            check.assert_called_once()
        self.assertFalse(run.tasks["youtube"].slots)
