"""Round-trip the sanitized HTTPS archive without a route controller."""

import json
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.engine_metrics import EngineReading
from route_manager.flurux_archive import MAX_BYTES, decode, encode, read_report, save_report
from route_manager.flurux_checks import Measurement, Reading, network_marker
from route_manager.flurux_memory import HistoryDecision
from route_manager.flurux_review import Candidate, Observation, SelectionReport
from route_manager.flurux_service_report import ReviewScope, ServiceRun, ServiceSample
from route_manager.flurux_tasks import OPTIONAL, UNKNOWN, TaskProfile, defaults, task_lines
from route_manager.flurux_timeline import (
    MAX_STEPS,
    EngineUsage,
    Probe,
    Recorder,
    Step,
    Timeline,
    timed,
)


class ArchiveTests(unittest.TestCase):
    def setUp(self) -> None:
        self.folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.folder / "report.json"
        yt = Observation("YouTube", 3, 3, 100, "")
        chat = Observation("Discord", 2, 3, 40, "тайм-аут")
        active = Candidate("split", "Подбор", (yt, chat))
        fast = Candidate(
            "overlap",
            "Подбор",
            (replace(chat, passed=3, last_failure=""), replace(yt, slowest_ms=25)),
        )
        checked = Candidate(
            "split", "После запуска", (yt, replace(chat, passed=3, last_failure=""))
        )
        self.report = SelectionReport(
            "2026-01-02 12:05:01", "split", "Все сайты ответили", (active, fast, checked), (), True
        )

    def test_task_evidence_is_separate_from_selection_and_network_probes(self) -> None:
        profile = TaskProfile(("YouTube", "Discord"), UNKNOWN, UNKNOWN, self.report.timestamp)
        self.assertEqual(defaults(self.report).sites, profile.sites)
        good = ServiceSample("Сайт · Discord", "IPv4", "Успешно", "", 18, None, None, None)
        rows = (
            good,
            replace(good, task="Видео · превью"),
            replace(good, task="Видео · сегмент 1/2"),
            replace(good, task="STUN · голосовой порт", loss10=0),
            replace(good, task="HTTP/3 · YouTube"),
            replace(good, task="Сайт · YouTube", status="Сбой", stage="Согласование TLS", ms=None),
        )
        measured = replace(
            self.report, services=ServiceRun("2026-01-02 12:06:02", rows), profile=profile
        )
        text = "\n".join(task_lines(measured))
        self.assertIn("выполнено 1 из 4 · со сбоями 1 · нет данных 2", text)
        self.assertIn("Согласование TLS", text)
        self.assertIn("12:06:02", text)
        self.assertIn("Звонок · нет оценки пользователя", text)
        self.assertIn("Видео · нет оценки пользователя", text)
        confirmed = replace(
            measured, profile=replace(profile, video="Есть остановки", voice="Слышно обоих")
        )
        self.assertIn("выполнено 2 из 4 · со сбоями 2 · нет данных 0", task_lines(confirmed)[0])
        for priority in ("YouTube", "Discord", "Все сайты"):
            self.assertEqual(
                confirmed.recommendation(priority), self.report.recommendation(priority)
            )
            raw = encode(confirmed, priority)
            self.assertIn(b"flurux.https-review/4", raw)
            self.assertEqual(decode(raw), (confirmed, priority))
            self.assertIn("Звонок · пользователь · Слышно обоих", confirmed.text(priority))

    def test_task_summary_keeps_family_mismatches_and_unknowns_visible(self) -> None:
        ipv4 = ServiceSample("Сайт · YouTube", "IPv4", "Успешно", "", 12, None, None, None)
        profile = TaskProfile(("YouTube",), OPTIONAL, OPTIONAL, self.report.timestamp)
        for result, stage, expected in (
            ("Пропущено", "", "нет данных 1"),
            ("Не измерено", "DNS", "нет данных 1"),
            ("Сбой", "HTTP 429", "нет данных 1"),
            ("Сбой", "HTTP 403", "со сбоями 1"),
            ("Успешно", "", "выполнено 1 из 1"),
        ):
            with self.subTest(result=result, stage=stage):
                ipv6 = replace(ipv4, family="IPv6", status=result, stage=stage, ms=None)
                run = ServiceRun(self.report.timestamp, (ipv4, ipv6))
                lines = task_lines(replace(self.report, services=run, profile=profile))
                self.assertIn(expected, lines[0])
                self.assertIn("IPv4", lines[1])
                self.assertIn("IPv6", lines[1])
        self.assertIn("выполнено 2 из 2", task_lines(self.report)[0])
        missing = replace(self.report, profile=replace(profile, sites=("Свой сайт",)))
        self.assertIn("нет данных 1", task_lines(missing)[0])
        self.assertEqual(
            task_lines(replace(self.report, profile=replace(profile, sites=()))),
            ["Задачи не выбраны."],
        )

    def test_dropped_trials_do_not_prove_access(self) -> None:
        for result, selected in (
            ("Сеть изменилась. Замеры недействительны", ""),
            ("Подбор отменён", ""),
            ("Прежний метод без подтверждения", "split"),
        ):
            with self.subTest(result=result):
                report = replace(self.report, selected=selected, result=result, comparable=False)
                self.assertIn("нет данных 2", task_lines(report)[0])
                profile = replace(defaults(report), updated=report.timestamp)
                with self.assertRaises(ValueError):
                    encode(replace(report, profile=profile), "Все сайты")
        skipped = replace(self.report, candidates=(), skipped=("YouTube · HTTP 429",))
        self.assertIn("HTTP 429", task_lines(skipped)[1])

    def test_task_archive_accepts_only_fixed_choices_and_recomputes_totals(self) -> None:
        report = replace(
            self.report,
            profile=TaskProfile(("Discord",), "Без остановок", "Нет звука", self.report.timestamp),
            timeline=Timeline("Подключение", 40, (), False),
        )
        raw = encode(report, "Discord")
        self.assertEqual(decode(raw), (report, "Discord"))
        for key, invalid in (
            ("voice", "user@example.invalid"),
            ("video", "https://private.invalid"),
            ("updated", "not a date"),
            ("sites", ["YouTube", "YouTube"]),
            ("sites", ["private.invalid"]),
            ("sites", [True]),
            ("voice", {}),
            ("score", 10),
        ):
            doc = json.loads(raw)
            doc["report"]["profile"][key] = invalid
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                decode(json.dumps(doc).encode())
        with self.assertRaises(ValueError):
            decode(raw.replace(b"review/4", b"review/3"))

    def test_history_explanation_is_portable_and_rejects_private_or_inconsistent_fields(
        self,
    ) -> None:
        report = replace(
            self.report,
            history=HistoryDecision("expired", write="saved"),
            timeline=Timeline("Подключение", 180, (), False),
        )
        raw = encode(report, "Все сайты")
        self.assertIn(b"flurux.https-review/5", raw)
        self.assertEqual(decode(raw), (report, "Все сайты"))
        self.assertIn("не менее 24 часов", report.text("Все сайты"))
        self.assertIsNone(decode(encode(self.report, "Discord"))[0].history)
        for key, invalid in (
            ("reason", "network-name"),
            ("reason", "recovery"),
            ("reason", "unknown_network"),
            ("check", "verified"),
            ("check", "my.domain"),
            ("check", []),
            ("write", "partial"),
            ("write", "secret"),
            ("key", "a" * 64),
        ):
            doc = json.loads(raw)
            doc["report"]["history"][key] = invalid
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                decode(json.dumps(doc).encode())
        with self.assertRaises(ValueError):
            decode(raw.replace(b"review/5", b"review/4"))
        with self.assertRaises(ValueError):
            encode(replace(report, timeline=None), "YouTube")

    def test_elapsed_clock_counts_a_parallel_round_once_and_restarts(self) -> None:
        values = [0, 10, 110, 130, 150, 170, 90000, 90010]
        with patch(
            "route_manager.flurux_timeline.monotonic_ns",
            side_effect=[v * 1_000_000 for v in values],
        ):
            recorder = Recorder("Подключение")
            with timed(recorder, "Первая проба", "split") as probes:
                probes.extend([Probe("YouTube", "IPv4", "", 90), Probe("Discord", "IPv6", "", 85)])
            with self.assertRaises(TimeoutError), timed(recorder, "Повторная проба", "split"):
                raise TimeoutError("secret.invalid")
            timeline = recorder.finish()
            resumed = Recorder("Восстановление").finish()
        self.assertEqual(timeline.duration_ms, 170)
        self.assertEqual(timeline.steps[0].duration_ms, 100)
        self.assertEqual(timeline.steps[1].start_ms, 130)
        self.assertIn("№2", timeline.summary())
        cost = "\n".join(timeline.cost_lines())
        self.assertIn("HTTPS 120 мс · вне этапов 50 мс", cost)
        self.assertIn("Дольше всего · №1", cost)
        self.assertIn("успешно 2 из 2", cost)
        self.assertIn("Прервано этапов 1", cost)
        self.assertNotIn("secret", repr(timeline))
        self.assertEqual(resumed.duration_ms, 10)
        self.assertFalse(resumed.steps)
        self.assertIn("Нет записанных этапов", resumed.cost_lines()[0])

    def test_engine_samples_follow_ready_launches_and_validate_on_replay(self) -> None:
        steps = (
            Step(0, 4, "Поиск адресов", "", "", (Probe("Discord", "IPv4", "", None),)),
            Step(5, 5, "Запуск метода", "split", "ошибка", ()),
            Step(11, 20, "Запуск метода", "overlap", "", ()),
            Step(32, 20, "Запуск выбранного метода", "split", "", ()),
        )
        timeline = Timeline("Подключение", 55, steps, False)
        engine = (EngineUsage(3, 1210, 4000, 5120, 9), EngineUsage(4, 2030, None, 4096, 5))
        report = replace(self.report, timeline=timeline, engine=engine)
        raw = encode(report, "Discord")
        self.assertIn(b"flurux.https-review/6", raw)
        self.assertEqual(decode(raw), (report, "Discord"))
        view = report.text("Discord")
        self.assertIn("DNS 4 мс · запуски 45 мс · вне этапов 6 мс", view)
        self.assertNotIn("Пробы HTTPS", view)
        self.assertIn("готово 2 из 3", view)
        self.assertIn("CPU 7.2 мс · пик памяти 5.0 МиБ · чтений 14", view)
        self.assertIn("работа нет замера", view)
        self.assertIn("с замером работы 1", view)
        self.assertNotIn("пик памяти", replace(report, engine=None).text("Discord"))
        single = replace(timeline, origin="Восстановление")
        self.assertIn("готово 2 из 3 · перезапусков маршрута 1", "\n".join(single.cost_lines()))
        no_route = replace(single, steps=steps[:-1])
        self.assertIn("готово 1 из 2 · перезапусков маршрута 0", "\n".join(no_route.cost_lines()))
        for key, invalid in (
            ("step", 1),
            ("step", 2),
            ("step", 4),
            ("step", 5),
            ("step", True),
            ("reads", -1),
            ("reads", 2**64),
            ("start_us", None),
            ("work_us", 0.5),
            ("peak_kib", 0),
            ("peak_kib", 2**32),
            ("pid", 123),
            ("path", "private.exe"),
        ):
            doc = json.loads(raw)
            doc["report"]["engine"][0][key] = invalid
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                decode(json.dumps(doc).encode())
        for invalid_report in (
            replace(report, engine=()),
            replace(report, timeline=None),
            replace(report, engine=engine[::-1]),
        ):
            with self.assertRaises(ValueError):
                encode(invalid_report, "Discord")

    def test_missing_and_unrecorded_starts_cannot_receive_stop_counters(self) -> None:
        recorder = Recorder("Восстановление")
        start = EngineReading("secret", True, 100, 1.2345, 1024, 4)
        work = EngineReading("secret", False, 300, 0, 2048, 12)
        recorder.measure(work)
        with self.assertRaises(OSError), timed(recorder, "Запуск метода", "split"):
            recorder.measure(start)
            raise OSError
        with timed(recorder, "Запуск метода", "split"):
            recorder.measure(start)
        recorder.measure(work)
        recorder.measure(work)
        with timed(recorder, "Запуск метода", "split"):
            pass
        recorder.measure(work)
        for _ in range(MAX_STEPS):
            with timed(recorder, "Запуск метода", "split"):
                recorder.measure(start)
            recorder.measure(work)
        timeline = recorder.finish()
        self.assertTrue(timeline.truncated)
        self.assertEqual(len(recorder.engine), MAX_STEPS - 2)
        self.assertEqual(
            recorder.engine[0], EngineUsage(2, round(start.cpu_ms * 1000), 0, 2048, 16)
        )
        self.assertEqual(recorder.engine[-1].step, MAX_STEPS)
        report = replace(self.report, timeline=timeline, engine=tuple(recorder.engine))
        self.assertNotIn("вне этапов", report.text("Discord"))
        self.assertIn("только записанные этапы", report.text("Discord"))
        self.assertIn("работа 0.0 мс", report.text("Discord"))
        self.assertNotIn(b"secret", encode(report, "Discord"))

    def test_timeline_archive_rejects_invalid_order_and_private_fields(self) -> None:
        first = Step(0, 10, "Поиск адресов", "", "", (Probe("Свой сайт", "IPv4", "", None),))
        last = Step(11, 19, "Первая проба", "split", "", (Probe("Свой сайт", "IPv4", "", 17),))
        timeline = Timeline("Подключение", 31, (first, last), False)
        report = replace(self.report, timeline=timeline)
        raw = encode(report, "Discord")
        self.assertEqual(decode(raw), (report, "Discord"))
        self.assertIn(b"flurux.https-review/3", raw)
        for key, invalid in (
            ("start_ms", 9),
            ("start_ms", True),
            ("duration_ms", -1),
            ("duration_ms", 21),
            ("phase", "private.invalid"),
            ("interruption", "error details"),
            ("method", "unknown"),
            ("ip", "192.0.2.1"),
            ("probes", [{"private": "secret"}]),
        ):
            doc = json.loads(raw)
            doc["report"]["timeline"]["steps"][1][key] = invalid
            with self.subTest(key=key, invalid=invalid), self.assertRaises(ValueError):
                decode(json.dumps(doc).encode())
        recorder = Recorder("Восстановление")
        for _ in range(MAX_STEPS + 3):
            with timed(recorder, "Первая проба", "split") as probes:
                probes.append(Probe("YouTube", "IPv4", "тайм-аут", None))
        clipped = recorder.finish()
        self.assertTrue(clipped.truncated)
        self.assertEqual(len(clipped.steps), MAX_STEPS)
        self.assertIn("показано начало", clipped.summary())
        self.assertLess(len(encode(replace(report, timeline=clipped), "Discord")), MAX_BYTES)

    def test_service_measurements_roundtrip_without_targets_or_route_identity(self) -> None:
        scope = ReviewScope.for_networks((b"private network", b"private network"))
        assert scope
        secret = "https://private.invalid/media?user=secret"
        site = Measurement(b"private target", scope.marker, ms=27.6)
        rows = [
            Reading("Сайт · Discord", "IPv4", "Успешно", secret, secret, measurement=site),
            Reading("HTTP/3 · YouTube", "IPv6", "Не измерено", "DNS", secret),
            Reading("Видео · превью", "IPv4", "Успешно", secret, secret, measurement=site),
            Reading(
                "Видео · сегмент 1/2",
                "IPv6",
                "Успешно",
                secret,
                secret,
                measurement=replace(site, mbps=40.14),
            ),
            Reading(
                "Видео · сегмент 2/2",
                "IPv6",
                "Сбой",
                "HTTP 403",
                secret,
                measurement=replace(site, ms=None),
            ),
            Reading(
                "Голос · STUN",
                "IPv4",
                "Частично",
                secret,
                secret,
                measurement=replace(site, loss=25, jitter=0),
                voice_in_scope=False,
            ),
        ]
        series = scope.collect(rows)
        assert series
        original = self.report
        report = replace(original, services=series)
        legacy = encode(original, "Discord")
        self.assertIn(b"flurux.https-review/1", legacy)
        self.assertNotIn(b'"services"', legacy)
        self.assertIsNone(decode(legacy)[0].services)
        raw = encode(report, "Discord")
        self.assertIn(b"flurux.https-review/2", raw)
        restored, priority = decode(raw)
        self.assertEqual(priority, "Discord")
        self.assertEqual(restored, report)
        self.assertEqual(original.recommendation(priority), restored.recommendation(priority))
        text = restored.text(priority)
        for expected in (
            "успешно 3 из 5",
            "без измерения 1",
            "потери 25%",
            "джиттер 0 мс",
            "40.1 Мбит/с",
            "HTTP 403",
            "STUN · контроль UDP",
            "DNS",
            "28 мс",
        ):
            self.assertIn(expected, text)
        for forbidden in ("private", "secret", scope.marker.hex(), "target", "network"):
            self.assertNotIn(forbidden, text)
            self.assertNotIn(forbidden.encode(), raw)
        for invalid in (
            raw.replace(b'"ms": 28', b'"ms": true', 1),
            raw.replace(b'"loss10": 250', b'"loss10": 1001', 1),
            raw.replace(b'"stage": "DNS"', b'"stage": "secret.invalid"'),
            raw.replace(b'"family": "IPv6"', b'"family": ["IPv6"]', 1),
            raw.replace(b'"task":', b'"target":"private","task":', 1),
            raw.replace(b"review/2", b"review/1"),
        ):
            with self.subTest(value=invalid[-80:]), self.assertRaises(ValueError):
                decode(invalid)

    def test_incomplete_or_ambiguous_networks_are_not_linked(self) -> None:
        for networks in ((), (b"",), (b"a", b"b"), (b"a", b"")):
            self.assertIsNone(ReviewScope.for_networks(networks))
        scope = ReviewScope.for_networks((b"a",))
        assert scope
        self.assertIsNot(scope, ReviewScope.for_networks((b"a",)))
        m = Measurement(b"site", scope.marker, 42)
        row = Reading("Сайт · Discord", "IPv4", "Успешно", "", "", measurement=m)
        self.assertIsNotNone(scope.collect([row]))
        for case in (
            [],
            [row, row],
            [replace(row, name="private.example")],
            [replace(row, measurement=None)],
            [replace(row, measurement=None, status="Пропущено")],
            [
                row,
                replace(
                    row, family="IPv6", status="Пропущено", measurement=None, route_changed=True
                ),
            ],
            [
                row,
                replace(row, family="IPv6", measurement=replace(m, network=network_marker(b"b"))),
            ],
            [replace(row, measurement=replace(m, network=b""))],
        ):
            with self.subTest(case=case):
                self.assertIsNone(scope.collect(case))

    def test_replay_cannot_drop_a_working_site_or_prefer_order(self) -> None:
        original = self.report
        active, fast, checked = original.candidates
        self.assertIn("Всего успешных проб — 6 против 5", original.recommendation("YouTube"))
        damaged = replace(
            fast, tasks=(replace(fast.tasks[0], passed=1, last_failure="тайм-аут"), fast.tasks[1])
        )
        other = replace(original, candidates=(active, damaged, checked))
        self.assertIn("для Discord", other.recommendation("YouTube"))
        self.assertNotIn("Для следующей проверки", other.recommendation("YouTube"))
        same = replace(original, candidates=(active, replace(active, method="overlap"), checked))
        self.assertIn("равных", same.recommendation("Все сайты"))
        for report in (original, other, same):
            save_report(self.path, report, "Discord")
            self.assertEqual(read_report(self.path), (report, "Discord"))

    def test_malformed_untrusted_files_are_rejected(self) -> None:
        raw = encode(self.report, "Все сайты")
        for invalid in (
            b"[",
            b"\xff",
            b"",
            b"[" * 4000,
            b" " * (MAX_BYTES + 1),
            b'{"format":"other",' + raw[1:],
            b'{"action":"start",' + raw[1:],
            raw.replace(b'"passed": 3', b'"passed": true', 1),
            raw.replace(b'"passed": 3', b'"passed": 4', 1),
            raw.replace(b'"slowest_ms": 100', b'"slowest_ms": NaN', 1),
            raw.replace(b'"slowest_ms": 100', b'"slowest_ms": -1', 1),
            raw.replace(b'"comparable": true', b'"comparable": false'),
            raw.replace(b"2026-01-02", b"2026-02-31"),
            raw.replace(b'"split"', b'"secret.invalid"'),
            raw.replace(b"Discord", b"private.domain"),
            raw.replace(b'"last_failure": ""', b'"last_failure": "private"', 1),
            raw.replace(b"flurux.https-review/1", b"flurux.https-review/99"),
        ):
            with self.subTest(sample=invalid[:45]), self.assertRaises(ValueError):
                decode(invalid)
        record = json.loads(raw)
        record["report"]["candidates"].pop()
        with self.assertRaises(ValueError):
            decode(json.dumps(record).encode())

    def test_no_private_or_incomplete_data_replaces_previous_file(self) -> None:
        self.path.write_bytes(b"original")
        with self.assertRaises(ValueError):
            save_report(self.path, replace(self.report, result="secret"), "YouTube")
        with patch.object(Path, "replace", side_effect=PermissionError), self.assertRaises(OSError):
            save_report(self.path, self.report, "Discord")
        self.assertEqual(self.path.read_bytes(), b"original")
        self.assertEqual(list(self.folder.iterdir()), [self.path])
        with self.assertRaises(ValueError):
            save_report(self.path.with_suffix(".exe"), self.report, "Discord")
        self.path.write_bytes(b"x" * (MAX_BYTES + 1))
        with self.assertRaises(ValueError):
            read_report(self.path)
