"""Offline service checks for the pinned profile. No driver or external network required."""

import socket
import sys
import threading
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import Settings  # noqa: E402
from route_manager.flurux_checks import (  # noqa: E402
    Checks,
    Reading,
    check_labels,
    service_checks,
    voice_port,
)
from route_manager.flurux_comparison import compare, comparison_summary  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402
from route_manager.flurux_runtime import sample  # noqa: E402

V4 = "192.0.2.2"
V6 = "2001:db8::2"
LINKS = "https://a.googlevideo.com/s1?token=private https://a.googlevideo.com/s2?token=private"


def settings(p: Policy = Policy()) -> Settings:
    """Simulate an active combined profile with both firm domain and IP exclusions."""
    return Settings(
        mode="both",
        flow_profile=MODE,
        flurux_options=p.encode(),
        exclude_domains="skip.googlevideo.com",
        exclude_ips="192.0.2.1 2001:db8::1",
    )


class LocalComparisonTests(TestCase):
    def test_real_udp_pair_reports_loss_recovery_without_leaking_the_endpoint(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))
            server.settimeout(4)
            address = f"127.0.0.1:{server.getsockname()[1]}"
            options = Checks(web=False, voice=True, udp=address, family="ipv4")
            requests = []

            def respond() -> None:
                for i in range(8):
                    request, peer = server.recvfrom(256)
                    requests.append(request)
                    if i != 1:
                        server.sendto(b"\x01\x01" + request[2:], peer)

            worker = threading.Thread(target=respond, daemon=True)
            worker.start()
            stop = threading.Event()
            cfg = settings()
            baseline = tuple(service_checks(cfg, options, stop))
            latest = list(service_checks(cfg, options, stop))
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertEqual(len(requests), 8)
            pairs = compare(baseline, latest)
            self.assertIn("25% → 0%", pairs[0].detail)
            self.assertIn("A 0/1 → B 1/1", comparison_summary(pairs))
            self.assertNotIn(address, repr((baseline, latest, pairs)))


class ServiceTests(TestCase):
    def setUp(self) -> None:
        self.stop = threading.Event()
        self.dns = self.enterContext(patch("route_manager.probe_scope.socket.getaddrinfo"))
        self.dns.return_value = [
            (0, 0, 0, "", (ip, 443)) for ip in ("192.0.2.1", V4, "2001:db8::1", V6)
        ]
        self.h3 = self.enterContext(
            patch("route_manager.flurux_checks.http3_available", return_value=True)
        )
        self.output = self.enterContext(
            patch(
                "route_manager.diagnostics.output", return_value=(0, "200|0.08|600|900|2|text/html")
            )
        )
        self.stun = self.enterContext(
            patch("route_manager.flurux_checks.stun", return_value=(45, 4, 0))
        )

    def read(self, options: Checks, cfg: Settings | None = None) -> list[Reading]:
        """Run one frozen snapshot and collect its rows."""
        return list(service_checks(cfg or settings(), options, self.stop))

    def test_progress_lists_real_rows_without_exposing_targets_or_making_requests(self) -> None:
        for media in ("", LINKS):
            options = Checks(video=True, media=media, voice=True, quic=True, family="split")
            self.output.reset_mock()
            self.stun.reset_mock()
            self.dns.reset_mock()
            labels = check_labels(options.validate(settings()), options)
            self.output.assert_not_called()
            self.stun.assert_not_called()
            self.dns.assert_not_called()
            self.assertNotIn("private", str(labels))
            self.assertNotIn("googlevideo", str(labels))
            self.assertNotIn(options.udp, str(labels))
            rows = self.read(options)
            self.assertEqual(labels, tuple(f"{r.name} · {r.family}" for r in rows))

    def test_family_pinning_same_destinations_no_proxy_or_redirects(self) -> None:
        self.output.side_effect = [
            (0, f"200|0.1|2048|700|{v}|text/html; charset=utf-8") for v in ("2", "3") * 4
        ]
        rows = self.read(Checks(quic=True, family="split"))
        self.assertEqual(len(rows), 8)
        self.assertEqual(self.dns.call_count, 4)
        for i, (row, call) in enumerate(zip(rows, self.output.call_args_list, strict=True)):
            args = call.args[0]
            self.assertEqual(row.status, "Успешно")
            self.assertEqual(row.family, "IPv4" if i < 4 else "IPv6")
            self.assertIn("-4" if i < 4 else "-6", args)
            self.assertEqual("--http3-only" in args, bool(i % 2))
            self.assertTrue(
                args[args.index("--resolve") + 1].endswith(":443:" + (V4 if i < 4 else f"[{V6}]"))
            )
            self.assertNotIn("--location", args)
            self.assertEqual(args[args.index("--proxy") + 1], "")
            self.assertNotIn("--insecure", args)

    def test_http3_requires_real_support_negotiation_and_correct_udp_port(self) -> None:
        opts = Checks(web=False, quic=True)
        self.h3.return_value = False
        self.assertEqual({r.status for r in self.read(opts)}, {"Не измерено"})
        self.h3.return_value = True
        self.assertEqual(
            {r.status for r in self.read(opts, settings(Policy(udp="8443")))}, {"Пропущено"}
        )
        self.output.assert_not_called()
        self.dns.assert_not_called()
        rows = self.read(opts, settings(Policy(tcp="8443")))
        self.assertTrue(all(r.status == "Сбой" and "HTTP/3" in r.detail for r in rows))
        self.assertEqual(self.output.call_count, 2)

    def test_dns_failure_is_local_and_second_address_is_only_for_connection_errors(self) -> None:
        self.dns.side_effect = [socket.gaierror("unknown"), self.dns.return_value]
        self.output.side_effect = [(7, ""), (0, "200|0.12|4096|500|2|text/html")]
        rows = self.read(Checks())
        self.assertEqual(rows[0].value, "DNS")
        self.assertEqual(rows[1].family, "IPv6")
        self.assertIn("Второй адрес", rows[1].detail)
        self.assertEqual(rows[1].status, "Успешно")
        self.dns.side_effect = None
        self.output.side_effect = [(60, ""), (35, "")]
        rows = self.read(Checks())
        self.assertIn("Сертификат", rows[0].detail)
        self.assertIn("TLS", rows[1].detail)

    def test_two_timeouts_keep_distinct_families_stages_and_limits(self) -> None:
        self.output.side_effect = [
            (28, "0.035|0|6.001\n000|0|0|0|0|"),
            (28, "0.042|0.092|6.002\n000|0|0|0|0|"),
            (0, "0.02|0.07|0.1\n200|0.08|400|900|2|text/html"),
        ]
        youtube, discord = self.read(Checks())
        self.assertEqual((youtube.status, discord.status), ("Сбой", "Успешно"))
        first, second = youtube.detail.splitlines()
        for part in ("Первый адрес", "IPv4", "лимит 6 с", "DNS", "Согласование TLS", "TCP 35 мс"):
            self.assertIn(part, first)
        for part in ("Второй адрес", "IPv6", "лимит 6 с", "Ожидание первого байта", "TLS 92 мс"):
            self.assertIn(part, second)
        self.assertIn("первый байт 80 мс", discord.detail)
        self.assertEqual(self.output.call_count, 3)
        for private in (V4, V6, "www.youtube.com"):
            self.assertNotIn(private, repr(youtube))

    def test_partial_body_and_unknown_timing_do_not_count_as_success(self) -> None:
        cfg = settings(Policy(discord=False))
        for raw, expected in (
            ("0|0|6\n000|0|0|0|0|", "Подключение TCP"),
            ("0.01|0.06|6\n200|0.07|32|5|2|text/html", "Загрузка ответа"),
            ("0.01|0.06|6\n200|0.07|0|0|2|text/html", "Загрузка ответа"),
            ("NaN|0|6\n000|0|0|0|0|", "Этап не определён"),
            ("0.2|0.01|6\n000|0|0|0|0|", "Этап не определён"),
            ("", "Этап не определён"),
        ):
            with self.subTest(raw=raw):
                self.output.return_value = (28, raw)
                (row,) = self.read(Checks(family="ipv4"), cfg)
                self.assertEqual((row.status, row.value), ("Сбой", expected))
                reply = sample("www.youtube.com", V4, "ipv4", self.stop)
                self.assertFalse(reply.ok)
                self.assertTrue(reply.retryable)
                self.assertIn(expected, reply.description)
                self.assertIn("лимит 4 с", reply.description)

    def test_second_success_retains_failure_and_dns_is_reused_for_quic(self) -> None:
        self.output.side_effect = [
            (28, "0|0|6\n000|0|0|0|0|"),
            (0, "0.02|0.04|0.2\n200|0.15|500|900|2|text/html"),
            (28, "0|0|6\n000|0|0|0|0|"),
            (28, "0|0|6\n000|0|0|0|0|"),
        ]
        web, quic = self.read(Checks(quic=True), settings(Policy(discord=False)))
        self.assertEqual(web.status, "Успешно")
        self.assertIn("Подключение TCP", web.detail.splitlines()[0])
        self.assertIn("код 200", web.detail.splitlines()[1])
        self.assertIn("из кэша", quic.detail)
        self.assertIn("Установка QUIC", quic.detail)
        self.assertNotIn("TCP", quic.detail)
        self.dns.assert_called_once()

    def test_dns_timeout_stays_separate_from_transport(self) -> None:
        self.dns.side_effect = TimeoutError("private")
        (row,) = self.read(Checks(), settings(Policy(discord=False)))
        self.assertEqual((row.status, row.value), ("Не измерено", "DNS"))
        self.assertIn("лимит 5 с", row.detail)
        self.assertNotIn("private", repr(row))
        self.output.assert_not_called()

    def test_429_with_stalled_body_blocks_retries_and_non_html_cannot_win(self) -> None:
        self.output.return_value = (28, "0.02|0.07|6\n429|0.09|50|0|2|text/html")
        web, quic = self.read(Checks(quic=True), settings(Policy(discord=False)))
        self.assertTrue(web.limited)
        self.assertEqual(quic.status, "Пропущено")
        self.output.assert_called_once()
        self.assertFalse(sample("www.youtube.com", V4, "ipv4", self.stop).retryable)
        self.output.return_value = (0, "0.02|0.07|0.1\n200|0.08|600|900|2|image/jpeg")
        self.assertFalse(sample("www.youtube.com", V4, "ipv4", self.stop).ok)
        self.assertTrue(sample("example.org", V4, "ipv4", self.stop).ok)

    def test_image_does_not_prove_media_and_small_or_html_segments_fail(self) -> None:
        self.output.return_value = (0, "200|0.1|500|10|2|image/jpeg")
        rows = self.read(Checks(web=False, video=True))
        self.assertEqual([r.status for r in rows], ["Успешно", "Не измерено"])
        self.output.side_effect = [
            (0, "200|0.1|400|60|2|image/jpeg"),
            (0, "206|0.1|400|900|2|video/mp4"),
            (0, "200|0.1|262144|1048576|2|text/html"),
        ]
        rows = self.read(Checks(web=False, video=True, media=LINKS))
        self.assertIn("64 КиБ", rows[1].detail)
        self.assertIn("тип ответа", rows[2].detail)
        self.assertNotIn("private", str(rows))
        self.assertNotIn("googlevideo", str(rows))

    def test_segment_throughput_and_expired_links(self) -> None:
        self.output.side_effect = [
            (0, "200|0.1|400|60|2|image/jpeg"),
            (0, "206|0.1|262144|1048576|2|video/mp4"),
            (0, "403|0.1|0|0|2|text/html"),
        ]
        rows = self.read(Checks(web=False, video=True, media=LINKS))
        self.assertEqual(rows[1].value, "8.4 Мбит/с")
        self.assertEqual(rows[2].value, "HTTP 403")
        self.assertIn("срок", rows[2].detail)
        args = self.output.call_args_list[-1].args[0]
        self.assertIn("0-1048575", args)
        self.assertEqual(args[args.index("--max-filesize") + 1], "1048576")
        self.assertNotIn("private", str(args))
        self.assertEqual(args[-2:], ["--config", "-"])
        self.assertEqual(
            self.output.call_args.kwargs["config"],
            b'url = "https://a.googlevideo.com/s2?token=private"\n',
        )

    def test_rate_limit_stops_other_requests_to_the_same_host(self) -> None:
        self.output.return_value = (0, "429|0.1|0|0|2|text/html")
        rows = self.read(Checks(quic=True, family="split"), settings(Policy(discord=False)))
        self.assertEqual([r.status for r in rows], ["Сбой", "Пропущено", "Пропущено", "Пропущено"])
        self.output.assert_called_once()

    def test_media_and_udp_obey_host_and_network_exclusions(self) -> None:
        links = "https://skip.googlevideo.com/a https://unrelated.example/b"
        opts = Checks(web=False, video=True, voice=True, udp="192.0.2.1:50000", media=links)
        rows = self.read(
            opts, replace(settings(), exclude_domains="skip.googlevideo.com ytimg.com")
        )
        self.assertEqual(len(rows), 4)
        self.assertTrue(all(r.status == "Пропущено" for r in rows))
        self.dns.assert_not_called()
        self.output.assert_not_called()
        self.stun.assert_not_called()

    def test_stun_is_not_a_call_and_can_be_outside_voice_ports(self) -> None:
        cfg = settings(Policy(youtube=False, discord=False))
        self.stun.return_value = (77.0, 13.0, 25.0)
        (row,) = self.read(Checks(web=False, voice=True), cfg)
        self.assertEqual(self.stun.call_args.args[0].udp_host, V4)
        self.assertIn("вне голосовых портов", row.detail)
        self.assertIn("25%", row.detail)
        self.assertIn("13 мс", row.detail)
        self.assertEqual(row.status, "Частично")
        for value in (19294, 19344, 50000, 50100):
            self.assertTrue(voice_port(value))
        self.assertFalse(voice_port(19345))
        self.stun.return_value = (None, None, 100.0)
        (row,) = self.read(Checks(web=False, voice=True, udp="[2001:db8::2]:50000"), cfg)
        self.assertIn("Порт голосового правила", row.detail)
        self.assertEqual(row.family, "IPv6")
        self.assertEqual(row.status, "Сбой")
        self.output.assert_not_called()

    def test_comparison_joins_by_service_and_family_and_ignores_missing_probes(self) -> None:
        opts = Checks(family="split")
        self.output.side_effect = [
            (0, f"200|{ms / 1000}|600|900|2|text/html") for ms in (80, 90, 100, 120, 60, 120)
        ]
        with patch("route_manager.flurux_checks.route_network", return_value=b"first network"):
            baseline = tuple(self.read(opts))
        with patch("route_manager.flurux_checks.route_network", return_value=b"other network"):
            latest = self.read(Checks(family="ipv4"))
        pairs = compare(baseline, list(reversed(latest)))
        self.assertEqual([r.change for r in pairs], ["−20 мс", "+30 мс", "Нет пары", "Нет пары"])
        self.assertIn("Изменилась сеть", pairs[0].detail)
        self.assertEqual(comparison_summary(pairs), "Успешно A 2/2 → B 2/2 · Пропущено 2")
        self.assertNotIn("other network", repr(latest))
        self.assertNotIn(V4, repr(baseline))
        self.assertEqual(self.output.call_count, 6)

    def test_network_errors_on_known_targets_count_in_the_comparison(self) -> None:
        cfg = settings(Policy(discord=False))
        opts = Checks(voice=True)
        self.output.side_effect = [TimeoutError("sensitive details"), self.output.return_value]
        self.stun.side_effect = [ConnectionResetError("sensitive details"), (32, 2, 0)]
        baseline = tuple(self.read(opts, cfg))
        self.assertEqual([r.family for r in baseline], ["IPv4", "IPv4"])
        self.assertNotIn("sensitive details", repr(baseline))
        pairs = compare(baseline, self.read(opts, cfg))
        self.assertEqual([r.change for r in pairs], ["Есть ответ", "Есть ответ"])
        self.assertIn("A 0/2 → B 2/2", comparison_summary(pairs))

    def test_interrupted_route_or_cancel_does_not_count_as_a_transport_failure(self) -> None:
        self.stun.side_effect = ConnectionRefusedError()
        with patch("route_manager.flurux_checks.route_network", side_effect=[b"a", b"b"]):
            (row,) = self.read(Checks(web=False, voice=True))
        self.assertFalse(row.comparable)
        self.assertEqual(row.status, "Пропущено")

        def cancel(*args: object, **kwargs: object) -> None:
            self.stop.set()
            raise TimeoutError

        self.output.side_effect = cancel
        with self.assertRaises(InterruptedError):
            self.read(Checks())

    def test_comparison_excludes_limits_and_unsupported_and_shows_recovery(self) -> None:
        self.h3.return_value = False
        self.output.side_effect = [
            (28, ""),
            (0, "429|0.01|0|0|2|text/html"),
            (0, "200|0.12|100|10|2|text/html"),
            (0, "200|0.04|100|10|2|text/html"),
        ]
        opts = Checks(quic=True, family="ipv4")
        baseline = tuple(self.read(opts))
        pairs = compare(baseline, self.read(opts))
        self.assertEqual(
            [r.change for r in pairs], ["Есть ответ", "Нет замера", "Лимит запросов", "Нет замера"]
        )
        self.assertIn("A 0/1 → B 1/1", comparison_summary(pairs))
        self.assertEqual(pairs[2].baseline, "HTTP 429")

    def test_comparison_checks_exact_links_and_never_includes_signed_urls(self) -> None:
        opts = Checks(web=False, video=True, media=LINKS)
        cfg = replace(settings(Policy(youtube=False, custom=True)), domains="googlevideo.com")
        self.output.side_effect = [
            (0, f"206|0.05|262144|{speed}|2|video/mp4")
            for speed in (1048576, 1048576, 2097152, 2097152)
        ]
        baseline = tuple(self.read(opts, cfg))
        latest = self.read(replace(opts, media=LINKS.replace("private", "rotated", 1)), cfg)
        pairs = compare(baseline, latest)
        self.assertEqual(pairs[0].change, "Разные цели")
        self.assertEqual(pairs[1].change, "+8.4 Мбит/с")
        self.assertEqual(pairs[1].baseline, "8.4 Мбит/с")
        for private in ("rotated", "private", "googlevideo", V4):
            self.assertNotIn(private, repr((pairs, baseline, latest)))

    def test_comparison_checks_stun_endpoint_and_reports_jitter_and_loss(self) -> None:
        opts = Checks(web=False, voice=True, udp="stun.example.org:3478")
        self.stun.side_effect = [(82, 9, 25), (61, 5, 0), (105, 6, 0)]
        with patch("route_manager.flurux_checks.route_network", return_value=b""):
            baseline = tuple(self.read(opts))
            (pair,) = compare(baseline, self.read(opts))
        self.assertIn("не определила", pair.detail)
        self.assertEqual(pair.change, "−21 мс")
        self.assertEqual(pair.baseline, "82 мс · 25%")
        self.assertIn("9 → 5 мс", pair.detail)
        self.assertIn("−25 п. п.", pair.detail)
        self.assertIn("A 0/1 → B 1/1", comparison_summary([pair]))
        other = compare(baseline, self.read(replace(opts, udp="stun.example.org:50000")))
        self.assertEqual(other[0].change, "Разные цели")
        self.assertNotIn("stun.example.org", repr(other))
        self.assertIn("Нет сопоставимых", comparison_summary(other))

    def test_route_change_discards_inflight_http_and_stun_without_retrying_rate_limit(self) -> None:
        self.output.return_value = (0, "429|0.01|0|0|2|text/html")
        with patch("route_manager.flurux_checks.route_network", side_effect=[b"a", b"b"] * 2):
            rows = self.read(Checks(voice=True, quic=True), settings(Policy(discord=False)))
        self.assertEqual([r.status for r in rows], ["Пропущено"] * 3)
        self.assertTrue(rows[0].limited)
        self.assertIn("429", rows[1].detail)
        self.assertIn("изменилась сеть", rows[2].detail)
        self.assertEqual([r.route_changed for r in rows], [True, False, True])
        self.assertFalse(any(r.comparable for r in rows))
        self.output.assert_called_once()
        self.stun.assert_called_once()

    def test_validate_before_any_request(self) -> None:
        for media in (
            "https://example.org",
            "http://a.test/a https://a.test/b",
            "https://a.test/ " * 2,
            "https://user:private@a.test/a https://a.test/b",
            " ".join(f"https://a.test/{i}" for i in range(7)),
        ):
            with self.subTest(media=media), self.assertRaises(ValueError) as exc:
                self.read(Checks(video=True, media=media))
            self.assertNotIn("private", str(exc.exception))
        with self.assertRaises(ValueError):
            self.read(Checks(voice=True), settings(Policy(voice=False)))
        with self.assertRaises(ValueError):
            self.read(Checks(family="split"), replace(settings(), ip_family="ipv4"))
        with self.assertRaises(ValueError):
            self.read(Checks(), replace(settings(), mode="tor"))
        self.dns.assert_not_called()
        self.output.assert_not_called()
        self.stun.assert_not_called()

    def test_stop_during_dns_never_starts_curl(self) -> None:
        def cancel(*args: object, **kwargs: object) -> list[object]:
            self.stop.set()
            return []

        self.dns.side_effect = cancel
        with self.assertRaises(InterruptedError):
            self.read(Checks())
        self.output.assert_not_called()

    def test_expired_budget_skips_pending_checks(self) -> None:
        with patch("route_manager.flurux_checks.monotonic", side_effect=[0, 61, 62]):
            rows = self.read(Checks())
        self.assertEqual([row.status for row in rows], ["Пропущено"] * 2)
        self.dns.assert_not_called()
