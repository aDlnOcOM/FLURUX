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
from route_manager.flurux_checks import Checks, Reading, service_checks, voice_port  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402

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
