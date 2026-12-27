"""Exercise draft policy predictions without using live network interfaces."""

import ipaddress
import sys
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.tor_preview import preview  # noqa: E402
from route_manager.tor_scope import Targets, TorScope, ru_networks  # noqa: E402


class PreviewTests(TestCase):
    """Cover user lists, built-in exceptions and the reserved service routes."""

    def test_first_party_and_domain_boundaries(self) -> None:
        scope = TorScope("include", Targets("reader.exe", "пример.рф\nexample.net"))
        with patch("socket.getaddrinfo", side_effect=AssertionError("must be offline")):
            for name in ("пример.рф", "cdn.ПРИМЕР.РФ.", "test.example.net"):
                self.assertEqual(preview(scope, domain=name).action, "tor")
                self.assertEqual(preview(scope, domain=name, protocol="udp").action, "reject")
            for name in ("notexample.net", "example.net.evil.org"):
                result = preview(scope, domain=name)
                self.assertEqual(result.action, "direct")
                self.assertTrue(result.missing)
            self.assertEqual(
                preview(scope, program=r"C:\Apps\READER.exe", domain="other.net").action, "tor"
            )

    def test_path_literals_and_prefixes(self) -> None:
        scope = TorScope(
            "exclude",
            exclude=Targets(r"C:\Player (32)\a+b.exe", "192.0.2.0/24 2001:db8::/32"),
            ru_domains=False,
            ru_ips=False,
        )
        self.assertEqual(preview(scope, program=r"C:\player (32)\A+B.EXE").action, "direct")
        self.assertTrue(preview(scope, program="a+b.exe").missing)
        self.assertEqual(
            preview(scope, program=r"D:\player (32)\a+b.exe", ip="192.0.3.4").action, "tor"
        )
        for ip in ("192.0.2.3", "2001:db8::2"):
            self.assertEqual(preview(scope, ip=ip, protocol="udp").action, "direct")
        self.assertEqual(preview(scope, ip="2001:db9::2", protocol="udp").action, "reject")

    def test_independent_ru_lists_and_overlap(self) -> None:
        ip = str(ipaddress.ip_network(ru_networks()[0]).network_address)
        with patch("socket.getaddrinfo", side_effect=AssertionError):
            result = preview(
                TorScope("exclude", exclude=Targets("game.exe", "site.ru")),
                domain="www.site.ru",
                program="game.exe",
                ip=ip,
            )
            self.assertEqual(result.action, "direct")
            self.assertEqual(len(result.reasons), 4)
            self.assertTrue(result.ru_network)
            self.assertFalse(result.missing)
            for domains, ips in ((False, False), (True, False), (False, True), (True, True)):
                scope = TorScope("exclude", ru_domains=domains, ru_ips=ips)
                decision = preview(scope, domain="site.ru", ip=ip)
                self.assertEqual(decision.ru_network, ips)
                self.assertEqual(
                    decision.action,
                    "direct" if domains or ips else "tor",
                )
            self.assertEqual(
                preview(TorScope("exclude"), domain="example.org").missing, ("IP сайта",)
            )

    def test_reserved_and_local(self) -> None:
        special = r"C:\Windows\System32\curl.exe"
        scope = TorScope("include", Targets("game.exe"))
        self.assertEqual(
            preview(scope, program=special, probe=special, domain="check.torproject.org").action,
            "tor",
        )
        self.assertEqual(
            preview(
                scope, program=special, probe=special, domain="check.torproject.org", port="8443"
            ).action,
            "direct",
        )
        self.assertEqual(preview(TorScope(), program="game.exe").action, "local")
        device = TorScope("device")
        self.assertEqual(preview(device, program="game.exe").action, "tor")
        self.assertEqual(preview(device, program="game.exe", protocol="udp").action, "reject")
        self.assertEqual(
            preview(device, program="game.exe", protocol="udp", port="53").action, "dns"
        )
        self.assertEqual(
            preview(device, program=r"C:\Tor\tor.exe", bypass=(r"C:\Tor\tor.exe",)).action, "direct"
        )

    def test_invalid_destinations(self) -> None:
        for args in (
            {},
            {"program": "*.exe"},
            {"domain": "https://example.org"},
            {"domain": "1.2.3.4"},
            {"ip": "192.0.2.3/24"},
            {"ip": "fe80::1%1"},
            {"domain": "a.test", "port": "0"},
            {"ip": "::1", "port": "65536"},
        ):
            with self.subTest(args=args), self.assertRaises(ValueError):
                preview(TorScope("device"), **args)
