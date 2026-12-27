"""Check the TOR editor against the selectors used by the system adapter."""

import ipaddress
import random
import sys
from dataclasses import replace
from pathlib import Path
from unittest import TestCase
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.tor_audit import audit  # noqa: E402
from route_manager.tor_preview import preview  # noqa: E402
from route_manager.tor_scope import Targets, TorScope, ru_networks  # noqa: E402


class ListAuditTests(TestCase):
    def test_normalized_duplicates_preserve_comment_and_separator(self) -> None:
        src = Targets(
            "Chat.exe\r\nCHAT.EXE\r\nC:\\Tools\\chat.exe",
            "\ufeffПример.РФ, example.org; EXAMPLE.org. # keep\r\n"
            "xn--e1afmkfd.xn--p1ai; *.example.org # also keep\r\n"
            "192.0.2.1 192.0.2.1/32, 2001:db8::1; 2001:DB8::1/128\r\n",
        )
        scope = TorScope("include", src)
        report = audit(scope)
        cleaned = report.cleaned()
        self.assertEqual(cleaned.programs, "Chat.exe\r\nC:\\Tools\\chat.exe")
        self.assertEqual(
            cleaned.sites,
            "\ufeffПример.РФ, example.org # keep\r\n# also keep\r\n192.0.2.1, 2001:db8::1\r\n",
        )
        self.assertEqual(audit(replace(scope, include=cleaned)).cleaned(), cleaned)
        self.assertEqual(sum(f.category == "Повторы" for f in report.findings), 6)
        self.assertEqual(report.source, src)
        self.assertIn("Имя уже охватывает путь", [f.title for f in report.findings])
        for host in ("a.example.org", "example.org", "пример.рф", "else.test"):
            self.assertEqual(
                preview(scope, domain=host), preview(replace(scope, include=cleaned), domain=host)
            )

    def test_parent_can_follow_child_and_labels_must_match(self) -> None:
        src = Targets(
            "C:\\tools\\test.exe\ntest.exe",
            "sub.service.test notservice.test service.test\n*.app.test",
        )
        report = audit(TorScope("exclude", exclude=src, ru_domains=False, ru_ips=False))
        shadowed = [f.rule.raw for f in report.findings if f.category == "Перекрытия"]
        self.assertEqual(shadowed, ["C:\\tools\\test.exe", "sub.service.test"])
        self.assertIn("Включён основной домен", [f.title for f in report.findings])
        self.assertEqual(report.cleaned(), src)

    def test_subnet_coverage_and_full_address_space(self) -> None:
        src = Targets(sites="192.0.2.7 2001:db8::1 2001:db8::/48 0.0.0.0/1 128.0.0.0/1")
        report = audit(TorScope("include", src))
        self.assertEqual(
            {f.rule.raw for f in report.findings if f.category == "Перекрытия"},
            {"192.0.2.7", "2001:db8::1"},
        )
        self.assertIn("Весь IPv4", [f.title for f in report.findings])
        self.assertEqual(report.cleaned(), src)

    def test_builtins_only_affect_enabled_exclusions(self) -> None:
        target = Targets(sites="a.example.ru sub.vk.com " + ru_networks()[0])
        with (
            patch("socket.getaddrinfo", side_effect=AssertionError),
            patch("socket.socket", side_effect=AssertionError),
        ):
            for enabled_domains, enabled_ips in (
                (True, True),
                (False, False),
                (True, False),
                (False, True),
            ):
                scope = TorScope("exclude", target, target, enabled_domains, enabled_ips)
                rows = audit(scope).findings
                self.assertEqual(
                    sum(f.title == "Входит в домены РФ" for f in rows), 2 * enabled_domains
                )
                self.assertEqual(sum(f.title == "Входит в сети РФ" for f in rows), int(enabled_ips))
                self.assertFalse(
                    any(
                        f.category == "Перекрытия"
                        for f in audit(replace(scope, mode="include")).findings
                    )
                )
                self.assertEqual(audit(scope).cleaned(), target)

    def test_partial_builtin_coverage_never_removes_rules(self) -> None:
        target = Targets(sites="192.0.2.0/24 2001:db8::/64")
        ranges = {
            4: (
                (
                    int(ipaddress.ip_address("192.0.2.100")),
                    int(ipaddress.ip_address("192.0.2.110")),
                ),
            ),
            6: (),
        }
        with patch("route_manager.tor_audit._ru_intervals", side_effect=lambda v: ranges[v]):
            report = audit(TorScope("exclude", exclude=target))
        self.assertEqual([f.title for f in report.findings], ["Частично входит в сети РФ"])
        self.assertEqual(report.cleaned(), target)

    def test_all_errors_located_and_invalid_tokens_never_removed(self) -> None:
        target = Targets(
            "file.cmd\napp.exe",
            "# comment\none.test, 9.8.7.555; one.test\n*.192.0.2.1\n192.0.2.1/24",
        )
        scope = TorScope("include", target)
        report = audit(scope)
        self.assertEqual(
            [(f.rule.line, f.rule.column) for f in report.findings if f.category == "Ошибки"],
            [(1, 1), (2, 11), (3, 1), (4, 1)],
        )
        self.assertIn("9.8.7.555", report.cleaned().sites)
        with self.assertRaisesRegex(ValueError, "Только выбранные.*строка 1"):
            scope.validate()
        with self.assertRaisesRegex(ValueError, "Всё, кроме исключений.*строка 1"):
            TorScope("local", exclude=target).validate()

    def test_limits_and_disabled_modes(self) -> None:
        self.assertEqual(audit(TorScope("include")).findings[0].title, "Список пуст")
        self.assertEqual(audit(TorScope("exclude")).findings, ())
        for mode in ("local", "device"):
            with self.assertRaises(ValueError):
                audit(TorScope(mode))
        with self.assertRaises(ValueError):
            audit(TorScope("include", Targets(sites="x" * 48001)))
        scope = TorScope("include", Targets("browser.exe\n" * 257))
        report = audit(scope)
        self.assertEqual(report.findings[0].category, "Ошибки")
        replace(scope, include=report.cleaned()).validate()

    def test_separator_combinations_preserve_selector_semantics(self) -> None:
        rng = random.Random(1703)
        pool = ["a.test", "B.test", "*.a.test", "192.0.2.1/32", "192.0.2.1", "2001:db8::1"]
        for _ in range(60):
            sites = "".join(
                rng.choice(pool) + rng.choice(["\t", ";  ", ",", "\n", " # info\r\n"])
                for _ in range(35)
            )
            target = Targets(sites=sites)
            result = audit(TorScope("include", target)).cleaned()
            self.assertEqual(target.selectors(), result.selectors())
            self.assertEqual(sites.count("# info"), result.sites.count("# info"))
