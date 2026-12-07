"""Regional routing, rotation and rollback regressions without a public network."""

import base64
import sys
import threading
import unittest
from contextlib import nullcontext
from pathlib import Path
from unittest.mock import MagicMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from route_manager.countries import REGIONS
from route_manager.exits import ExitIP, country, eligible, probe
from route_manager.profiles import template
from route_manager.proxy_pool import ProxyPool
from route_manager.tor_exits import Control, TorExits, relays


class ExitTests(unittest.TestCase):
    def test_country_filter_and_previous_ip(self) -> None:
        self.assertEqual(len(REGIONS) - 1, 249)
        self.assertTrue(all(country(name) == code for code, name in REGIONS.items()))
        self.assertEqual(country("  мадагаскар "), "MG")
        self.assertEqual(country("Авто"), "")
        self.assertEqual(country("  de "), "DE")
        self.assertEqual(country(""), "")
        self.assertEqual(country("США"), "US")
        with self.assertRaises(ValueError):
            country("DE\r\nSETCONF SocksPort=99")
        sample = ExitIP("1.1.1.1", "DE", 110)
        self.assertFalse(eligible(sample, "US", ""))
        self.assertFalse(eligible(sample, "", "1.1.1.1"))
        self.assertTrue(eligible(sample, "", ""))

    def test_consensus_requires_usable_flags_and_identity(self) -> None:
        ident = b"a" * 20
        digest = base64.b64encode(ident).decode().rstrip("=")
        line = f"r MyExit {digest} abc 2026-12-08 10:00:00 1.1.1.1 443 80"
        self.assertEqual(
            relays(
                [
                    line,
                    "s Running Valid",
                    line,
                    "s Running BadExit Valid Exit",
                    line,
                    "s Running Valid Exit",
                ]
            ),
            [(ident.hex().upper(), "1.1.1.1")],
        )

    def test_trace_and_tor_geoip_are_separate_and_use_only_the_proxy(self) -> None:
        with patch("route_manager.exits.subprocess.Popen") as popen:
            child = popen.return_value.__enter__.return_value
            child.returncode = 0
            child.communicate.return_value = (
                b"ip=8.8.8.8\nloc=US\nstatus=200\nseconds=0.054\n",
                b"",
            )
            self.assertEqual(probe(1111, lambda: False), ExitIP("8.8.8.8", "US", 54))
            args = popen.call_args.args[0]
            self.assertEqual(args[args.index("--proxy") + 1], "socks5h://127.0.0.1:1111")
            self.assertNotIn("--location", args)
            child.communicate.return_value = (
                b'{"IsTor":true,"IP":"1.1.1.1"}\nstatus=200\nseconds=0.12\n',
                b"",
            )
            self.assertEqual(probe(1111, lambda: False, tor_country=lambda ip: "DE").country, "DE")
            self.assertEqual(popen.call_args.args[0][-1], "https://check.torproject.org/api/ip")
            child.communicate.return_value = (
                b'{"IsTor":false,"IP":"1.1.1.1"}\nstatus=200\nseconds=.5',
                b"",
            )
            with self.assertRaises(ValueError):
                probe(1111, lambda: False, tor_country=lambda ip: "DE")

    def test_tor_pins_fastest_verified_result_and_recovers_on_failed_rotation(self) -> None:
        selection = TorExits("")
        ctl = MagicMock(spec=Control)
        ctl.command.side_effect = lambda cmd: (
            ['net/listeners/socks="127.0.0.1:1050"'] if "net/listeners" in cmd else []
        )
        a = ExitIP("1.1.1.1", "DE", 900)
        b = ExitIP("8.8.8.8", "US", 60)
        c = ExitIP("9.9.9.9", "DE", 100)
        with (
            patch("route_manager.tor_exits.connect", return_value=nullcontext(ctl)),
            patch(
                "route_manager.tor_exits.candidates", return_value=["A" * 40, "B" * 40, "C" * 40]
            ),
            patch("route_manager.tor_exits.probe", side_effect=[a, b, c, b]) as sample,
        ):
            selection.select(Path("."), 19050, "", lambda: False, lambda _: None)
            self.assertEqual(selection.current, b)
            self.assertTrue(all(call.args[0] == 1050 for call in sample.call_args_list))
            self.assertIn(
                "SocksPort=127.0.0.1:19050 ExitNodes=$" + "B" * 40, ctl.command.call_args.args[0]
            )
            sample.side_effect = [a, b, c]
            message = selection.select(Path("."), 19050, "US", lambda: False, lambda _: None)
            self.assertEqual(selection.current, b)
            self.assertIn("Сохранён", message)
            new_us = ExitIP("8.8.4.4", "US", 200)
            sample.side_effect = [b, c, new_us, new_us]
            selection.select(Path("."), 19050, "US", lambda: False, lambda _: None)
            self.assertEqual(selection.current, new_us)
            sample.side_effect = [b, a, c, c]
            selection.select(Path("."), 19050, "DE", lambda: False, lambda _: None)
            self.assertEqual(selection.current, c)
        self.assertEqual(selection.region, "DE")

    def test_group_rotates_on_user_port_and_keeps_previous_on_empty_result(self) -> None:
        seed = template("https")
        seed.update(exit_group="home", local_port=19089)
        other = dict(seed, id="b" * 32, name="Second server")
        pool = ProxyPool([seed, other], seed)
        first = ExitIP("8.8.8.8", "US", 60)
        second = ExitIP("8.8.4.4", "US", 70)
        stop = threading.Event()
        profiles = []
        notes = []

        def ready(p: dict) -> None:
            profiles.append((p["id"], p["local_port"]))
            assert pool.current is not None
            pool.changes.put(pool.current.country)

        def status(message: str) -> None:
            notes.append(message)
            if "Сохранён выход" in message:
                stop.set()

        with (
            patch.object(
                pool, "_rank", side_effect=[[(first, seed)], [(second, other)], []]
            ) as rank,
            patch(
                "route_manager.proxy_pool.profile_session",
                side_effect=lambda *args, **kwargs: nullcontext(lambda: None),
            ),
            patch("route_manager.proxy_pool.probe", side_effect=[first, second]),
        ):
            pool.run(Path("."), stop, status, ready)
        self.assertEqual(
            profiles, [(seed["id"], 19089), (other["id"], 19089), (other["id"], 19089)]
        )
        self.assertEqual(
            [entry.args[:2] for entry in rank.call_args_list],
            [("", ""), ("US", first.ip), ("US", second.ip)],
        )
        self.assertEqual(pool.current, second)
        self.assertIn(second.ip, notes[-1])

    def test_only_explicit_pool_members_are_measured(self) -> None:
        p = template("https")
        p.update(exit_group="mine", local_port=1776)
        q = dict(p, id="a" * 32, name="Two")
        unrelated = dict(q, id="b" * 32, exit_group="work")
        pool = ProxyPool([p, q, unrelated, dict(q, system_tun=True)], p)
        us = ExitIP("8.8.8.8", "US", 5)
        de = ExitIP("1.1.1.1", "DE", 80)
        with (
            patch(
                "route_manager.proxy_pool.profile_session", return_value=nullcontext(lambda: None)
            ),
            patch("route_manager.proxy_pool.probe", side_effect=[us, de]),
        ):
            ranked = pool._rank("DE", "", Path("."), threading.Event(), lambda _: None)
        self.assertEqual([item[1]["id"] for item in ranked], [q["id"]])
