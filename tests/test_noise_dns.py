"""Regression tests for the optional session worker and resolver catalogue."""

import json
import sys
import tempfile
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from route_manager.config import Settings
from route_manager.dns_catalog import Resolver, presets
from route_manager.dns_gui import AddressBook
from route_manager.noise import CoverTraffic, Noise, endpoint, with_noise
from route_manager.profiles import template, validate
from route_manager.topology import client


class NoiseTests(unittest.TestCase):
    def test_separate_settings_for_different_catalogue_presets_and_transports(self) -> None:
        draft = Settings(mode="zapret", strategy="quic")
        opt = Noise(repeats=3)
        draft = replace(draft, noise_profiles=with_noise("{}", draft.noise_key(), opt))
        self.assertEqual(draft.noise(), opt)
        self.assertEqual(replace(draft, ip_family="ipv6").noise(), Noise())
        self.assertEqual(replace(draft, mode="both").noise(), Noise())
        self.assertEqual(with_noise(draft.noise_profiles, draft.noise_key(), Noise()), "{}")
        self.assertEqual(Noise(padding="off").tor_lines(), ["ConnectionPadding 0"])
        self.assertEqual(Noise().tor_lines(), [])

    def test_reject_route_mismatch_and_unsafe_urls(self) -> None:
        for url in (
            "http://my.test",
            "https://user@my.test",
            "https://my.test/?token=1",
            "https://my.test/#redirect",
            "https://my.test\\@other.test/",
            "https://my.test/\r\n",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                endpoint(url)
        n = Noise(path="socks", url="https://my.test/pad")
        with self.assertRaises(ValueError):
            CoverTraffic(n, lambda _: None).start(None)
        for invalid in (
            replace(n, budget=0),
            replace(n, budget=1, size=4096),
            replace(n, repeats=9),
            replace(n, interval=True),
            replace(n, padding="arbitrary"),
        ):
            with self.assertRaises(ValueError):
                invalid.validate("socks", tor=True, zapret=True)

    def test_budget_failures_and_cancellation(self) -> None:
        worker = CoverTraffic(
            Noise(path="system", url="https://my.test", budget=1, size=256), Mock()
        )
        with (
            patch.object(worker.stop, "wait", return_value=False),
            patch.object(worker, "_request", return_value=True) as request,
        ):
            worker._run(None)
            self.assertEqual(request.call_count, 4)
        with (
            patch.object(worker.stop, "wait", return_value=False),
            patch.object(worker, "_request", return_value=False) as request,
        ):
            worker._run(None)
            self.assertEqual(request.call_count, 3)
        with patch.object(worker, "_request") as request:
            worker.start(None)
            worker.close()
            request.assert_not_called()
            self.assertFalse(worker.thread and worker.thread.is_alive())

    def test_curl_sends_only_bounded_payload_to_selected_proxy(self) -> None:
        opts = Noise(path="socks", url="https://my.test/pad", size=80)
        worker = CoverTraffic(opts, Mock())
        with patch("route_manager.noise.subprocess.Popen") as popen:
            proc = popen.return_value.__enter__.return_value
            proc.communicate.return_value = (b"204", None)
            proc.returncode = 0
            self.assertTrue(worker._request(1122))
            args = popen.call_args.args[0]
            self.assertEqual(args[args.index("--proxy") + 1], "socks5h://127.0.0.1:1122")
            self.assertEqual(args[-2:], ["--", opts.url])
            self.assertNotIn("--location", args)
            self.assertEqual(len(proc.communicate.call_args.args[0]), 80)


class DnsTests(unittest.TestCase):
    def test_every_public_preset_compiles_without_a_fallback(self) -> None:
        for resolver in presets()[:-1]:
            with self.subTest(name=resolver.name, protocol=resolver.protocol):
                p = template("dns_catalog")
                p["resolver"] = asdict(resolver)
                validate(p)
                c = client(p)
                self.assertEqual(c["dns"]["servers"], [resolver.server()])
                self.assertEqual(c["inbounds"][0]["listen"], "127.0.0.1")
        vpn = presets()[-1]
        for item in (vpn, replace(vpn, address="192.0.2.5")):
            with self.assertRaises(ValueError):
                item.server()
        self.assertEqual(
            replace(vpn, address="192.0.2.5", interface="My VPN").server()["bind_interface"],
            "My VPN",
        )

    def test_tunnel_dns_uses_exit_without_changing_bootstrap(self) -> None:
        p = template("https")
        p["nodes"][0].update(host="entry.example", tls_name="entry.example")
        p["system_tun"] = True
        p["tunnel_dns"] = asdict(Resolver("VPN", "udp", "10.20.0.1", 53, vpn=True))
        c = client(p)
        bootstrap, inside = c["dns"]["servers"]
        self.assertEqual(bootstrap["server"], "1.1.1.1")
        self.assertEqual((inside["server"], inside["detour"]), ("10.20.0.1", c["route"]["final"]))
        self.assertNotIn("bind_interface", inside)
        p["system_tun"] = False
        self.assertEqual(client(p)["dns"]["servers"][1]["server"], "1.1.1.1")

    def test_edit_and_delete_do_not_mutate_applied_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "dns.sqlite3"
            book = AddressBook(path)
            item = Resolver("Мой IPv6", "tcp", "2001:db8::53", 53)
            key = book.save(item, None)
            snapshot = asdict(book.entries()[key])
            self.assertNotIn(b"2001:db8", path.read_bytes())
            book.save(replace(item, port=8053), key)
            self.assertEqual(AddressBook(path).entries()[key].port, 8053)
            book.delete(key)
            self.assertEqual(book.entries(), {})
            self.assertEqual(Resolver.read(json.loads(json.dumps(snapshot))), item)
            with self.assertRaises(ValueError):
                book.save(item, key)
