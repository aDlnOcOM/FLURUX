"""Address lists, settings upgrades, protected transfer and test attribution."""

import mmap
import os
import socket
import struct
import sys
import tempfile
import tkinter as tk
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from route_manager.config import (  # noqa: E402
    Settings,
    ZapretConfig,
    load_settings,
    parse_domains,
    zapret_args,
    zapret_options,
)
from route_manager.diagnostic_routes import _temporary_settings, _test_address  # noqa: E402
from route_manager.diagnostics import Targets  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.zapret_lists import (  # noqa: E402
    BASE_DOMAINS,
    BASE_EXCLUDED_IPS,
    MAX_LIST_BYTES,
    parse_ips,
    shared_lists,
)


class AddressListsTests(unittest.TestCase):
    def test_comments_idna_cidr_and_invalid_input(self) -> None:
        self.assertEqual(parse_domains("\ufeffПример.РФ # подпись\n"), ("xn--e1afmkfd.xn--p1ai",))
        self.assertEqual(
            parse_ips(" ::1/128, ::1 # local\n192.0.2.0/24\n2001:DB8::/32"),
            ("::1", "192.0.2.0/24", "2001:db8::/32"),
        )
        for bad in ("::1%eth0", "127.1", "192.0.2.2/24", "--new", "1.2.3.4/33"):
            with self.assertRaises(ValueError):
                parse_ips(bad)
        self.assertEqual(zapret_options(Settings(ips="192.0.2.0/24"))[0], ())
        with self.assertRaises(ValueError):
            zapret_options(Settings(exclude_ips="127.0.0.0/8"))

    def test_protected_payload_and_filter_coverage(self) -> None:
        cfg = ZapretConfig(
            Path("winws2.exe"),
            "quic",
            ("example.org",),
            ("private.example.org",),
            ips=("192.0.2.0/24",),
            excluded_ips=("192.0.2.10",),
        )
        with (
            shared_lists(cfg.lists) as nonce,
            mmap.mmap(
                -1,
                16 + MAX_LIST_BYTES,
                tagname="Local\\FLURUX-lists-" + nonce,
                access=mmap.ACCESS_READ,
            ) as buf,
        ):
            sizes = struct.unpack("<4I", buf.read(16))
            self.assertEqual(
                [buf.read(n).decode().splitlines() for n in sizes], [list(g) for g in cfg.lists]
            )
        args = zapret_args(cfg, Path("hosts.txt"))
        self.assertEqual(args.count("--new"), 3)
        self.assertEqual(args.count("--ipset-ip=192.0.2.0/24"), 2)
        self.assertEqual(args.count("--hostlist-exclude-domains=private.example.org"), 4)
        self.assertEqual(args.count("--ipset-exclude-ip=192.0.2.10"), 4)

    def test_real_destination_selection_and_exclusions(self) -> None:
        cfg = Settings(
            domains="example.org",
            ips="192.0.2.0/24",
            exclude_ips="192.0.2.5",
            exclude_domains="private.example.org",
        )
        info = [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (v, 443))
            for v in ("192.0.2.5", "192.0.2.9")
        ]
        with patch("socket.getaddrinfo", return_value=info):
            self.assertEqual(_test_address("https://other.test", cfg), ("", "192.0.2.9"))
            self.assertTrue(_test_address("https://private.example.org", cfg)[0])
            self.assertTrue(_test_address("https://192.0.2.5", cfg)[0])
            self.assertEqual(_test_address("https://192.0.2.9", cfg), ("", "192.0.2.9"))
            self.assertTrue(_test_address("https://192.0.2.9", replace(cfg, ip_family="ipv6"))[0])
        ip_only = replace(cfg, domains="")
        self.assertEqual(
            _temporary_settings(ip_only, Targets.parse("elsewhere.test", "", "")), ip_only
        )

    def test_gui_base_merge_import_export_and_upgrade(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            store = Path(tmp) / "old.json"
            self.assertEqual(parse_domains(load_settings(store).domains), BASE_DOMAINS)
            store.write_text(
                '{"domains":"mine.test","exclude_domains":"private.mine.test"}', encoding="utf8"
            )
            old = load_settings(store)
            self.assertEqual((old.domains, old.ips, old.exclude_ips), ("mine.test", "", ""))
            root = tk.Tk()
            try:
                app = App(root, Path(tmp) / "legacy", ROOT / "run.pyw")
                panel = app.zapret
                panel.list_name.set("Исключения IP и сетей")
                panel._select_list()
                widget = panel.excluded_ips
                widget.delete("1.0", "end")
                widget.insert("1.0", "192.0.2.25")
                panel.add_base()
                panel.add_base()
                self.assertEqual(
                    parse_ips(widget.get("1.0", "end")), ("192.0.2.25", *BASE_EXCLUDED_IPS)
                )
                export = Path(tmp) / "set.txt"
                with patch(
                    "route_manager.zapret_gui.filedialog.asksaveasfilename",
                    return_value=str(export),
                ):
                    panel.export_sites()
                widget.delete("1.0", "end")
                with patch(
                    "route_manager.zapret_gui.filedialog.askopenfilename", return_value=str(export)
                ):
                    panel.import_sites()
                panel.save.invoke()
                self.assertEqual(
                    parse_ips(load_settings(app.settings_path).exclude_ips),
                    ("192.0.2.25", *BASE_EXCLUDED_IPS),
                )
                before = widget.get("1.0", "end")
                panel._merge("broken\n192.0.2.45")
                self.assertEqual(widget.get("1.0", "end"), before)
            finally:
                for job in root.tk.call("after", "info"):
                    root.after_cancel(job)
                root.destroy()
