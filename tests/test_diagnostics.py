"""Exercise route attribution, real loopback measurements and the desktop comparison."""

import os
import socket
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

PROJECT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT / "src"))

from route_manager.config import Settings, ZapretConfig, zapret_args  # noqa: E402
from route_manager.diagnostic_routes import Case, catalogue, run_case  # noqa: E402
from route_manager.diagnostics import HttpTrace, Result, Targets, http_sample, stun  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.profiles import STRATEGIES  # noqa: E402
from route_manager.zapret_presets import PRESETS  # noqa: E402


class Payload(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        size = 524288 if self.path == "/file" else 4
        self.send_response(200 if self.path != "/error" else 503)
        self.send_header("Content-Length", str(size))
        self.send_header("Content-Type", "application/octet-stream")
        self.end_headers()
        self.wfile.write(b"." * size)

    def log_message(self, format: str, *args: object) -> None:
        pass


class MeasurementTests(unittest.TestCase):
    def test_missing_curl_timestamp_is_never_a_zero_delay(self) -> None:
        for raw in ("0.000000", "-1", "nan", "", "inf"):
            with patch(
                "route_manager.diagnostics.output", return_value=(0, f"200|{raw}|8|5|2|text/html")
            ):
                code, first, _, _ = http_sample("https://example.test", None, threading.Event())
                self.assertEqual(code, 200)
                self.assertIsNone(first)
                self.assertNotIn("0 мс", Result("test", ttfb_ms=first).describe())

    def test_curl_reports_a_stalled_body_using_one_local_request(self) -> None:
        release = threading.Event()

        class Stalled(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                self.send_response(200)
                self.send_header("Content-Length", "500")
                self.end_headers()
                self.wfile.write(b"partial")
                release.wait(5)

            def log_message(self, format: str, *args: object) -> None:
                pass

        with ThreadingHTTPServer(("127.0.0.1", 0), Stalled) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            trace = HttpTrace()
            try:
                result = http_sample(
                    f"http://127.0.0.1:{server.server_port}/",
                    None,
                    threading.Event(),
                    timeout=1,
                    follow=False,
                    trace=trace,
                )
            finally:
                release.set()
                server.shutdown()
                worker.join(2)
        self.assertEqual(result, (0, None, None, "curl 28"))
        self.assertEqual(trace.received, len(b"partial"))
        self.assertIsNotNone(trace.first_ms)
        self.assertEqual(trace.timeout_stage(), "Загрузка ответа")

    def test_catalogue_has_60_unique_effective_configurations(self) -> None:
        inventory = catalogue(Settings(), [], "all")
        unique = set()
        for preset in PRESETS:
            cfg = ZapretConfig(
                Path("engine.exe"),
                preset.method,
                ("example.org",),
                (),
                preset.ports,
                preset.ports,
                preset.family,
            )
            unique.add(tuple(zapret_args(cfg, Path("hosts.txt"))))
        self.assertEqual(len(unique), 60)
        self.assertEqual(len({p.label for p in PRESETS}), 60)
        self.assertEqual(sum(bool(r.skip) for r in inventory), len(STRATEGIES))
        self.assertEqual(len(catalogue(Settings(), [], "zapret")), 61)

    def test_global_includes_both_flurux_modes_once_for_any_selection(self) -> None:
        for selected in ("general", "@tasks", "@game-chat", ""):
            with self.subTest(selected=selected):
                cases = catalogue(Settings(flow_profile=selected), [], "all")
                standalone = [c for c in cases if c.base and c.base.mode == "zapret"]
                self.assertEqual(sum(c.checks is not None for c in standalone), 1)
                self.assertEqual(
                    sum(c.base.flow_profile == "@game-chat" for c in standalone if c.base), 1
                )
        invalid = catalogue(Settings(task_checks='{"repeats":"9"}'), [], "all")
        self.assertTrue(any("Проверьте параметры" in c.skip for c in invalid))
        self.assertTrue(any(c.base and c.base.flow_profile == "@game-chat" for c in invalid))

    def test_pinned_address_uses_destination_port_of_selected_scheme(self) -> None:
        for url, port in (
            ("http://game.example/", 80),
            ("https://game.example/", 443),
            ("http://game.example:8080/", 8080),
        ):
            with (
                self.subTest(url=url),
                patch(
                    "route_manager.diagnostics.output",
                    return_value=(0, "200|0.01|5|2|2|text/plain"),
                ) as run,
            ):
                http_sample(url, None, threading.Event(), address="2001:db8::1", follow=False)
                args = run.call_args.args[0]
                self.assertEqual(
                    args[args.index("--resolve") + 1], f"game.example:{port}:[2001:db8::1]"
                )
                self.assertNotIn("--location", args)

    def test_selection_requires_body_and_short_timeout(self) -> None:
        for result in ((0, "200|0.01|0|0|2|text/plain"), (63, "200|0.01|7|0|2|text/plain")):
            with patch("route_manager.diagnostics.output", return_value=result) as run:
                code, *_ = http_sample(
                    "https://example.org", None, threading.Event(), timeout=4, require_body=True
                )
                self.assertEqual(code, 0)
                args = run.call_args.args[0]
                self.assertEqual(args[args.index("--max-time") + 1], "4")
                self.assertEqual(args[args.index("--connect-timeout") + 1], "4")

    def test_direct_http_and_video_use_actual_response(self) -> None:
        with ThreadingHTTPServer(("127.0.0.1", 0), Payload) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                stop = threading.Event()
                status, latency, speed, proto = http_sample(base + "/file", None, stop, video=True)
                self.assertEqual(status, 200)
                self.assertIsNotNone(latency)
                self.assertGreater(speed or 0, 0)
                self.assertTrue(proto.startswith("HTTP/"))
                self.assertIsNone(http_sample(base + "/tiny", None, stop, video=True)[2])
                for path, expected in (("/tiny", 0), ("/file", 200)):
                    code, *_ = http_sample(
                        base + path,
                        None,
                        stop,
                        video=True,
                        content_types=("application/octet-stream",),
                        minimum_bytes=65536,
                        require_body=True,
                    )
                    self.assertEqual(code, expected)
                self.assertEqual(http_sample(base + "/error", None, stop)[0], 503)
            finally:
                server.shutdown()
                worker.join(2)

    def test_stun_ignores_wrong_transactions_then_records_four_replies(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.settimeout(3)

            def respond() -> None:
                for _ in range(4):
                    request, peer = srv.recvfrom(200)
                    srv.sendto(b"\x01\x01" + request[2:8] + bytes(12), peer)
                    srv.sendto(b"\x01\x01" + request[2:], peer)

            worker = threading.Thread(target=respond, daemon=True)
            worker.start()
            t = Targets.parse("example.org", "", f"127.0.0.1:{srv.getsockname()[1]}")
            ms, jitter, loss = stun(t, threading.Event())
            worker.join(2)
            self.assertFalse(worker.is_alive())
            self.assertIsNotNone(ms)
            self.assertIsNotNone(jitter)
            self.assertEqual(loss, 0)

    def test_refused_socks_udp_does_not_use_direct_route(self) -> None:
        with socket.socket() as proxy, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as target:
            proxy.bind(("127.0.0.1", 0))
            proxy.listen()
            target.bind(("127.0.0.1", 0))
            target.settimeout(0.1)

            def refuse() -> None:
                conn, _ = proxy.accept()
                with conn:
                    conn.recv(3)
                    conn.sendall(b"\x05\xff")

            worker = threading.Thread(target=refuse, daemon=True)
            worker.start()
            t = Targets("https://example.org", "", "127.0.0.1", target.getsockname()[1])
            with self.assertRaises(OSError):
                stun(t, threading.Event(), socks=proxy.getsockname()[1])
            worker.join(2)
            with self.assertRaises(TimeoutError):
                target.recv(200)

    def test_active_scope_and_video_are_checked_independently(self) -> None:
        cfg = Settings(
            mode="zapret",
            strategy="quic",
            domains="example.org",
            exclude_domains="excluded.example.org",
            tcp_ports="8443, 9443",
        )
        case = Case("active", cfg, active=True)
        t = Targets.parse("https://www.example.org:9443", "https://cdn.example.org/file", "")
        args = (threading.Event(), Path(), Path(), False)
        with patch(
            "route_manager.diagnostic_routes.measure", return_value=Result("active")
        ) as measure:
            rows = run_case(case, t, *args)
            self.assertEqual(measure.call_args.args[2].video, "")
            self.assertFalse(measure.call_args.kwargs["udp"])
            self.assertFalse(measure.call_args.kwargs["quic"])
            self.assertIn("Видеофайл вне фильтра", rows[0].detail)
            for target in (
                "https://other.test:9443",
                "https://excluded.example.org:9443",
                "https://127.0.0.1:9443",
                "https://example.org",
            ):
                self.assertEqual(
                    run_case(case, replace(t, web=target), *args)[0].status, "Вне фильтра"
                )
            self.assertEqual(measure.call_count, 1)
        self.assertEqual(Result("missing").cells()[2:], ("—", "—", "—", "—"))

    def test_ipv6_missing_route_and_dns_errors_do_not_start_a_worker(self) -> None:
        case = Case("v6", Settings(mode="zapret", domains="example.org", ip_family="ipv6"))
        args = (
            case,
            Targets.parse("https://example.org", "", ""),
            threading.Event(),
            Path(),
            Path(),
            False,
        )
        with (
            patch("route_manager.diagnostic_routes._test_address") as lookup,
            patch("route_manager.diagnostic_routes.route_interface", return_value=0),
            patch("route_manager.diagnostic_routes.basic_session") as start,
        ):
            lookup.return_value = ("", "2001:db8::1")
            self.assertEqual(run_case(*args)[0].status, "Нет маршрута")
            lookup.side_effect = TimeoutError()
            self.assertEqual(run_case(*args)[0].status, "Тайм-аут DNS")
            lookup.side_effect = socket.gaierror(socket.EAI_NONAME, "not found")
            self.assertEqual(run_case(*args)[0].status, "Нет адреса IPv6")
            lookup.side_effect = InterruptedError()
            with self.assertRaises(InterruptedError):
                run_case(*args)
            start.assert_not_called()

    def test_tor_measurement_describes_scope(self) -> None:
        case = Case("Tor", Settings(mode="tor", transport="snowflake"), active=True)
        with patch(
            "route_manager.diagnostic_routes.measure",
            return_value=Result("Tor", "Tor SOCKS5", "Доступен", http=200),
        ) as measure:
            result = run_case(
                case,
                Targets.parse("https://example.org", "", ""),
                threading.Event(),
                Path(),
                Path(),
                False,
            )[0]
        self.assertEqual(result.status, "WEB доступен")
        self.assertIn("Snowflake", result.detail)
        self.assertFalse(measure.call_args.kwargs["udp"])

    def test_gui_catalogue_and_export(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            root = tk.Tk()
            try:
                app = App(root, Path(tmp) / "old", PROJECT / "run.pyw")
                app.zapret.catalog.selection_set("59")
                app.zapret._apply_preset()
                settings = app._settings_snapshot()
                self.assertEqual(
                    (settings.strategy, settings.ip_family, settings.tcp_ports),
                    ("disorder_quic", "ipv6", "443,8443,9443"),
                )
                panel = app.diagnostics
                row = Result("результат", "Системный", "Доступен", 10, "UDP", 200, 50, 8, 10, 4, 0)
                with patch("route_manager.diagnostics_gui.run_case", return_value=[row]):
                    panel.begin()
                    end = time.monotonic() + 3
                    while panel.busy and time.monotonic() < end:
                        root.update()
                        panel.poll()
                        time.sleep(0.01)
                self.assertEqual(panel.scores["GAME"].get(), "1 из 1")
                panel._row("skipped", Result("Пропущен"))
                panel._row("unavailable", Result("Недоступен", http=0))
                panel._scores()
                self.assertEqual(
                    [panel.scores[k].get() for k in ("WEB", "VIDEO", "GAME")],
                    ["1 из 2", "1 из 1", "1 из 1"],
                )
                self.assertEqual(panel.results["0"].ping_ms, 10)
                path = Path(tmp) / "report.csv"
                with patch(
                    "route_manager.diagnostics_gui.filedialog.asksaveasfilename",
                    return_value=str(path),
                ):
                    panel.export()
                report = path.read_text(encoding="utf-8-sig")
                self.assertIn("10 UDP", report)
                self.assertIn("Подробности", report)
            finally:
                for timer in root.tk.call("after", "info"):
                    root.after_cancel(timer)
                root.destroy()
