"""Regressions for per-service configuration, independent comparisons and saved sessions."""

# ruff: noqa: E402

import json
import os
import sys
import tempfile
import threading
import tkinter as tk
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from route_manager import flowseal_install as packages
from route_manager.config import Settings, load_settings, prepare_zapret, zapret_options
from route_manager.diagnostic_routes import Case, catalogue, run_case
from route_manager.diagnostics import Result, Targets
from route_manager.gui import App
from route_manager.help_topics import ARTICLES
from route_manager.task_checks import TaskChecks, comparison_summary, workload_results
from route_manager.task_policy import TASK_LABEL, TASK_MODE


class WorkloadTests(unittest.TestCase):
    def test_prepare_real_entry_point_and_old_defaults(self) -> None:
        with (
            tempfile.TemporaryDirectory() as tmp,
            patch("route_manager.config.program_files", return_value=Path(tmp)),
        ):
            folder = Path(tmp) / "FLURUX/Security/flowseal/bin"
            folder.mkdir(parents=True)
            (folder / "winws2.exe").touch()
            (folder.parent / "version.txt").write_text("2.0.1")
            task = Settings(flow_profile=TASK_MODE, task_rules="7010", udp_ports="443,8443")
            with self.assertRaisesRegex(ValueError, "2.0.0"):
                prepare_zapret(task)
            pinned = folder.parent.with_name("flowseal-2.0.0")
            pinned.mkdir()
            with patch.object(packages, "chat_ready", return_value=True) as ready:
                cfg = prepare_zapret(task)
            ready.assert_called_once_with(pinned)
            self.assertEqual(cfg.exe, pinned / "bin" / "winws2.exe")
            self.assertEqual((cfg.strategy, cfg.udp_ports), ("tasks-7010", "443,8443"))
            for rule in ("", "0999", "12345", "0000"):
                with self.subTest(rule=rule), self.assertRaises(ValueError):
                    prepare_zapret(Settings(flow_profile=TASK_MODE, task_rules=rule))
            with self.assertRaises(ValueError):
                zapret_options(Settings(flow_profile=TASK_MODE), ("bridge.example",))
            self.assertEqual(load_settings(Path(tmp) / "missing").flow_profile, "general")

    def test_baseline_and_applied_use_same_targets(self) -> None:
        opts = TaskChecks(
            enabled="media speed udp", media="https://video.example/a https://video.example/b"
        )
        settings = Settings(flow_profile=TASK_MODE, task_checks=opts.encode(), ip_family="ipv6")
        direct, mode = catalogue(settings, [], "tasks")
        self.assertEqual((direct.checks, direct.family), (mode.checks, mode.family))
        self.assertTrue(mode.saved_lists)
        with (
            patch("route_manager.diagnostic_routes.basic_session") as start,
            patch("route_manager.diagnostic_routes.workload_results", return_value=[]),
        ):
            args = Targets.parse("unused.example", "", ""), threading.Event(), Path(), Path(), False
            run_case(direct, *args)
            start.assert_not_called()
            run_case(mode, *args)
            self.assertEqual(start.call_args.args[0].domains, settings.domains)
            run_case(replace(mode, saved_lists=False), *args)
            self.assertIn("video.example", start.call_args.args[0].domains)
            self.assertEqual(settings.domains, "")
        with patch(
            "route_manager.diagnostic_routes.measure", return_value=Result("flow")
        ) as measure:
            run_case(
                Case(
                    "flow",
                    Settings(mode="zapret", flow_profile="general", strategy="split"),
                    active=True,
                ),
                *args,
            )
            self.assertTrue(measure.call_args.kwargs["quic"])

    def test_distinct_media_and_failed_control(self) -> None:
        opts = TaskChecks(enabled="media control", media="https://v.example/1 https://v.example/2")
        with patch(
            "route_manager.task_checks.http_sample",
            side_effect=[
                (206, 80, None, "HTTP/2"),
                (0, None, None, "curl 28"),
                (200, 30, None, "HTTP/2"),
            ],
        ) as sample:
            items = workload_results(TASK_LABEL, opts, "both", threading.Event())
        self.assertEqual([r.status for r in items], ["Частично", "Успешно"])
        self.assertIn("1/2", items[0].detail)
        self.assertIn("video/", sample.call_args_list[0].kwargs["content_types"])
        with self.assertRaises(ValueError):
            replace(opts, media="https://v.example/1 https://v.example/1").validate()
        with patch("route_manager.task_checks.http3_available", return_value=False):
            skipped = workload_results(
                TASK_LABEL, TaskChecks(enabled="media h3"), "ipv4", threading.Event()
            )
        self.assertIn("нет замера", comparison_summary(skipped, TaskChecks(enabled="media h3")))
        speedrows = [
            Result(route + " · Скорость файла", via=route, status="Успешно", mbps=rate)
            for route, rate in (("Прямое подключение", 20.0), (TASK_LABEL, 10.0))
        ]
        self.assertIn(
            "снижение выше допуска", comparison_summary(speedrows, TaskChecks(enabled="speed"))
        )

    def test_real_http_targets_require_media_and_image_content(self) -> None:
        class Fixture(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                """Serve bounded resources for Windows curl on loopback."""
                body = b"fixture" * 200
                mime = {"/image": "image/jpeg", "/one": "video/mp4", "/two": "text/html"}[self.path]
                self.send_response(200)
                self.send_header("Content-Type", mime)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                """Keep the fixture quiet."""

        with ThreadingHTTPServer(("127.0.0.1", 0), Fixture) as server:
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                base = f"http://127.0.0.1:{server.server_port}"
                cases = TaskChecks(
                    enabled="image media",
                    image=base + "/image",
                    media=base + "/one " + base + "/two",
                )
                image, segments = workload_results(TASK_LABEL, cases, "ipv4", threading.Event())
                self.assertEqual(image.status, "Успешно", image.detail)
                self.assertEqual(segments.status, "Частично", segments.detail)
                self.assertIn("1/2", segments.detail)
            finally:
                server.shutdown()
                worker.join(3)

    def test_package_rollback_keeps_only_previous_verified_version(self) -> None:
        def stage(path: Path, members: dict[str, bytes]) -> None:
            path.mkdir()
            for name, value in members.items():
                (path / name).write_bytes(value)

        with (
            tempfile.TemporaryDirectory() as tmp,
            patch.object(packages, "_write_stage", side_effect=stage),
        ):
            root = Path(tmp) / "flowseal"
            with patch.object(packages, "_verify_stage") as verified:
                for tag in ("2.0.0", "2.0.1", "2.0.1"):
                    packages.activate(root, {"version.txt": tag.encode()}, tag)
                self.assertEqual(verified.call_count, 3)
            backup = root.with_name("flowseal.backup")
            self.assertEqual(packages.installed_version(backup), "2.0.0")
            with (
                patch.object(packages, "guard_path", return_value=Path("guard.exe")),
                patch.object(packages.subprocess, "run") as verify,
            ):
                verify.return_value.returncode = 1
                with self.assertRaises(ValueError):
                    packages.restore_package(root)
                self.assertEqual(packages.installed_version(root), "2.0.1")
                verify.return_value.returncode = 0
                packages.restore_package(root)
                self.assertEqual(packages.installed_version(root), "2.0.0")
                self.assertEqual(
                    [call.args[0][1:] for call in verify.call_args_list],
                    [
                        ["verify-flow", backup],
                        ["verify-flow", backup],
                        ["verify-flow", root.with_name("flowseal.stage")],
                    ],
                )

    def test_gui_select_save_checkpoint_and_help(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, LOCALAPPDATA=tmp):
            root = tk.Tk()
            try:
                app = App(root, Path(tmp), ROOT / "run.pyw")
                page = app.zapret.tasks
                app.show_zapret()
                app.zapret.pages.select(page)
                page.preset.set("Голос Discord")
                page.choose_preset()
                self.assertEqual((app.zapret.selected_profile(), page.rules()), (TASK_MODE, "0010"))
                page.methods[0].current(7)
                page.changed()
                page.values["repeats"].set("3")
                app.save_zapret()
                cfg = load_settings(app.settings_path)
                self.assertEqual(cfg.task_rules, "7010")
                self.assertEqual(TaskChecks.load(cfg.task_checks).repeats, "3")
                app.running_settings = cfg
                app.pending = {"zapret"}
                app.ready_engines = app.expected_engines = {"zapret"}
                page.remember()
                page.methods[0].current(0)
                page.restore()
                self.assertEqual(page.rules(), cfg.task_rules)
                from route_manager import PROFILE

                self.assertEqual(app.settings_path.parent, Path(tmp) / PROFILE)
                checkpoints = json.loads(load_settings(app.settings_path).task_good)
                self.assertEqual(checkpoints[page.network.get()]["version"], "2.0.0")
                self.assertIn("zapret_tasks", {a.key for a in ARTICLES})
                app.help.show("zapret_tasks")
                self.assertIn("медиасегмент", app.help.body.get("1.0", "end").lower())
            finally:
                for job in root.tk.call("after", "info"):
                    root.after_cancel(job)
                root.destroy()
