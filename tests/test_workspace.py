"""Compatibility between the WPF dashboard and the live Windows editors."""

import io
import json
import os
import sys
import tempfile
import threading
import time
import tkinter as tk
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.config import load_settings, read_settings_file, save_settings  # noqa: E402
from route_manager.editor_view import Node  # noqa: E402
from route_manager.gui import App  # noqa: E402
from route_manager.profiles import STRATEGIES, load_profiles, save_profiles, template  # noqa: E402
from route_manager.route_trace import Attempt  # noqa: E402
from route_manager.runtime import Session, Update  # noqa: E402
from route_manager.simple_mode import SimpleOptions  # noqa: E402
from route_manager.tor_access import TorAccessError  # noqa: E402
from route_manager.workspace import DesktopChannel, Workspace, import_previous, parse  # noqa: E402


class MigrationTests(unittest.TestCase):
    def test_import_encrypted_profiles(self) -> None:
        """Preserve all strategy IDs and leave both original encrypted files untouched."""
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        old, new = base / "FLURUX Dev", base / "FLURUX"
        path = old / "settings.json"
        personal = str(old / "custom" / "tor.exe")
        save_settings(
            path, replace(load_settings(path), exit_country="DE", motion="off", tor=personal)
        )
        entries = [template(key) for key in STRATEGIES]
        save_profiles(old / "profiles.dpapi", entries)
        snapshot = {item: item.read_bytes() for item in old.iterdir()}
        import_previous(old, new)
        self.assertEqual(load_settings(new / "settings.json").exit_country, "DE")
        self.assertEqual(load_settings(new / "settings.json").tor, personal)
        self.assertEqual(load_profiles(new / "profiles.dpapi"), entries)
        self.assertEqual(snapshot, {item: item.read_bytes() for item in old.iterdir()})
        with self.assertRaises(FileExistsError):
            import_previous(old, new)

    def test_bad_profile(self) -> None:
        """Reject a corrupt source before committing either new file."""
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (base / "profiles.dpapi").write_bytes(b"invalid")
        with self.assertRaises((ValueError, OSError)):
            import_previous(base, base / "copy")
        self.assertFalse((base / "copy/settings.json").exists())

    def test_channel(self) -> None:
        """Require two strings and enforce the frame bound."""
        self.assertEqual(parse(b'["open","dns"]\n'), ("open", "dns"))
        for data in (
            b'["open"]\n',
            b'["open",{}]\n',
            b'["a","b"]',
            b'["x","' + b"x" * 2048 + b'"]\n',
        ):
            with self.assertRaises(ValueError):
                parse(data)

    def test_disconnect_preempts_a_full_queue(self) -> None:
        """Drop pending commands on EOF, a malformed frame or an explicit close."""
        for ending in (b"", b"bad\n", b'["close",""]\n'):
            with (
                self.subTest(ending=ending),
                patch("route_manager.workspace.enable_inline"),
                patch("sys.stdin") as source,
            ):
                source.buffer = io.BytesIO(b'["start",""]\n' * 80 + ending)
                channel = DesktopChannel(Mock())
                self.assertTrue(channel.answer.wait(2))
                # Synchronize with the end of the queue drain before inspecting it.
                channel._enqueue(("start", ""))
                self.assertTrue(channel.closed)
                self.assertEqual(channel.inbox.get_nowait(), ("close", ""))
                self.assertTrue(channel.inbox.empty())

    def test_lost_output_cancels_confirmation(self) -> None:
        """Refuse a pending action when the dashboard cannot display the question."""
        with (
            patch("route_manager.workspace.enable_inline"),
            patch("route_manager.workspace.threading.Thread"),
            patch("sys.stdout") as sink,
        ):
            channel = DesktopChannel(Mock())
            channel._enqueue(("start", ""))
            sink.buffer.flush.side_effect = BrokenPipeError()
            self.assertEqual(channel._prompt("-type", "yesno"), "no")
            self.assertTrue(channel.closed)
            self.assertEqual(channel._prompt("-type", "okcancel"), "cancel")
            self.assertEqual(channel.inbox.get_nowait(), ("close", ""))
            self.assertTrue(channel.inbox.empty())

    def test_overload_acknowledges_refused_commands_and_resumes(self) -> None:
        """A burst must not impersonate a client shutdown or delay a question response."""
        for count in (64, 65, 256):
            with (
                self.subTest(count=count),
                patch("route_manager.workspace.enable_inline"),
                patch("route_manager.workspace.threading.Thread"),
            ):
                channel = DesktopChannel(Mock())
                channel.question = 1
                incoming = io.BytesIO(b'["open","help"]\n' * count + b'["answer","1:yes"]\n')

                def consume(size: int) -> bytes:
                    data = incoming.readline(size)
                    if data:
                        return data
                    self.assertFalse(channel.closed)
                    self.assertTrue(channel.confirmed)
                    self.assertEqual(channel.take_rejections(), 0)
                    for _ in range(64):
                        self.assertEqual(channel.inbox.get_nowait(), ("open", "help"))
                    self.assertEqual(channel.take_rejections(), count - 64)
                    self.assertEqual(channel.take_rejections(), 0)
                    channel._enqueue(("open", "dns"))
                    self.assertEqual(channel.inbox.get_nowait(), ("open", "dns"))
                    return b""

                with patch("sys.stdin") as source:
                    source.buffer.readline.side_effect = consume
                    channel._read()
                self.assertTrue(channel.closed)
                self.assertEqual(channel.inbox.get_nowait(), ("close", ""))


class DashboardTests(unittest.TestCase):
    def setUp(self) -> None:
        base = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.dict(os.environ, LOCALAPPDATA=str(base)))
        self.root = tk.Tk()
        self.root.geometry("+5000+5000")
        self.root.withdraw()
        self.addCleanup(self.finish)
        self.app = App(self.root, base / "none", ROOT / "run.pyw")
        self.app.hosted = True
        self.view = Workspace(self.app)

    def finish(self) -> None:
        """Clean pending callbacks before destroying the Tcl interpreter."""
        for task in self.root.tk.call("after", "info"):
            self.root.after_cancel(task)
        self.root.destroy()

    def test_owner_loss_stops_the_dashboard_before_dispatch(self) -> None:
        """Close the controller even when a command was dequeued during a disconnect."""
        with patch("route_manager.workspace.threading.Thread"):
            channel = DesktopChannel(self.root)
        self.view.channel = channel
        self.view.inbox = channel.inbox

        def disconnected() -> tuple[str, str]:
            channel.closed = True
            return "start", ""

        with (
            patch.object(channel.inbox, "get_nowait", side_effect=disconnected),
            patch.object(self.view, "execute") as execute,
        ):
            self.view._poll()
            execute.assert_not_called()
            self.assertTrue(self.app.closing)
            self.assertTrue(self.app.check_stop.is_set())

    def test_network_history_and_review(self) -> None:
        """Use the visible summary controls to forget a group and replay a report."""
        from route_manager.flurux_review import SelectionReport

        panel = self.app.flurux
        history = panel.history
        history.memory.save("a" * 64, "split", (b"home",))
        history.memory.save("b" * 64, "overlap", (b"home",))
        history.memory.save("c" * 64, "disorder", (b"away",))
        self.view.execute("mode", "off")
        self.view.execute("open", "flurux")
        panel.pages.select(history)
        self.root.update()
        panel.controls()
        self.assertEqual(len(history.records), 3)
        history.show_report(SelectionReport("12:00", "split", "Проверка", (), (), False))
        history.priority.current(2)
        history.priority.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertIn("Discord", history.text.get("1.0", "end"))
        self.assertIn("Проверка", history.text.get("1.0", "end"))
        history.saved.current(1)
        history.drop.invoke()
        self.assertEqual([entry.key for entry in history.records], ["c" * 64])
        self.assertEqual(history.memory.read("a" * 64), "")
        self.assertEqual(history.memory.read("c" * 64), "disorder")

    def test_history_explanation_replays_after_reset_and_expiry_tracks_selection(self) -> None:
        from time import localtime, strftime

        from route_manager.flurux_memory import LIFETIME, HistoryDecision
        from route_manager.flurux_review import SelectionReport
        from route_manager.flurux_timeline import Timeline

        panel = self.app.flurux
        history = panel.history
        self.view.execute("mode", "off")
        self.view.execute("open", "flurux")
        panel.pages.select(history)
        self.root.update()
        with patch("route_manager.flurux_memory.time", return_value=1700000000) as clock:
            history.memory.save("a" * 64, "split", (b"private-network",))
            clock.return_value += 3600
            history.memory.save("b" * 64, "overlap", (b"other-network",))
            previous = history.memory.path.read_bytes()
            history.refresh()
            for index in (0, 1):
                history.saved.current(index)
                history.saved.event_generate("<<ComboboxSelected>>")
                self.root.update()
                until = strftime(
                    "%d.%m %H:%M:%S", localtime(history.records[index].time + LIFETIME)
                )
                self.assertIn(until, str(history.expiry.cget("text")))
            self.assertEqual(history.memory.path.read_bytes(), previous)
        report = SelectionReport(
            "2026-01-01 12:02:00",
            "split",
            "Частичный результат",
            (),
            (),
            False,
            timeline=Timeline("Подключение", 100, (), False),
            history=HistoryDecision("conditions", write="partial"),
        )
        history.show_report(report)
        target = Path(os.environ["LOCALAPPDATA"]) / "history.json"
        with patch("tkinter.filedialog.asksaveasfilename", return_value=str(target)):
            history.save_file.invoke()
        self.assertNotIn("private-network", target.read_text("utf-8"))
        self.assertTrue(history.memory.forget())
        history.clear_reports()
        with patch("tkinter.filedialog.askopenfilename", return_value=str(target)):
            history.open_file.invoke()
        self.assertIn("Сеть знакома", history._summary())
        history.steps.invoke()
        self.assertIn("Сеть знакома", history._summary())
        self.assertIn("Частичный результат не записан", history._summary())
        self.assertFalse(history.memory.path.exists())

    def test_history_refresh_never_switches_the_target_of_forget(self) -> None:
        """Keep the selected record across updates and reject stale deletion requests."""
        panel = self.app.flurux
        history = panel.history
        self.view.execute("mode", "off")
        self.view.execute("open", "flurux")
        panel.pages.select(history)
        self.root.update()
        with patch("route_manager.flurux_memory.time", return_value=1700000000) as clock:
            history.memory.save("a" * 64, "split", (b"home",))
            clock.return_value += 1
            history.memory.save("b" * 64, "overlap", (b"away",))
            history.refresh()
            panel.controls()
            history.saved.current(1)
            clock.return_value += 1
            history.memory.save("c" * 64, "disorder", (b"work",))
            history.refresh()
            self.assertEqual(history.saved.current(), 2)
            self.assertEqual(history.records[2].key, "a" * 64)
            clock.return_value += 1
            history.memory.save("a" * 64, "overlap", (b"home",))
            self.assertFalse(history.drop.instate(["disabled"]))
            history.drop.invoke()
            self.assertEqual(history.memory.read("a" * 64), "overlap")
            self.assertEqual(history.saved.current(), -1)
            history.refresh()
            self.assertTrue(history.drop.instate(["disabled"]))
            self.assertEqual(history.saved.current(), -1)
            history.saved.current(0)
            history.saved.event_generate("<<ComboboxSelected>>")
            self.root.update()
            history.drop.invoke()
            self.assertEqual(history.memory.read("a" * 64), "")
            self.assertEqual(history.memory.read("b" * 64), "overlap")
            self.assertEqual(history.memory.read("c" * 64), "disorder")
            self.assertTrue(history.drop.instate(["disabled"]))

    def test_task_observations_stay_with_the_selected_attempt_and_are_read_only_in_files(
        self,
    ) -> None:
        from route_manager.flurux_review import Candidate, Observation, SelectionReport
        from route_manager.flurux_service_report import ReviewScope, ServiceRun, ServiceSample

        history = self.app.flurux.history
        self.view.execute("mode", "off")
        self.view.execute("open", "flurux")
        self.app.flurux.pages.select(history)
        self.root.update()
        self.assertTrue(history.tasks.instate(["disabled"]))
        checked = Candidate(
            "split",
            "После запуска",
            (
                Observation("YouTube", 0, 1, 0, "тайм-аут"),
                Observation("Discord", 1, 1, 12, ""),
            ),
        )
        item = SelectionReport(
            "2026-01-01 12:00:00", "split", "Частичный результат", (checked,), (), False
        )
        scope = ReviewScope.for_networks((b"adapter",))
        assert scope
        history.show_report(item, scope)
        history.tasks.invoke()
        editor = history.task_editor
        self.assertEqual(editor.winfo_manager(), "grid")
        self.assertIn("выполнено 1 из 2", history._summary())
        self.assertTrue(history.save_file.instate(["disabled"]))
        editor.sites["YouTube"].set(False)
        editor.video.set("Есть остановки")
        editor.video.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertIn("выполнено 1 из 2 · со сбоями 1", history._summary())
        self.assertNotIn("YouTube", history._summary())
        row = ServiceSample("Сайт · Discord", "IPv4", "Успешно", "", 20, None, None, None)
        self.assertTrue(history.attach_services(scope, ServiceRun(item.timestamp, (row,))))
        self.assertEqual(editor.video.get(), "Есть остановки")
        previous = history.report
        assert previous
        # Two identical records within one second must remain separately editable.
        incoming = replace(previous)
        history.show_report(incoming)
        self.assertIs(history.report, previous)
        self.assertEqual(history.attempts.current(), 1)
        editor.voice.set("Слышно обоих")
        editor.voice.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertIs(history.recent[0], incoming)
        self.assertIs(history.recent[1], history.report)
        self.assertIn("выполнено 2 из 3", history._summary())
        history.tasks.invoke()
        self.assertFalse(editor.winfo_manager())
        self.assertIn("пользователь · Слышно обоих", history._summary())
        target = Path(os.environ["LOCALAPPDATA"]) / "tasks.json"
        with patch("tkinter.filedialog.asksaveasfilename", return_value=str(target)):
            history.save_file.invoke()
        with patch("tkinter.filedialog.askopenfilename", return_value=str(target)):
            history.open_file.invoke()
        history.tasks.invoke()
        self.assertFalse(editor.winfo_manager())
        self.assertIn("Из файла", history._summary())
        self.assertIn("пользователь · Слышно обоих", history._summary())
        snapshot = history.report
        history.reset_tasks()
        self.assertIs(history.report, snapshot)
        history.open_file.invoke()
        history.tasks.invoke()
        history.reset_tasks()
        self.assertIsNone(history.recent[0].profile)
        self.assertIsNotNone(history.recent[1].profile)
        self.assertIsNotNone(history.recent[0].services)
        self.assertTrue(editor.sites["YouTube"].get())
        history.clear_reports()
        self.assertFalse(editor.winfo_manager())
        self.assertFalse(self.app.session)

    def test_review_file_never_replaces_local_attempts_or_settings(self) -> None:
        """Incoming measurements leave the preview and its priority intact."""
        from route_manager.flurux_review import SelectionReport

        panel = self.app.flurux.history
        first = SelectionReport("2026-01-01 12:00:00", "", "Подбор отменён", (), (), False)
        panel.show_report(first)
        panel.priority.current(1)
        target = Path(os.environ["LOCALAPPDATA"]) / "trial.json"
        with patch("tkinter.filedialog.asksaveasfilename", return_value=str(target)):
            panel.save_file.invoke()
        self.assertTrue(target.exists())
        panel.priority.current(2)
        panel.show_report(None)
        self.assertEqual(panel.recent, [first])
        with patch("tkinter.filedialog.askopenfilename", return_value=str(target)):
            panel.open_file.invoke()
        self.assertEqual(panel.preview, first)
        self.assertIn("Из файла", panel.text.get("1.0", "end"))
        self.assertTrue(panel.drop.instate(["disabled"]))
        self.assertTrue(panel.save_file.instate(["disabled"]))
        for i in range(1, 10):
            panel.show_report(replace(first, timestamp=f"2026-01-01 12:00:0{i}"))
        self.assertEqual(panel.report, first)
        self.assertEqual(panel.priority.get(), "YouTube")
        self.assertEqual(len(panel.recent), 8)
        panel.open_file.invoke()
        self.assertIsNone(panel.preview)
        self.assertEqual(panel.report, panel.recent[0])
        self.assertEqual(panel.priority.get(), "Discord")
        panel.attempts.current(2)
        panel.attempts.event_generate("<<ComboboxSelected>>")
        self.root.update()
        self.assertEqual(panel.report, panel.recent[2])
        target.write_text("{}", encoding="utf-8")
        with patch("tkinter.filedialog.askopenfilename", return_value=str(target)):
            panel.open_file.invoke()
        self.assertEqual(panel.report, panel.recent[2])
        self.assertIsNone(panel.preview)
        panel.clear_reports()
        self.assertIsNone(panel.report)
        self.assertEqual(panel.recent, [])
        self.assertTrue(target.exists())
        self.assertFalse(self.app.session)

    def test_editor_navigation(self) -> None:
        """Reach each underlying page and return without disconnecting."""
        self.view.execute("mode", "off")
        for key, name in (
            ("cascade", "Каскады"),
            ("connection", "Подключение"),
            ("zapret", "Zapret"),
            ("flurux", "Zapret-FLURUX"),
            ("settings", "Настройки"),
            ("mesh", "Mesh"),
            ("dns", "База DNS"),
            ("log", "Журнал"),
            ("tests", "Тесты"),
            ("help", "Справка"),
        ):
            with self.subTest(name=name):
                self.view.execute("open", key)
                self.root.update()
                tabs = self.app.help.tabs
                self.assertEqual(tabs.tab(tabs.select(), "text"), name)
                self.app.dismiss()
                self.assertFalse(self.app.closing)
                self.assertEqual(self.root.state(), "withdrawn")
        self.view.execute("open", "simple")
        self.assertFalse(self.view.snapshot()["simple"])
        self.view.execute("open", "backup")
        self.assertTrue(self.app.backup.winfo_manager())

    def fields(self) -> list[Node]:
        """Collect all controls exposed by the current form."""

        def flatten(node: Node) -> list[Node]:
            return [node, *(child for item in node.get("items", []) for child in flatten(item))]

        editor = self.view.snapshot()["editor"]
        assert isinstance(editor, dict)
        return flatten(editor["content"])

    def test_setting_links_select_tabs_without_changing_rules(self) -> None:
        """Reach each indexed tab without saving, connecting or applying changes."""
        self.view.execute("mode", "off")
        original = self.app.settings_path.read_bytes()
        initial = self.view.snapshot()["preferences"]
        for key, label in (
            ("flurux-limits", "Порты TLS"),
            ("flurux-auto", "Повторять подбор после двух сбоев"),
            ("flurux-rules", "Discord · голос и STUN"),
        ):
            with self.subTest(key=key):
                self.view.execute("open", key)
                self.root.update()
                self.assertEqual(self.view.snapshot()["editor"]["key"], "flurux")
                self.assertTrue(
                    any(n.get("text") == label or n.get("name") == label for n in self.fields())
                )
                self.assertEqual(self.view.snapshot()["preferences"], initial)
        self.assertIsNone(self.app.session)
        self.assertEqual(self.app.settings_path.read_bytes(), original)
        self.view.execute("tor-scope", "")
        self.view.execute("open", "flurux-auto")
        self.assertEqual(self.view.snapshot()["editor"]["key"], "dialog1")
        self.view.execute("back", "")
        self.assertTrue(any(n.get("text") == "Discord · голос и STUN" for n in self.fields()))
        with self.assertRaises(ValueError):
            self.view.execute("open", "flurux-unknown")

    def test_search_metadata_is_a_closed_set(self) -> None:
        """Show only known preferences in full mode, never arbitrary user strings."""
        self.view.execute("mode", "off")
        self.app.bridge_sets["obfs4"] = "PRIVATE-BRIDGE"
        self.app.advanced.current["password"] = "PRIVATE-CREDENTIAL"
        self.app.tor.set("PRIVATE-PATH")
        self.app.flurux.target.set("PRIVATE-SITE")
        self.app.flurux.voice.set(False)
        values = self.view.snapshot()["preferences"]
        self.assertEqual(
            set(values), {"voice", "youtube", "discord", "quic", "lists", "watch", "scope", "paths"}
        )
        self.assertEqual(values["voice"], "Выключено")
        self.assertNotIn("PRIVATE", json.dumps(values))
        self.view.execute("mode", "on")
        self.assertEqual(self.view.snapshot()["preferences"], {})

    def test_layout_is_persistent_bounded_and_independent_of_routes(self) -> None:
        from route_manager.desktop_layout import DesktopLayout

        self.view.execute("region", "Германия")
        self.view.execute("route", "Zapret-FLURUX + Tor")
        original = load_settings(self.app.settings_path)
        self.view.execute("motion", "off")
        self.view.execute("layout-menu", "icons")
        self.view.execute("layout-density", "compact")
        for key in ("dns", "tests", "mesh"):
            self.view.execute("layout-pin", key)
        expected = DesktopLayout("compact", "icons", ("dns", "tests", "mesh"))
        self.assertEqual(self.app.desktop_layout, expected)
        self.assertEqual(self.app._settings_snapshot().desktop_layout, expected.encode())
        self.assertEqual(load_settings(self.app.settings_path).desktop_layout, expected.encode())
        for key in ("secret", "home", "log"):
            with self.assertRaises(ValueError):
                self.view.execute("layout-pin", key)
        with patch("route_manager.workspace.save_settings", side_effect=OSError):
            with self.assertRaises(OSError):
                self.view.execute("layout-reset", "")
        self.assertEqual(self.app.desktop_layout, expected)
        self.assertEqual(self.app.motion.preference, "off")
        self.view.execute("layout-pin", "tests")
        self.assertEqual(self.app.desktop_layout.pins, ("dns", "mesh"))
        self.view.execute("layout-reset", "")
        self.assertEqual(self.app.motion.preference, "system")
        self.assertEqual(
            load_settings(self.app.settings_path),
            replace(original, motion="system", desktop_layout=DesktopLayout().encode()),
        )

    def test_layout_accepts_existing_profiles_and_rejects_untrusted_keys(self) -> None:
        from route_manager.desktop_layout import DesktopLayout
        from route_manager.setup_guide import validate_preferences

        self.assertEqual(DesktopLayout.read("{}"), DesktopLayout())
        for raw in (
            '{"pins":["log","log"]}',
            '{"pins":"dns"}',
            '{"density":"tiny"}',
            '{"menu":null}',
            '{"pins":[{}]}',
            '{"route":"TOR"}',
        ):
            with self.assertRaises(ValueError):
                validate_preferences(
                    replace(load_settings(self.app.settings_path), desktop_layout=raw)
                )

    def test_hidden_controllers(self) -> None:
        """Load forms including nested tabs without mapping Tk or losing the active form."""
        for page in (
            "simple",
            "settings",
            "connection",
            "mesh",
            "zapret",
            "flurux",
            "cascade",
            "dns",
            "tests",
            "log",
            "help",
            "guide",
            "backup",
            "incidents",
        ):
            with self.subTest(page=page):
                self.view.execute("open", page)
                self.root.update()
                fields = self.fields()
                self.assertTrue(any(n.get("id") for n in fields))
                self.assertEqual(self.root.state(), "withdrawn")
                for dialog in self.view.editor.dialogs:
                    self.assertEqual(dialog.state(), "withdrawn")
                for tab in [n for n in fields if n.get("kind") == "tabs"]:
                    for index in range(len(tab["choices"])):
                        self.view.execute("pick", f"{tab['id']}:{index}")
                        self.root.update()
                        self.assertGreater(len(self.fields()), 2)
                        json.dumps(self.view.snapshot())
                self.view.execute("back", "")
                self.assertIsNone(self.view.snapshot()["editor"])

    def test_tor_trial_stays_local_and_returns_to_settings(self) -> None:
        """Exercise the hosted performance dialog without opening an external connection."""
        app = self.app
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"tor"}
        app.ready_engines = {"tor"}
        app.tor_ready = True
        app.running_settings = replace(load_settings(app.settings_path), mode="tor")
        self.view.execute("open", "simple")
        self.root.update()

        def press(name: str) -> None:
            """Press a visible button through the same command used by WPF."""
            button = next(
                n for n in self.fields() if n["kind"] == "button" and n.get("text") == name
            )
            self.view.execute("press", str(button["id"]))
            self.root.update()

        press("Производительность Tor…")
        press("Длительный тест TOR")
        fields = [n.get("text") for n in self.fields()]
        self.assertIn("Сравнение Conflux", fields)
        self.assertNotIn("Сервер UDP · STUN", fields)
        panel = app.services.long
        panel.target.set("720p")
        panel.compare.current(1)
        press("Начать")
        self.assertIsNone(panel.monitor)
        panel.compare.current(0)
        with (
            patch("route_manager.stability_run.service_home") as site,
            patch("route_manager.stability_run.service_datagrams") as udp,
        ):
            press("Начать")
            self.assertEqual(panel.run.plan.tasks, ("video",))
            self.assertEqual(panel.run.plan.target, 720)
            press("Остановить")
            panel.poll()
            self.assertTrue(panel.run.cancelled)
            self.assertFalse(app.session.stop.is_set())
            site.assert_not_called()
            udp.assert_not_called()
        self.view.execute("back", "")
        self.assertEqual(self.view.snapshot()["editor"]["key"], "simple")
        self.view.execute("back", "")
        self.assertIsNone(self.view.snapshot()["editor"])

    def test_tor_series_survives_reconnects(self) -> None:
        """Complete four controlled trials with a simulated player and no network."""
        from route_manager.browser_bridge import BrowserStatus
        from route_manager.playback import Playback
        from route_manager.tor_video import TorVideo
        from route_manager.youtube_backup import BackupRun

        app = self.app
        app.backup.opening = "profile"
        app.backup.pair = "test-pair"
        panel = app.services.long
        for i, mode in enumerate("0110"):
            app.session = Session(app.data, app.entry, app.events)
            app.pending = {"tor"}
            app.ready_engines = {"tor"}
            app.tor_ready = True
            app.running_settings = replace(
                load_settings(app.settings_path),
                mode="tor",
                tor_video=TorVideo(conflux=mode).encode(),
            )
            player = BackupRun(app.data, app.running_settings, player_only=True)
            app.backup.run = player
            panel.open_tor()
            panel.configure_plan()
            panel.compare.current(1)
            panel.target.set("720p")
            with patch("route_manager.stability_gui.monotonic", return_value=100.0) as now:
                panel.start()
                self.assertIsNotNone(panel.monitor, panel.notice.get())
                for t in range(0, 601, 4):
                    now.return_value = 100.0 + t
                    player.last_player = BrowserStatus(
                        "firefox",
                        "watch",
                        720,
                        now.return_value,
                        Playback(
                            720,
                            1280,
                            first_ms=200,
                            frames=1 + t * 25,
                            stream="s12345678",
                            state="playing",
                        ),
                    )
                    panel.poll()
                self.assertIsNone(panel.monitor)
                self.assertEqual(len(panel.series.results), i + 1, panel.run.series_note)
                self.assertFalse(player.stop.is_set())
                self.assertFalse(app.session.stop.is_set())
                self.assertNotIn("test-pair", panel.path.read_text(encoding="utf-8-sig"))
            panel.leave()
            app.backup.run = None
        self.assertIn("Устойчивого преимущества нет", panel.run.report())
        self.assertNotIn("s12345678", panel.run.report())

    def test_service_editor(self) -> None:
        """Display service diagnostics without opening a connection or running probes."""
        self.app.running_settings = load_settings(self.app.settings_path)
        with patch.object(self.app.services, "available", return_value=True):
            self.view.execute("open", "services_test")
            self.root.update()
            self.assertTrue(any(n["kind"] == "button" for n in self.fields()))
            self.assertEqual(self.root.state(), "withdrawn")
            self.view.execute("back", "")
            self.assertIsNone(self.view.snapshot()["editor"])

    def test_tor_preview_keeps_draft_and_forgets_example(self) -> None:
        """Examine an unsaved exclusion, change the example and return to the same editor."""
        self.view.execute("route", "TOR")
        self.view.execute("tor-scope", "")
        self.root.update()

        def field(name: str) -> Node:
            nodes = self.fields()
            return next((n for n in nodes if n.get("name") == name), None) or next(
                n for n in nodes if n.get("text") == name
            )

        def press(name: str) -> None:
            self.view.execute("press", str(field(name)["id"]))
            self.root.update()

        def edit(name: str, value: str) -> None:
            self.view.execute("edit", f"{field(name)['id']}:{value}")
            self.root.update()

        selection = field("Область действия TOR")
        self.view.execute("pick", f"{selection['id']}:3")
        self.root.update()
        prefix = "# 🔎 список\r\n"
        edit("Сайты и сети TOR", prefix + "site.test\n" * 35)
        press("Проверить списки…")
        self.assertTrue(field("1 / 2   ·   Всего 34"))
        press("Далее")
        self.assertTrue(field("2 / 2   ·   Всего 34"))
        press("Перейти к записи")
        self.assertEqual(
            field("Сайты и сети TOR")["select_start"],
            len(prefix.encode("utf-16-le")) // 2 + 31 * 10,
        )
        edit("Сайты и сети TOR", "site.test, SITE.test")
        press("Проверить списки…")
        self.assertTrue(field("Повторы · Повтор записи"))
        press("Убрать повторы")
        self.assertTrue(field("Замечаний нет"))
        press("Отменить очистку")
        press("Перейти к записи")
        focused = field("Сайты и сети TOR")
        self.assertEqual(focused["text"], "site.test, SITE.test")
        self.assertEqual((focused["select_start"], focused["select_length"]), (11, 9))
        press("Проверить списки…")
        press("Убрать повторы")
        press("К спискам")
        self.assertEqual(field("Сайты и сети TOR")["text"], "site.test")
        self.assertEqual(self.app.scope.mode, "local")
        press("Повторить проверку при смене маршрута")
        press("Маршруты Windows…")
        self.assertTrue(field("Нет активного сеанса TOR"))
        press("Обновить снимок")
        self.assertTrue(field("Адаптер FLURUX-Tor"))
        press("К спискам")
        self.assertEqual(field("Сайты и сети TOR")["text"], "site.test")
        press("Проверить правило…")
        edit("Домен без https://", "private.site.test")
        press("Рассчитать маршрут")
        self.assertTrue(field("Напрямую · виден ваш IP"))
        self.assertTrue(field("Ваш домен · site.test"))
        edit("Домен без https://", "else.test")
        self.assertFalse(any(n.get("text") == "Напрямую · виден ваш IP" for n in self.fields()))
        from route_manager.tor_scope import ru_networks

        prefix_ru = ru_networks()[0]
        sample_ip = prefix_ru.split("/")[0]
        edit("IP сайта · IPv4 или IPv6", sample_ip)
        press("Рассчитать маршрут")
        self.assertTrue(field("Сети РФ · " + prefix_ru))
        press("Отключить сети РФ в черновике")
        self.assertTrue(self.app.scope.ru_ips)
        edit("Домен без https://", "site.ru")
        press("Рассчитать маршрут")
        self.assertTrue(field("Домены РФ · ru"))
        press("К спискам")
        self.assertEqual(field("Сайты и сети TOR")["text"], "site.test")
        self.assertEqual(self.app.scope.mode, "local")
        press("Сохранить")
        saved = load_settings(self.app.settings_path)
        self.assertNotIn("private.site.test", saved.tor_scope)
        self.assertNotIn(sample_ip, saved.tor_scope)
        self.assertFalse(self.app.scope.ru_ips)
        self.assertTrue(self.app.scope.ru_domains)
        self.assertIn("site.test", saved.tor_scope)
        self.assertEqual(saved.tor_recheck, "off")
        self.assertEqual(self.app._settings_snapshot().tor_recheck, "off")

    def test_tor_scope_and_paths(self) -> None:
        """Save two independent lists in the hosted editor and check both controls."""
        from route_manager.tor_scope import TorScope
        from route_manager.tor_video import TorVideo

        self.view.execute("route", "TOR")
        self.view.execute("tor-paths", "on")
        self.assertTrue(self.view.snapshot()["multi_path"])
        self.view.execute("tor-scope", "")
        self.root.update()

        def choose(label: str) -> None:
            box = next(n for n in self.fields() if n["kind"] == "choice" and label in n["choices"])
            self.view.execute("pick", f"{box['id']}:{box['choices'].index(label)}")
            self.root.update()

        def press(title: str) -> None:
            field = next(n for n in self.fields() if n.get("text") == title)
            self.view.execute("press", str(field["id"]))
            self.root.update()

        choose("Только выбранные")
        edits = [n for n in self.fields() if n["kind"] == "text"]
        self.assertEqual(len(edits), 2)
        self.view.execute("edit", f"{edits[0]['id']}:firefox.exe")
        choose("Всё, кроме исключений")
        edits = [n for n in self.fields() if n["kind"] == "text"]
        self.view.execute("edit", f"{edits[1]['id']}:example.org")
        press("Сети РФ · IPv4 и IPv6")
        press("Несколько путей · Conflux")
        press("Сохранить")
        saved = load_settings(self.app.settings_path)
        scope = TorScope.read(saved.tor_scope)
        self.assertEqual(scope.mode, "exclude")
        self.assertEqual(scope.include.programs, "firefox.exe")
        self.assertEqual(scope.exclude.sites, "example.org")
        self.assertTrue(scope.ru_domains)
        self.assertFalse(scope.ru_ips)
        self.assertEqual(TorVideo.read(saved.tor_video).conflux, "0")
        self.assertFalse(self.view.snapshot()["multi_path"])
        self.assertEqual(self.app._settings_snapshot().tor_scope, scope.encode())
        self.view.execute("back", "")
        self.view.execute("open", "settings")
        press("Маршрутизация TOR…")
        self.assertTrue(any(n.get("text") == "example.org" for n in self.fields()))
        self.view.execute("back", "")

        self.app.video = replace(self.app.video, priority="latency", maximum=True)
        for action in ("on", "off", "on", "auto"):
            self.view.execute("tor-paths", action)
            saved = load_settings(self.app.settings_path)
            video = TorVideo.read(saved.tor_video)
            self.assertEqual(video.priority, "latency")
            self.assertTrue(video.maximum)
            self.assertEqual(saved.tor_scope, scope.encode())
        self.assertTrue(self.view.snapshot()["auto_paths"])
        video = TorVideo.read(load_settings(self.app.settings_path).tor_video)
        self.assertEqual((video.conflux, video.priority), ("auto", "latency"))

    def test_tor_compare_active_saved_and_draft(self) -> None:
        """Check equal-length edits and keep the running policy unchanged on save."""
        from route_manager.tor_scope import Targets, TorScope
        from route_manager.tor_video import TorVideo

        self.view.execute("route", "TOR")
        app = self.app
        session = Session(app.data, app.entry, app.events)
        session.scope = TorScope("exclude", exclude=Targets(sites="one.test"))
        app.session = session
        app.pending = {"tor"}
        app.running_settings = replace(app._settings_snapshot(), tor_scope=session.scope.encode())
        app.scope = TorScope("exclude", exclude=Targets(sites="two.test"))
        app.video = TorVideo(conflux="1", priority="latency")
        self.view.execute("tor-scope", "")
        self.root.update()

        def field(label: str) -> Node:
            return next(n for n in self.fields() if label in (n.get("name"), n.get("text")))

        def press(label: str) -> None:
            self.view.execute("press", str(field(label)["id"]))
            self.root.update()

        self.view.execute("edit", f"{field('Сайты и сети TOR')['id']}:new.test")
        self.root.update()
        press("Авто")
        press("Сравнить…")
        for index, (left, right) in enumerate([("one", "two"), ("one", "new"), ("two", "new")]):
            self.view.execute("pick", f"{field('Сравнить настройки')['id']}:{index}")
            self.root.update()
            self.assertIn(left + ".test", field("Правила слева")["text"])
            self.assertIn(right + ".test", field("Правила справа")["text"])
            self.assertTrue(
                any(
                    "Сайты и сети" in n.get("text", "")
                    and n.get("text", "").startswith("Отличаются")
                    for n in self.fields()
                )
            )
        press("К спискам")
        press("Сохранить")
        self.assertEqual(session.scope.exclude.sites, "one.test")
        self.assertEqual(app.scope.exclude.sites, "new.test")
        self.assertEqual(app.video, TorVideo(priority="latency"))
        self.assertEqual(TorVideo.read(app.running_settings.tor_video), TorVideo())
        self.view.execute("back", "")
        with self.assertRaisesRegex(ValueError, "unavailable command"):
            self.view.execute("tor-paths", "off")
        self.assertEqual(app.video.conflux, "auto")
        session.stop.set()
        app.pending.clear()
        app.session = None
        app.running_settings = None
        saved = replace(load_settings(app.settings_path), mode="tor", tor="tor.exe")
        with (
            patch("route_manager.gui.tun_preflight") as preflight,
            patch("route_manager.gui.prepare_tor", return_value=Mock(port=19050)),
            patch.object(Session, "start") as start,
        ):
            app.start(saved, simple=True)
        preflight.assert_called_once_with(app.entry)
        start.assert_called_once()
        assert app.session is not None and app.running_settings is not None
        self.assertIsNot(app.session, session)
        self.assertEqual(app.session.scope.exclude.sites, "new.test")
        self.assertEqual(TorVideo.read(app.running_settings.tor_video), app.video)

    def test_tor_performance_shared_editor(self) -> None:
        """Configure video through the same WPF protocol on both pages."""
        from route_manager.config import load_settings
        from route_manager.tor_video import TorVideo

        def press(title: str) -> None:
            button = next(n for n in self.fields() if n["kind"] == "button" and n["text"] == title)
            self.view.execute("press", str(button["id"]))
            self.root.update()

        self.view.execute("open", "simple")
        press("Производительность Tor…")
        self.assertFalse(self.view.editor.dialogs[-1].winfo_ismapped())
        self.assertEqual(sum(n["kind"] == "progress" for n in self.fields()), 2)
        for value in ("Плавное видео", "Запросить", "Максимальное"):
            field = next(
                n for n in self.fields() if n["kind"] == "choice" and value in n["choices"]
            )
            self.view.execute("pick", str(field["id"]) + ":" + str(field["choices"].index(value)))
            self.root.update()
        toggle = next(n for n in self.fields() if n.get("text") == "Адаптивное качество")
        self.view.execute("press", str(toggle["id"]))
        press("Сохранить")
        prefs = TorVideo.read(load_settings(self.app.settings_path).tor_video)
        self.assertEqual(prefs, TorVideo("video", "1", adaptive=True, maximum=True))
        self.assertEqual(self.app.backup.quality_box.get(), "Максимальное")
        self.assertEqual(TorVideo.read(self.app._settings_snapshot().tor_video), prefs)
        press("Проверить воспроизведение")
        self.assertIsNone(self.app.backup.run)
        press("Закрыть")
        self.view.execute("open", "settings")
        press("Производительность Tor…")
        self.assertIn("Плавное видео", [n.get("text") for n in self.fields()])
        self.view.execute("back", "")
        self.assertFalse(self.view.editor.dialogs)

    def test_inline_dialog(self) -> None:
        """Reject covered controls and restore the calling page on Back."""
        self.view.execute("open", "simple")
        buttons = {n["text"]: str(n["id"]) for n in self.fields() if n["kind"] == "button"}
        self.view.execute("press", buttons["Диагностика…"])
        self.root.update()
        self.assertEqual(len(self.view.editor.dialogs), 1)
        self.assertFalse(self.view.editor.dialogs[-1].winfo_ismapped())
        with self.assertRaises(ValueError):
            self.view.execute("press", buttons["Готово"])
        self.view.execute("back", "")
        self.assertIn("Готово", [n.get("text") for n in self.fields()])
        self.view.execute("press", buttons["Резерв YouTube"])
        self.assertIn("Открыть YouTube", [n.get("text") for n in self.fields()])
        self.view.execute("back", "")
        self.assertIn("Готово", [n.get("text") for n in self.fields()])

    def test_help_single_selection_updates_article_immediately(self) -> None:
        """One WPF pick must update the article even when Tk is withdrawn."""
        self.view.execute("open", "help")
        query = next(n for n in self.fields() if n["kind"] == "entry")
        for text in ("", "Tor", "Discord"):
            self.view.execute("edit", f"{query['id']}:{text}")
            menu = next(n for n in self.fields() if n["kind"] == "list")
            for index in (1, len(menu["choices"]) - 1, 0):
                self.view.execute("pick", f"{menu['id']}:{index}")
                article = self.app.help.matches[index]
                fields = self.fields()
                self.assertEqual(self.app.help.active, article)
                self.assertIn(article.title, [n["text"] for n in fields if n["kind"] == "label"])
                body = next(n for n in fields if n["kind"] == "text")
                self.assertEqual(body["text"], article.text)
                self.assertEqual(self.root.state(), "withdrawn")

    def test_form_actions(self) -> None:
        """Keep text, enumerated values and password data scoped to their active editor."""
        self.view.execute("open", "help")
        entry = next(n for n in self.fields() if n["kind"] == "entry")
        self.view.execute("edit", str(entry["id"]) + ":Discord")
        self.assertEqual(self.app.help.query.get(), "Discord")
        self.view.execute("open", "cascade")
        tab = next(n for n in self.fields() if n["kind"] == "tabs")
        with self.assertRaises(ValueError):
            self.view.execute("edit", str(entry["id"]) + ":unexpected")
        with self.assertRaises(ValueError):
            self.view.execute("pick", str(tab["id"]) + ":-1")
        self.view.execute("pick", str(tab["id"]) + ":1")
        secret = next(n for n in self.fields() if n["kind"] == "password")
        self.view.execute("edit", str(secret["id"]) + ":PRIVATE-TEST")
        self.assertNotIn("PRIVATE-TEST", json.dumps(self.view.snapshot()))
        self.assertTrue(next(n["filled"] for n in self.fields() if n["kind"] == "password"))

    def test_route_lifecycle(self) -> None:
        """Check the same user controls as the shipped window without changing the network."""
        self.view.execute("route", "Zapret-FLURUX")
        self.view.execute("services", "Только YouTube")
        self.view.execute("profile", "Баланс")
        self.view.execute("quic", "off")
        self.view.execute("open", "cascade")
        self.app.dismiss()
        self.app.simple.refresh()
        with (
            patch("route_manager.simple_gui.packages.chat_ready", return_value=True),
            patch.object(self.app, "start") as start,
        ):
            self.view.execute("start", "")
            start.assert_called_once()
            draft = start.call_args.args[0]
            self.assertEqual(draft.mode, "zapret")
            self.assertFalse(json.loads(draft.flurux_options)["quic"])
            self.app.simple.request = draft
        self.view.execute("stop", "")
        self.assertIsNone(self.app.simple.request)
        self.app.simple.refresh()
        self.assertFalse(self.view.snapshot()["active"])
        with self.assertRaises(ValueError):
            self.view.execute("stop", "")

    def _combined(self) -> Session:
        app = self.app
        app.running_settings = SimpleOptions(route="both", services="youtube").template(
            load_settings(app.settings_path), "NL", "tor.exe"
        )
        app.session = Session(app.data, app.entry, app.events)
        app.pending = {"tor", "zapret"}
        app.expected_engines = set(app.pending)
        app.tor_port = 19050
        return app.session

    def test_next_connection_is_separate_from_the_live_session(self) -> None:
        """Stage the next profile without switching the running route or its service tests."""
        from route_manager.tor_exits import TorExits

        app = self.app
        self.view.execute("route", "Zapret-FLURUX + Tor")
        self.view.execute("services", "Только YouTube")
        self.view.execute("region", "Нидерланды")
        session = self._combined()
        session.exits = TorExits("NL")
        app.ready_engines = {"tor", "zapret"}
        app.tor_ready = True
        before = app.running_settings
        app.simple.refresh()
        baseline = self.view.snapshot()
        self.assertTrue(baseline["can_plan"])
        self.assertTrue(all(row["current"] == row["planned"] for row in baseline["comparison"]))
        with patch.object(app, "apply_exit") as rotate, patch.object(app, "start") as start:
            self.view.execute("plan-region", "Германия")
            self.view.execute("plan-services", "Только Discord")
            self.view.execute("plan-profile", "Баланс")
            self.view.execute("plan-voice", "off")
            self.view.execute("plan-bridge", "Встроенный мост Snowflake")
            self.view.execute("mode", "off")
            self.view.execute("mode", "on")
            app.simple.refresh()
            rotate.assert_not_called()
            start.assert_not_called()
        state = self.view.snapshot()
        rows = {row["name"]: (row["current"], row["planned"]) for row in state["comparison"]}
        self.assertEqual(rows["Выбор страны"], ("Нидерланды", "Германия"))
        self.assertEqual(rows["Сервисы"], ("YouTube", "Discord"))
        self.assertEqual(rows["Голос Discord"], ("—", "Выкл."))
        self.assertEqual(rows["Транспорт TOR"], ("Прямое подключение", "Snowflake"))
        self.assertEqual(rows["Профиль"][1], "Баланс")
        self.assertIs(app.running_settings, before)
        self.assertIs(app.session, session)
        self.assertTrue(session.exits.changes.empty())
        self.assertFalse(session.stop.is_set())
        self.assertTrue(state["youtube"])
        self.assertFalse(state["discord"])
        saved = load_settings(app.settings_path)
        self.assertEqual(saved.exit_country, "DE")
        self.assertEqual(SimpleOptions.read(saved.simple_options), app.simple.options())
        self.view.execute("plan-route", "TOR")
        self.view.execute("plan-tor-paths", "on")
        state = self.view.snapshot()
        self.assertTrue(state["multi_path"])
        self.assertEqual(state["current_route"], "Zapret-FLURUX + Tor")
        self.assertEqual(state["route"], "TOR")
        self.assertTrue(state["youtube"])
        self.assertIs(app.running_settings, before)
        session.stop.set()
        self.assertFalse(self.view.snapshot()["can_plan"])
        with self.assertRaises(ValueError):
            self.view.execute("plan-tor-paths", "off")
        app.pending.clear()
        self.assertEqual(self.view.snapshot()["comparison"], [])
        with self.assertRaises(ValueError):
            self.view.execute("plan-route", "Zapret-FLURUX")

    def test_planned_edit_rejects_unrelated_commands_and_failed_saves(self) -> None:
        """Do not start or stop a session or acknowledge a failed write as a saved edit."""
        session = self._combined()
        previous = self.app.simple.options()
        for op, value in (
            ("plan-stop", ""),
            ("plan-ip", "change"),
            ("route", "TOR"),
            ("plan-profile", "private"),
            ("plan-watch", "bad"),
            ("plan-start", ""),
        ):
            with self.assertRaises(ValueError):
                self.view.execute(op, value)
        with patch("route_manager.workspace.save_settings", side_effect=OSError):
            with self.assertRaises(OSError):
                self.view.execute("plan-watch", "on")
            with self.assertRaises(OSError):
                self.view.execute("plan-region", "Германия")
        self.assertEqual(self.app.simple.options(), previous)
        self.assertEqual(self.app.exit_country, "")
        self.assertFalse(session.stop.is_set())

    def test_dashboard_compares_rules_without_exposing_private_values(self) -> None:
        """Detect same-size replacements, ignore inactive lists, and use the stored transport."""
        from route_manager.tor_scope import Targets, TorScope
        from route_manager.tor_video import TorVideo

        app = self.app
        self.view.execute("route", "TOR")
        session = self._combined()
        app.pending = {"tor"}
        session.scope = TorScope("exclude", exclude=Targets("alpha.exe", "first.test"))
        app.scope = TorScope("exclude", exclude=Targets("bravo.exe", "other.test"))
        app.video = TorVideo(conflux="1")
        saved = replace(load_settings(app.settings_path), transport="obfs4", obfs4_bridges="SECRET")
        save_settings(app.settings_path, saved)
        app.running_settings = replace(saved, mode="tor", transport="direct")
        with patch("route_manager.workspace.read_settings_file", wraps=read_settings_file) as read:
            preview = self.view.snapshot()["comparison"]
            self.assertEqual(preview, self.view.snapshot()["comparison"])
            self.assertEqual(read.call_count, 1)
        for token in ("alpha.exe", "bravo.exe", "first.test", "other.test", "SECRET"):
            self.assertNotIn(token, json.dumps(preview))
        rows = {row["name"]: row["planned"] for row in preview}
        self.assertEqual(rows["Сайты и сети"], "Новый список")
        self.assertEqual(rows["Программы"], "Новый список")
        self.assertEqual(rows["Пути TOR"], "Несколько путей")
        self.assertEqual(rows["Транспорт TOR"], "obfs4")
        save_settings(app.settings_path, replace(saved, transport="snowflake"))
        session.scope = replace(session.scope, mode="local")
        app.scope = replace(app.scope, mode="local")
        rows = {row["name"]: row["planned"] for row in self.view.snapshot()["comparison"]}
        self.assertNotIn("Программы", rows)
        self.assertNotIn("Сайты и сети", rows)
        self.assertEqual(rows["Транспорт TOR"], "Snowflake")

    def test_blocked_tor_keeps_service_probe_and_pins_its_failure(self) -> None:
        """A working service must stay usable, even after a later successful check."""
        app = self.app
        session = self._combined()
        session.traces["tor"] = Attempt(app.incidents, "tor", "live")
        session.emit("zapret", "status", "Работает", ready=True)
        app._poll()
        app.services.cfg = app.running_settings
        app.services.busy = app.diagnostics.busy = app.diagnostics.uses_active = True

        def denied() -> None:
            raise TorAccessError("tor_state", "tor_data_denied", PermissionError(13, "private"))

        session._run("tor", denied)
        app._poll()
        self.assertFalse(app.diagnostics.cancel.is_set())
        self.assertFalse(session.stop.is_set())
        self.assertEqual(app.pending, {"zapret"})
        self.assertEqual(app.overview.get(), "Частично")
        self.assertEqual(app.ready_engines, {"zapret"})
        self.assertIsNone(app.tor_port)
        operation = app.simple.failed_operation
        self.assertTrue(operation)
        app.services.busy = app.diagnostics.busy = app.diagnostics.uses_active = False
        Attempt(app.incidents, "direct", "check").finish()
        app.events.put(Update("check", "check", "Успешно"))
        app._poll()
        state = self.view.snapshot()
        self.assertEqual(state["status"], "Частично")
        self.assertIn("Zapret работает", str(state["hint"]))
        self.assertTrue(state["youtube"])
        self.assertFalse(state["discord"])
        self.assertFalse(state["tor"])
        self.assertTrue(state["failure_available"])
        self.assertNotIn(operation, json.dumps(state))
        self.assertNotIn("private", str(state["notice"]))
        self.view.execute("open", "failure")
        self.root.update()
        self.assertIsNotNone(self.view.snapshot()["editor"])
        assert app.incident_dialog is not None
        self.assertEqual(app.incident_dialog._selected, operation)
        self.assertFalse(session.stop.is_set())
        self.view.execute("back", "")
        app.incidents.clear()
        self.assertFalse(self.view.snapshot()["failure_available"])
        self.view.execute("open", "failure")
        self.assertIsNone(self.view.snapshot()["editor"])

    def test_zapret_loss_does_not_claim_tor_is_connected_early(self) -> None:
        """Wait for Tor before offering browser actions and ignore late readiness after stop."""
        app = self.app
        session = self._combined()
        session.emit("tor", "status", "10 %")
        session.emit("zapret", "status", "Ошибка запуска или работы")
        session.emit("zapret", "done", "")
        app._poll()
        state = self.view.snapshot()
        self.assertEqual(state["status"], "Подключение")
        self.assertIn("10 %", str(state["hint"]))
        self.assertFalse(state["tor"])
        self.assertFalse(state["youtube"])
        session.emit("tor", "status", "Подключён", ready=True)
        session.emit("zapret", "status", "Работает", ready=True)
        app._poll()
        state = self.view.snapshot()
        self.assertEqual(state["status"], "Частично")
        self.assertTrue(state["tor"])
        self.assertFalse(state["youtube"])
        self.assertIn("Tor подключён", str(state["hint"]))
        self.assertFalse(session.stop.is_set())
        self.view.execute("stop", "")
        self.assertTrue(session.stop.is_set())
        session.emit("tor", "status", "Позднее событие", ready=True)
        app._poll()
        self.assertFalse(self.view.snapshot()["tor"])
        self.assertFalse(app.ready_engines)
        session.emit("tor", "done", "")
        app._poll()
        state = self.view.snapshot()
        self.assertEqual(state["status"], "Отключено")
        self.assertFalse(state["active"])

    def test_quick_probe_follows_only_the_component_it_uses(self) -> None:
        """Discard a late probe result after the checked engine was lost."""
        app = self.app
        session = self._combined()
        for engine in ("tor", "zapret"):
            session.emit(engine, "status", "Готово", ready=True)
        app._poll()
        began, release = threading.Event(), threading.Event()

        def probe(url: str, settings: object, stop: threading.Event) -> str:
            began.set()
            release.wait(3)
            return "late success"

        with patch("route_manager.gui.check_service", side_effect=probe):
            app.simple.probe("youtube")
            try:
                self.assertTrue(began.wait(2))
                session.emit("tor", "done", "")
                app._poll()
                self.assertFalse(app.check_stop.is_set())
                session.emit("zapret", "status", "Ошибка запуска или работы")
                session.emit("zapret", "log", "Ошибка компонента")
                session.emit("zapret", "done", "")
                app._poll()
                self.assertEqual(app.check_stop.origin, "owner_lost")
            finally:
                release.set()
            deadline = time.monotonic() + 3
            while app.check_running and time.monotonic() < deadline:
                self.root.update()
                time.sleep(0.01)
        self.assertFalse(app.check_running)
        self.assertEqual(app.simple.message.get(), "Ошибка компонента")
        self.assertNotIn("late success", app.probe_result.get())
        check = app.incidents.items()[0]
        assert check.detail and check.detail.first
        self.assertEqual(check.result, "cancelled")
        self.assertEqual(check.detail.first.reason, "owner_lost")

    def test_whole_route_probe_stops_when_an_engine_exits(self) -> None:
        """Whole-route checks cannot pass using just the remaining component."""
        app = self.app
        session = self._combined()
        for engine in ("tor", "zapret"):
            session.emit(engine, "status", "Готово", ready=True)
        app._poll()
        app.diagnostics.uses_active = True
        session.emit("tor", "done", "")
        app._poll()
        self.assertTrue(app.diagnostics.cancel.is_set())
        self.assertFalse(app.tor_ready)
        self.assertNotIn("tor", app.ready_engines)
        self.assertEqual(self.view.snapshot()["status"], "Частично")

    def test_cascade_is_not_an_independent_pair(self) -> None:
        """Losing the entry in a dependent route must not advertise working standalone Tor."""
        app = self.app
        session = self._combined()
        assert app.running_settings is not None
        app.running_settings = replace(app.running_settings, mode="cascade")
        session.emit("zapret", "done", "")
        app._poll()
        self.assertIsNone(app.remaining_connection())

    def test_private_fields(self) -> None:
        """Prevent exporting editor secrets or forwarding arbitrary requests."""
        self.app.bridge_sets["obfs4"] = "PRIVATE-BRIDGE"
        self.app.advanced.current["password"] = "PRIVATE-CREDENTIAL"
        text = json.dumps(self.view.snapshot())
        self.assertNotIn("PRIVATE", text)
        for operation, value in (
            ("open", "../../run.pyw"),
            ("route", "evil"),
            ("exec", "cmd.exe"),
            ("region", "ZZ"),
        ):
            with self.assertRaises(ValueError):
                self.view.execute(operation, value)
        self.app.admin = True
        with self.assertRaises(PermissionError):
            Workspace(self.app)
