"""Run the existing route editors in the same user session as the WPF dashboard."""

import json
import os
import sys
import tempfile
import threading
import tkinter as tk
from dataclasses import asdict, replace
from pathlib import Path
from queue import Empty, Full, Queue
from time import monotonic
from tkinter import messagebox
from typing import TYPE_CHECKING

from route_manager import FOLDER, PROFILE
from route_manager.config import load_settings, read_settings_file, save_settings
from route_manager.connection_preview import compare_connection
from route_manager.countries import REGIONS
from route_manager.editor_view import MAX_TEXT, EditorView, enable_inline
from route_manager.private_files import private_directory
from route_manager.profiles import load_profiles, save_profiles
from route_manager.setup_guide import validate_preferences
from route_manager.simple_mode import BRIDGES, PROFILES, ROUTES, SERVICES, SimpleOptions
from route_manager.tor_bundle import cached_tor
from route_manager.tor_compare import RoutePlan
from route_manager.tor_scope import SCOPES, TorScope
from route_manager.tor_video import TorVideo

if TYPE_CHECKING:
    from route_manager.gui import App

LIMIT = 2048
EDIT_LIMIT = MAX_TEXT * 12 + 256
CHOICES = {
    "route": tuple(ROUTES.values()),
    "services": tuple(SERVICES.values()),
    "region": tuple(REGIONS.values()),
    "profile": PROFILES,
    "bridge": tuple(BRIDGES.values()),
}
FLAGS = ("voice", "quic", "watch", "remember")
FLURUX_TABS = {"flurux-rules": 0, "flurux-limits": 1, "flurux-auto": 2}
PAGES = (
    "connection",
    "settings",
    "mesh",
    "zapret",
    "flurux",
    "cascade",
    "dns",
    "tests",
    "log",
    "help",
    "guide",
    "simple",
    "backup",
    "services_test",
    "incidents",
    "failure",
)


def import_previous(source: Path, target: Path) -> None:
    """Validate both old stores before creating a new private, encrypted copy."""
    origin = source / "settings.json"
    settings = read_settings_file(origin)[0] if origin.is_file() else load_settings(origin)
    # Bundled Tor belongs to the Dev installation. Custom executables stay user-selected.
    if settings.tor and Path(settings.tor) == cached_tor(source):
        settings = replace(settings, tor="")
    validate_preferences(settings)
    profiles = load_profiles(source / "profiles.dpapi")
    private_directory(target)
    # Stage both stores under a fresh directory. Never replace an existing stable store.
    with tempfile.TemporaryDirectory(dir=target) as folder:
        temp = Path(folder)
        save_settings(temp / "settings.json", settings)
        save_profiles(temp / "profiles.dpapi", profiles)
        if any((target / item).exists() for item in ("settings.json", "profiles.dpapi")):
            raise FileExistsError("Stable profile exists")
        (temp / "profiles.dpapi").rename(target / "profiles.dpapi")
        try:
            (temp / "settings.json").rename(target / "settings.json")
        except OSError:
            (target / "profiles.dpapi").rename(temp / "profiles.dpapi")
            raise


def offer_import(root: tk.Tk) -> None:
    """Ask once, without changing an existing user profile."""
    if PROFILE != FOLDER:
        return
    local = Path(os.environ["LOCALAPPDATA"])
    old, new = local / "FLURUX Dev", local / FOLDER
    if any((new / p).exists() for p in ("settings.json", "profiles.dpapi")) or not any(
        (old / p).is_file() for p in ("settings.json", "profiles.dpapi")
    ):
        return
    if messagebox.askyesno(
        "FLURUX",
        "Скопировать настройки и профили из FLURUX Dev?\n"
        "Копия включает сохранённые данные подключения. Исходные файлы сохранятся.",
        parent=root,
        default="no",
    ):
        try:
            import_previous(old, new)
        except (OSError, ValueError, TypeError, RecursionError):
            messagebox.showerror(
                "FLURUX",
                "Импорт не выполнен. Проверьте файлы в FLURUX Dev.",
                parent=root,
            )
            raise SystemExit(1) from None


def parse(data: bytes) -> tuple[str, str]:
    """Accept only bounded, plain string requests on inherited stdin."""
    if len(data) > EDIT_LIMIT or not data.endswith(b"\n"):
        raise ValueError("Invalid message")
    body = json.loads(data.decode("utf-8"))
    if not isinstance(body, list) or len(body) != 2 or not all(isinstance(s, str) for s in body):
        raise ValueError("Invalid fields")
    if len(data) > LIMIT and body[0] != "edit":
        raise ValueError("Invalid message")
    return body[0], body[1]


class DesktopChannel:
    """Read bounded requests and translate modal questions into inline prompts."""

    def __init__(self, root: tk.Tk) -> None:
        enable_inline(root)
        self.inbox: Queue[tuple[str, str]] = Queue(maxsize=64)
        self._admission = threading.Lock()
        self._rejected = 0
        self.answer = threading.Event()
        self.closed = False
        self.confirmed = False
        self.question = 0
        root.tk.createcommand("tk_messageBox", self._prompt)
        threading.Thread(target=self._read, daemon=True, name="workspace-input").start()

    def _prompt(self, *args: str) -> str:
        options = dict(zip(args[::2], args[1::2], strict=True))
        kind = options.get("-type", "ok")
        self.question += 1
        self.confirmed = False
        self.answer.clear()
        if not self.closed:
            payload = {
                "prompt": {
                    "id": self.question,
                    "kind": kind,
                    "title": options.get("-title", "FLURUX"),
                    "text": options.get("-message", ""),
                    "error": options.get("-icon") == "error",
                }
            }
            try:
                sys.stdout.buffer.write(
                    json.dumps(payload, ensure_ascii=False).encode("utf-8") + b"\n"
                )
                sys.stdout.buffer.flush()
                self.answer.wait()
            except OSError:
                self._disconnect()
        confirmed = self.confirmed and not self.closed
        if kind == "yesno":
            return "yes" if confirmed else "no"
        return "ok" if kind == "ok" or confirmed else "cancel"

    def _disconnect(self) -> None:
        # A full queue must not delay shutdown or start another route without its owner.
        with self._admission:
            if self.closed:
                return
            self.closed = True
            self.answer.set()
            while True:
                try:
                    self.inbox.get_nowait()
                except Empty:
                    break
            self.inbox.put_nowait(("close", ""))

    def _enqueue(self, command: tuple[str, str]) -> None:
        # Once an edit is refused, do not execute a dependent save/start behind it.
        # Keep consuming input so prompt answers and EOF still reach the owner.
        with self._admission:
            if self.closed:
                return
            if not self._rejected:
                try:
                    self.inbox.put_nowait(command)
                    return
                except Full:
                    pass
            self._rejected += 1

    def take_rejections(self) -> int:
        """Acknowledge rejected commands in order after processing the admitted prefix."""
        with self._admission:
            if not self._rejected or not self.inbox.empty():
                return 0
            rejected, self._rejected = self._rejected, 0
            return rejected

    def _read(self) -> None:
        try:
            while not self.closed and (data := sys.stdin.buffer.readline(EDIT_LIMIT + 1)):
                command = parse(data)
                if command[0] == "close":
                    break
                if command[0] == "answer":
                    if command[1] in (f"{self.question}:yes", f"{self.question}:no"):
                        self.confirmed = command[1].endswith(":yes")
                        self.answer.set()
                else:
                    self._enqueue(command)
        except (OSError, ValueError, RecursionError):
            pass
        finally:
            self._disconnect()


class Workspace:
    """Own one route controller. All widget and route operations run on the Tk thread."""

    def __init__(self, app: "App", channel: DesktopChannel | None = None) -> None:
        if app.admin:
            raise PermissionError("The desktop channel is restricted to the ordinary user")
        self.app = app
        self.channel = channel
        self.inbox: Queue[tuple[str, str]] = channel.inbox if channel else Queue(maxsize=32)
        self.last: dict[str, object] = {}
        self.guide = False
        self.revision = 0
        self.fault = ""
        self.next_refresh = 0.0
        self._transport_stamp: tuple[int, int] | None = None
        self._transport = ""
        self.editor = EditorView(app.root)
        self.editor.list_actions[app.help.list] = app.help.show_selection
        self.editor.list_actions[app.guide.listing] = app.guide.show_selection
        self.page = ""
        self.pages = {
            **app.user_tabs,
            "cascade": app.advanced.page,
            "dns": app.advanced.dns_page,
            "tests": app.diagnostics,
            "log": app.journal_page,
            "help": app.help.frame,
        }

    def start(self) -> None:
        """Keep all visual surfaces in the WPF host, including first-run setup."""
        self.guide = bool(self.app.guide.winfo_manager())
        self._poll()

    def _back(self) -> None:
        app = self.app
        if self.editor.dialogs:
            self.editor.dialogs[-1].destroy()
        elif app.guide.winfo_manager():
            app.guide.close()
        elif app.backup.winfo_manager():
            app.backup.back()
        elif app.services.winfo_manager():
            app.services.back()
        else:
            if self.page == "simple":
                app.simple.save_options()
            self.page = ""
            app.dumb_mode.set(app.dashboard_simple)
            app._show_mode()
        self.editor.clear()

    def _form(self) -> dict[str, object] | None:
        app = self.app
        field: tk.Misc
        if self.editor.dialogs:
            dialog = self.editor.dialogs[-1]
            key = "dialog" + str(len(self.editor.dialogs))
            title = dialog.title().replace("FLURUX · ", "").replace(" · FLURUX", "")
            field = dialog
        elif app.guide.winfo_manager():
            key, title, field = "guide", "Помощник настройки", app.guide
        elif app.backup.winfo_manager():
            key, title, field = "backup", "Резерв YouTube", app.backup
        elif app.services.winfo_manager():
            key, title, field = "services_test", "Проверки сервисов", app.services
        elif self.page == "simple" and str(app.simple.select()) == str(app.simple.settings):  # type: ignore[no-untyped-call]
            key, title, field = "simple", "Параметры подключения", app.simple.settings
        elif self.page in self.pages:
            tabs = app.help.tabs
            active = str(tabs.select())  # type: ignore[no-untyped-call]
            key = next((name for name, tab in self.pages.items() if str(tab) == active), self.page)
            self.page = key
            field = self.pages[key]
            title = str(tabs.tab(field, "text"))  # type: ignore[no-untyped-call]
        else:
            self.page = ""
            self.editor.clear()
            return None
        content = self.editor.render(field, title)
        return {"key": key, "title": title, "path": str(self.editor.tabs), "content": content}

    def _open(self, page: str) -> None:
        app = self.app
        if page not in PAGES and page not in FLURUX_TABS:
            raise ValueError("Unknown page")
        if app.guide.winfo_manager() or self.editor.dialogs:
            return
        self.editor.clear()
        if page in FLURUX_TABS:
            app.flurux.pages.select(FLURUX_TABS[page])  # type: ignore[no-untyped-call]
            page = "flurux"
        if page in self.pages or page == "simple":
            self.page = page
        if page == "failure":
            if operation := self._failure():
                app.show_incidents(operation)
            else:
                app.simple.message.set("Отчёт об этой попытке уже недоступен.")
            return
        if page == "incidents":
            app.show_incidents()
            return
        app.dumb_mode.set(
            page == "simple"
            or page in ("guide", "backup", "services_test")
            and app.dashboard_simple
        )
        app._show_mode()
        if page in app.user_tabs:
            app.show_full_tab(page)
        elif page == "dns":
            app.advanced.open_dns()
        elif page == "simple":
            app.simple.show_settings()
        elif page == "help":
            app.help.show()
        elif page == "guide":
            app.guide.open()
        elif page == "backup":
            app.backup.open()
        elif page == "services_test":
            if not app.services.available():
                raise ValueError("Service diagnostics unavailable")
            app.services.open()
        else:
            tabs = {
                "cascade": app.advanced.page,
                "tests": app.diagnostics,
                "log": app.journal_page,
            }
            app.help.tabs.select(tabs[page])  # type: ignore[no-untyped-call]

    def _active(self) -> bool:
        app = self.app
        return bool(app.pending or app.downloading or app.simple.request)

    def _can_plan(self) -> bool:
        app = self.app
        return bool(
            app.pending
            and app.session
            and app.running_settings
            and not app.session.stop.is_set()
            and not app.closing
            and not app.downloading
            and not app.simple.request
            and not app.advanced.busy
        )

    def _saved_transport(self) -> str:
        # A full-mode editor can contain unsaved changes. Only retain the saved transport ID.
        path = self.app.settings_path
        try:
            stat = path.stat()
            stamp = (stat.st_mtime_ns, stat.st_ino)
            if stamp != self._transport_stamp:
                self._transport = read_settings_file(path)[0].transport
                self._transport_stamp = stamp
            return self._transport
        except FileNotFoundError:
            return "direct"
        except (OSError, ValueError):
            return ""

    def _comparison(self) -> list[dict[str, str]]:
        app = self.app
        session, running = app.session, app.running_settings
        if not app.pending or not session or not running:
            return []
        options = app.simple.options()
        return compare_connection(
            running,
            RoutePlan(session.scope, TorVideo.read(running.tor_video), session.tor_recheck),
            session.exits.region if session.exits else running.exit_country,
            options,
            RoutePlan(
                app.scope if options.route == "tor" else TorScope(), app.video, app.tor_recheck
            ),
            app.exit_country,
            self._saved_transport()
            if options.bridge == "saved" and options.route != "zapret"
            else "",
            invalid_scope=bool(app.scope_error),
        )

    def _plan(self, op: str, value: str) -> None:
        """Write a dashboard choice before reflecting it in the next connection's controls."""
        app = self.app
        panel = app.simple
        saved = load_settings(app.settings_path)
        if op == "region":
            region = next(code for code, name in REGIONS.items() if name == value)
            save_settings(app.settings_path, replace(saved, exit_country=region))
            app.exit_country = region
            panel.region.set(value)
        else:
            labels = {"route": ROUTES, "services": SERVICES, "bridge": BRIDGES}
            choice: str | bool = value
            if op in labels:
                choice = next(key for key, name in labels[op].items() if name == value)
            if op in FLAGS:
                choice = value == "on"
            fields = asdict(panel.options())
            fields[op] = choice
            updated = SimpleOptions(**fields)
            save_settings(app.settings_path, replace(saved, simple_options=updated.encode()))
            if op in FLAGS:
                flags = {
                    "voice": panel.voice,
                    "quic": panel.quic,
                    "watch": panel.watch,
                    "remember": panel.remember,
                }
                flags[op].set(value == "on")
            else:
                choices = {
                    "route": panel.route,
                    "services": panel.services,
                    "profile": panel.profile,
                    "bridge": panel.bridge,
                }
                choices[op].set(value)
        if not app.pending:
            panel.message.set("Параметры сохранены. Они применятся при следующем подключении.")

    def execute(self, op: str, value: str) -> None:
        """Dispatch dashboard commands and input addressed to a visible form control."""
        app = self.app
        panel = app.simple
        if op == "open":
            self._open(value)
            return
        if op == "back":
            self._back()
            return
        if op in ("press", "edit", "pick", "activate"):
            self.editor.act(op, value)
            return
        if app.guide.winfo_manager() or self.editor.dialogs:
            return
        active = self._active()
        # A queued idle edit must not silently turn into an edit of the next connection.
        planned = op.startswith("plan-")
        if planned:
            op = op.removeprefix("plan-")
            if not self._can_plan() or op not in (*CHOICES, *FLAGS, "tor-paths"):
                raise ValueError("Unknown or unavailable command")
        if op == "mode" and value in ("on", "off"):
            save_settings(
                app.settings_path, replace(load_settings(app.settings_path), dumb_mode=value)
            )
            app.dashboard_simple = value == "on"
            app.dumb_mode.set(app.dashboard_simple)
            app._show_mode()
        elif op == "motion" and value in ("on", "off", "system", "reduced"):
            save_settings(
                app.settings_path, replace(load_settings(app.settings_path), motion=value)
            )
            app.motion.apply_preference(value)
        elif op.startswith("layout-"):
            layout = app.desktop_layout.edit(op, value)
            saved = load_settings(app.settings_path)
            motion = "system" if op == "layout-reset" else saved.motion
            save_settings(
                app.settings_path, replace(saved, desktop_layout=layout.encode(), motion=motion)
            )
            app.desktop_layout = layout
            if op == "layout-reset":
                app.motion.apply_preference(motion)
        elif (not active or planned) and (
            (op in CHOICES and value in CHOICES[op]) or (op in FLAGS and value in ("on", "off"))
        ):
            self._plan(op, value)
        elif op == "start" and not active and not panel.action.instate(["disabled"]):
            panel.toggle_connection()
        elif op == "stop" and active:
            app.stop()
        elif op == "stop" and app.advanced.busy:
            app.advanced.stop()
        elif op == "edge" and app.tor_ready:
            app.open_edge(simple=True)
        elif op == "copy" and app.tor_ready:
            app.copy_proxy()
            panel.message.set(app.probe_result.get())
        elif op == "ip" and value in ("same", "change") and not panel.rotate.instate(["disabled"]):
            panel.change_ip(same=value == "same")
        elif op == "test" and value in ("tor", "youtube", "discord"):
            panel.probe(value)
        elif op == "tor-scope":
            app.routing()
        elif (
            op == "tor-paths"
            and (not active or planned)
            and value in ("on", "off", "auto")
            and panel.options().route == "tor"
        ):
            video = (
                replace(app.video, conflux="auto")
                if value == "auto"
                else app.video.with_paths(value == "on")
            )
            save_settings(
                app.settings_path,
                replace(load_settings(app.settings_path), tor_video=video.encode()),
            )
            app.video = video
            app._mode_changed()
        elif op == "system":
            app.open_system_vpn()
        elif op == "components":
            app.inspect_route()
        elif op == "reserve" and value in ("allow", "deny") and app.backup.prompt is not None:
            (app.backup.accept if value == "allow" else app.backup.reject).invoke()
        elif op == "recovery" and value in ("allow", "deny") and app.restart_request:
            (app.allow_restart if value == "allow" else app.keep_connection).invoke()
        elif op == "saved" and not active and not app.advanced.busy:
            index = next((i for i, p in enumerate(app.advanced.saved) if p["id"] == value), None)
            if index is None:
                raise ValueError("Profile changed")
            self._open("cascade")
            app.advanced.pick.current(index)
            app.advanced.choose()
        else:
            raise ValueError("Unknown or unavailable command")

    def _failure(self) -> str:
        operation = self.app.simple.failed_operation
        if operation and any(item.operation == operation for item in self.app.incidents.items()):
            return operation
        return ""

    def _preferences(self) -> dict[str, str]:
        """Expose only predefined, non-sensitive options from the full-mode controls."""
        app = self.app
        if app.dashboard_simple:
            return {}
        panel = app.flurux
        flags = {
            "voice": panel.voice,
            "discord": panel.discord,
            "youtube": panel.youtube,
            "quic": panel.quic,
            "lists": panel.custom,
            "watch": panel.watch,
        }
        return {
            "paths": app.video.paths_label,
            "scope": SCOPES[app.scope.mode],
            **{name: "Включено" if flag.get() else "Выключено" for name, flag in flags.items()},
        }

    def snapshot(self) -> dict[str, object]:
        """Send dashboard state and the requested form without exporting stored passwords."""
        app = self.app
        p = app.simple
        advanced = app.advanced.busy and not self._active()
        policy = p._session_policy()
        test = app.services.available() and not app.check_running and not app.diagnostics.busy
        channels = ""
        if (
            app.tor_ready
            and app.session
            and app.session.channels
            and app.running_settings
            and TorVideo.read(app.running_settings.tor_video).conflux != "0"
            and not app.closing
        ):
            channels = app.session.channels.snapshot().label
        return {
            "status": "Каскад" if advanced else p.state_text.get(),
            "hint": app.advanced.status.get()[:240] if advanced else p.summary.get()[:240],
            "action": "Остановить" if advanced else str(p.action.cget("text")),
            "enabled": not app.guide.winfo_manager()
            and (advanced or not p.action.instate(["disabled"])),
            "active": self._active() or advanced,
            "simple": app.dashboard_simple,
            "current_route": (
                "Каскады"
                if advanced
                else p.active_route.get()
                if app.pending and app.running_settings
                else p.route.get()
            ),
            "route": p.route.get(),
            "services": p.services.get(),
            "profile": p.profile.get(),
            "region": p.region.get(),
            "bridge": p.bridge.get(),
            "voice": p.voice.get(),
            "quic": p.quic.get(),
            "watch": p.watch.get(),
            "remember": p.remember.get(),
            "motion": app.motion.preference,
            "layout": asdict(app.desktop_layout),
            "tor": app.tor_ready,
            "comparison": self._comparison(),
            "can_plan": self._can_plan(),
            "live_paths": channels,
            "tor_scope": SCOPES[app.scope.mode] if not app.scope_error else "Проверьте правила",
            "multi_path": app.video.conflux == "1",
            "auto_paths": app.video.conflux == "auto",
            "paths": app.video.paths_label,
            "rotate": app.tor_ready and not p.rotate.instate(["disabled"]),
            "youtube": bool(test and policy and policy.youtube),
            "discord": bool(test and policy and policy.discord),
            "exit": p.current.get() if app.tor_ready else "",
            "recovery": app.recovery_text.cget("text") if app.restart_request else "",
            "reserve": str(app.backup.question.cget("text")) if app.backup.prompt else "",
            "inspecting": app.inspecting,
            "notice": self.fault or p.message.get()[:260],
            "failure_available": not advanced and bool(self._failure()),
            "saved": [[v["id"], v["name"][:80]] for v in app.advanced.saved[:128]],
            "revision": self.revision,
            "editor": self._form(),
            "preferences": self._preferences(),
            "fault": self.fault,
        }

    def _poll(self) -> None:
        app = self.app
        if app.closing:
            return
        if self.channel and self.channel.closed:
            app.close()
            return
        try:
            # Poll the lightweight queue frequently. Only traverse idle forms five times per second.
            changed = bool(app.editor_request)
            if app.editor_request:
                self._open(app.editor_request)
                app.editor_request = ""
            for _ in range(8):
                try:
                    op, value = self.inbox.get_nowait()
                except Empty:
                    break
                if self.channel and self.channel.closed:
                    app.close()
                    return
                if op == "display-stats":
                    if len(value) <= 96:
                        os.environ["FLURUX_WPF_STATS"] = value
                    continue
                if op == "close":
                    app.close()
                    return
                self.revision += 1
                self.fault = ""
                try:
                    self.execute(op, value)
                except (OSError, ValueError, tk.TclError):
                    self.fault = "Действие недоступно. Проверьте настройки и журнал."
                changed = True
            if self.channel and (rejected := self.channel.take_rejections()):
                self.revision += rejected
                self.fault = (
                    f"Очередь занята. Отклонено команд — {rejected}. "
                    "Проверьте введённые данные и повторите действие."
                )
                changed = True
            if self.guide and not app.guide.winfo_manager():
                app.dashboard_simple = app.dumb_mode.get()
            self.guide = bool(app.guide.winfo_manager())
            if changed or not self.last:
                app.simple.refresh()
            elif monotonic() < self.next_refresh:
                return
            self.next_refresh = monotonic() + (0.06 if changed else 0.20)
            state = self.snapshot()
            if state != self.last:
                payload = dict(state)
                if not self.last:
                    payload["choices"] = CHOICES
                sys.stdout.buffer.write(
                    json.dumps(payload, ensure_ascii=False).encode("utf-8") + b"\n"
                )
                sys.stdout.buffer.flush()
                self.last = state
        except OSError:
            app.close()
        finally:
            if not app.closing:
                app.root.after(30, self._poll)
