"""Run the existing route editors in the same user session as the WPF dashboard."""

import json
import os
import sys
import tempfile
import threading
import tkinter as tk
from dataclasses import replace
from pathlib import Path
from queue import Empty, Queue
from tkinter import messagebox
from typing import TYPE_CHECKING

from route_manager import FOLDER
from route_manager.config import load_settings, read_settings_file, save_settings
from route_manager.countries import REGIONS
from route_manager.private_files import private_directory
from route_manager.profiles import load_profiles, save_profiles
from route_manager.setup_guide import validate_preferences
from route_manager.simple_mode import BRIDGES, PROFILES, ROUTES, SERVICES

if TYPE_CHECKING:
    from route_manager.gui import App

LIMIT = 2048
CHOICES = {
    "route": tuple(ROUTES.values()),
    "services": tuple(SERVICES.values()),
    "region": tuple(REGIONS.values()),
    "profile": PROFILES,
    "bridge": tuple(BRIDGES.values()),
}
FLAGS = ("voice", "quic", "watch", "remember")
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
)


def import_previous(source: Path, target: Path) -> None:
    """Validate both old stores before creating a new private, encrypted copy."""
    origin = source / "settings.json"
    settings = read_settings_file(origin)[0] if origin.is_file() else load_settings(origin)
    # Bundled Tor belongs to the stable installation. Custom executables stay user-selected.
    if settings.tor and Path(settings.tor).is_relative_to(source):
        settings = replace(settings, tor="")
    validate_preferences(settings)
    profiles = load_profiles(source / "profiles.dpapi")
    private_directory(target)
    # Stage both stores under a fresh directory. Never replace an existing Dev store.
    with tempfile.TemporaryDirectory(dir=target) as folder:
        temp = Path(folder)
        save_settings(temp / "settings.json", settings)
        save_profiles(temp / "profiles.dpapi", profiles)
        if any((target / item).exists() for item in ("settings.json", "profiles.dpapi")):
            raise FileExistsError("Dev profile exists")
        (temp / "profiles.dpapi").rename(target / "profiles.dpapi")
        try:
            (temp / "settings.json").rename(target / "settings.json")
        except OSError:
            (target / "profiles.dpapi").rename(temp / "profiles.dpapi")
            raise


def offer_import(root: tk.Tk) -> None:
    """Ask once, without changing an existing user profile."""
    local = Path(os.environ["LOCALAPPDATA"])
    old, new = local / "FLURUX", local / FOLDER
    if any((new / p).exists() for p in ("settings.json", "profiles.dpapi")) or not any(
        (old / p).is_file() for p in ("settings.json", "profiles.dpapi")
    ):
        return
    if messagebox.askyesno(
        "FLURUX Dev",
        "Скопировать настройки и профили из FLURUX 0.8.2?\n"
        "Копия включает сохранённые данные подключения. Исходные файлы сохранятся.",
        parent=root,
        default="no",
    ):
        try:
            import_previous(old, new)
        except (OSError, ValueError, TypeError, RecursionError):
            messagebox.showerror(
                "FLURUX Dev",
                "Импорт не выполнен. Проверьте файлы в стабильной версии.",
                parent=root,
            )
            raise SystemExit(1) from None


def parse(data: bytes) -> tuple[str, str]:
    """Accept only bounded, plain string requests on inherited stdin."""
    if len(data) > LIMIT or not data.endswith(b"\n"):
        raise ValueError("Invalid message")
    body = json.loads(data.decode("utf-8"))
    if not isinstance(body, list) or len(body) != 2 or not all(isinstance(s, str) for s in body):
        raise ValueError("Invalid fields")
    return body[0], body[1]


class Workspace:
    """Own one route controller. All widget and route operations run on the Tk thread."""

    def __init__(self, app: "App") -> None:
        if app.admin:
            raise PermissionError("The desktop channel is restricted to the ordinary user")
        self.app = app
        self.inbox: Queue[tuple[str, str]] = Queue(maxsize=32)
        self.last: dict[str, object] = {}
        self.guide = False
        self.revision = 0
        self.fault = ""

    def start(self) -> None:
        """Start the command reader and schedule asynchronous state updates."""
        self.app.root.title("FLURUX Dev · Инструменты")
        self.guide = bool(self.app.guide.winfo_manager())
        if self.guide:
            self.app.root.deiconify()
        threading.Thread(target=self._read, daemon=True, name="workspace-input").start()
        self._poll()

    def _read(self) -> None:
        try:
            while data := sys.stdin.buffer.readline(LIMIT + 1):
                command = parse(data)
                if command[0] == "close":
                    break
                self.inbox.put(command)
        except (OSError, ValueError, RecursionError):
            pass
        finally:
            self.inbox.put(("close", ""))

    def _open(self, page: str) -> None:
        app = self.app
        if page not in PAGES:
            raise ValueError("Unknown page")
        app.root.deiconify()
        app.root.lift()
        if app.guide.winfo_manager() or app.root.tk.call("grab", "current", app.root):
            return
        app.dumb_mode.set(page == "simple" or page == "guide" and app.dashboard_simple)
        app._show_mode()
        if page in app.user_tabs:
            app.show_full_tab(page)
        elif page == "simple":
            app.simple.show_settings()
        elif page == "help":
            app.help.show()
        elif page == "guide":
            app.guide.open()
        elif page == "incidents":
            app.show_incidents()
        elif page == "backup":
            app.backup.open()
        elif page == "services_test":
            if not app.services.available():
                raise ValueError("Service diagnostics unavailable")
            app.services.open()
        else:
            tabs = {
                "cascade": app.advanced.page,
                "dns": app.advanced.dns_page,
                "tests": app.diagnostics,
                "log": app.journal_page,
            }
            app.help.tabs.select(tabs[page])  # type: ignore[no-untyped-call]
        app.root.focus_force()

    def _active(self) -> bool:
        app = self.app
        return bool(app.pending or app.downloading or app.simple.request)

    def execute(self, op: str, value: str) -> None:
        """Dispatch only fixed actions. Never accept paths, command lines or arbitrary fields."""
        app = self.app
        panel = app.simple
        if op == "open":
            self._open(value)
            return
        if app.guide.winfo_manager() or app.root.tk.call("grab", "current", app.root):
            app.root.deiconify()
            app.root.lift()
            return
        active = self._active()
        if op == "mode" and value in ("on", "off"):
            save_settings(
                app.settings_path, replace(load_settings(app.settings_path), dumb_mode=value)
            )
            app.dashboard_simple = value == "on"
        elif op == "motion" and value in ("on", "off", "system"):
            save_settings(
                app.settings_path, replace(load_settings(app.settings_path), motion=value)
            )
            app.motion.apply_preference(value)
        elif op in CHOICES and value in CHOICES[op] and (not active or op == "region"):
            choices = {
                "route": panel.route,
                "services": panel.services,
                "region": panel.region,
                "profile": panel.profile,
                "bridge": panel.bridge,
            }
            choices[op].set(value)
            if op == "region":
                panel.save_country()
            else:
                panel.save_options()
        elif op in FLAGS and value in ("on", "off") and not active:
            flags = {
                "voice": panel.voice,
                "quic": panel.quic,
                "watch": panel.watch,
                "remember": panel.remember,
            }
            flags[op].set(value == "on")
            panel.save_options()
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
        elif op == "system":
            app.open_system_vpn()
        elif op == "components":
            app.inspect_route()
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

    def snapshot(self) -> dict[str, object]:
        """Send display fields only, omitting credentials, files, logs and raw profile data."""
        app = self.app
        p = app.simple
        advanced = app.advanced.busy and not self._active()
        policy = p._session_policy()
        test = "zapret" in app.ready_engines and not app.check_running and not app.diagnostics.busy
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
            "tor": app.tor_ready,
            "rotate": app.tor_ready and not p.rotate.instate(["disabled"]),
            "youtube": bool(test and policy and policy.youtube),
            "discord": bool(test and policy and policy.discord),
            "exit": p.current.get() if app.tor_ready else "",
            "recovery": app.recovery_text.cget("text") if app.restart_request else "",
            "notice": self.fault or p.message.get()[:260],
            "saved": [[v["id"], v["name"][:80]] for v in app.advanced.saved[:128]],
            "revision": self.revision,
        }

    def _poll(self) -> None:
        app = self.app
        if app.closing:
            return
        try:
            if self.guide and not app.guide.winfo_manager():
                app.dashboard_simple = app.dumb_mode.get()
                app.root.withdraw()
            self.guide = bool(app.guide.winfo_manager())
            changed = False
            for _ in range(8):
                try:
                    op, value = self.inbox.get_nowait()
                except Empty:
                    break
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
            if changed or not self.last:
                app.simple.refresh()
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
                app.root.after(100, self._poll)
