"""Bounded startup and crash markers. This module must work before importing Tk."""

import struct
import threading
import time
import winreg
from collections.abc import Iterator
from contextlib import contextmanager
from enum import IntEnum
from types import TracebackType
from typing import TYPE_CHECKING

from route_manager import VERSION

if TYPE_CHECKING:
    from tkinter import Tk

# Binary format shared with packaging/diagnostic_trace.h. Keep both readers strict.
KEY = r"Software\FLURUX\Diagnostics"
SLOTS = ("Setup", "Launcher", "VpnLauncher", "Desktop", "Vpn", "DesktopFault", "VpnFault")
MAGIC = 0x31584446
HEADER = struct.Struct("<7I")
ENTRY = struct.Struct("<4I")
SIZE = HEADER.size + 32 * ENTRY.size
TTL = 7 * 86400


class Step(IntEnum):
    """Stable startup stages understood by the native report viewer."""

    PYTHON = 40
    INSTANCE = 41
    IMPORT = 42
    TK = 43
    SETTINGS = 44
    WIDGETS = 45
    READY = 46
    CALLBACK = 47
    THREAD = 48
    EXIT = 49


def _category(error: BaseException) -> int:
    if isinstance(error, ImportError):
        return 1
    if isinstance(error, PermissionError):
        return 2
    if isinstance(error, FileNotFoundError):
        return 3
    if isinstance(error, OSError):
        return 4
    if type(error).__name__ == "TclError":
        return 5
    if type(error).__name__ == "SettingsReadError":
        return 9
    if isinstance(error, (TypeError, ValueError)):
        return 6
    if isinstance(error, MemoryError):
        return 7
    return 8


def _enabled() -> bool:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY) as key:
            value, kind = winreg.QueryValueEx(key, "NoHistory")
            return kind == winreg.REG_DWORD and value == 0
    except FileNotFoundError:
        return True
    except OSError:
        return False


def _save(slot: str, blob: bytes) -> None:
    if slot not in SLOTS or len(blob) != SIZE or not _enabled():
        return
    try:
        with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, slot, 0, winreg.REG_BINARY, blob)
    except OSError:
        pass


def _purge(*, all_records: bool) -> None:
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
        ) as key:
            for name in SLOTS:
                try:
                    if not all_records:
                        raw, kind = winreg.QueryValueEx(key, name)
                        if (
                            kind != winreg.REG_BINARY
                            or not isinstance(raw, bytes)
                            or len(raw) != SIZE
                        ):
                            continue
                        magic, stamp, *_ = HEADER.unpack_from(raw)
                        if magic != MAGIC or time.time() - stamp <= TTL:
                            continue
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    continue
    except FileNotFoundError:
        pass


class Startup:
    """Track one window owner without retaining exception objects or application text."""

    def __init__(self, admin: bool) -> None:
        self.slot = "Vpn" if admin else "Desktop"
        self.role = 7 if admin else 6
        self.version = tuple(map(int, VERSION.split(".")))
        self.start = time.monotonic_ns()
        self.pending: Step | None = None
        self.done: list[tuple[int, int, int, int]] = []
        self.lock = threading.RLock()
        self.keep = _enabled()

    def _entry(self, step: Step, kind: int, code: int = 0) -> tuple[int, int, int, int]:
        elapsed = max(0, (time.monotonic_ns() - self.start) // 1_000_000)
        return int(step), kind, code, min(elapsed, 0xFFFFFFFF)

    def _store(self, fault: tuple[int, int, int, int] | None = None) -> None:
        if not self.keep:
            return
        records = self.done[-31:]
        if fault:
            records.append(fault)
        elif self.pending is not None:
            records.append(self._entry(self.pending, 0))
        try:
            header = HEADER.pack(MAGIC, int(time.time()), self.role, len(records), *self.version)
            blob = header + b"".join(ENTRY.pack(*row) for row in records)
            _save(self.slot + ("Fault" if fault else ""), blob.ljust(SIZE, b"\0"))
        except (OSError, ValueError, OverflowError, struct.error):
            pass

    def advance(self, step: Step) -> None:
        """Mark the preceding stage complete before attempting the next one."""
        with self.lock:
            if self.pending is not None and step == Step.EXIT:
                self.done.append(self._entry(self.pending, 0))
            elif self.pending is not None:
                self.done.append(self._entry(self.pending, 1))
            del self.done[:-30]
            self.pending = step
            if step in (Step.READY, Step.EXIT):
                self.done.append(self._entry(step, 1))
                self.pending = None
            # A forwarded second instance must not overwrite the active window.
            if step not in (Step.PYTHON, Step.INSTANCE):
                self._store()

    def failure(self, error: BaseException, step: Step | None = None) -> None:
        """Write a fixed error category or a numeric Windows code without the message."""
        if isinstance(error, (SystemExit, KeyboardInterrupt)):
            return
        with self.lock:
            step = step or self.pending or Step.EXIT
            try:
                code = getattr(error, "winerror", None)
            except Exception:
                code = None
            fault = (
                self._entry(step, 3, code)
                if type(code) is int and 0 < code <= 0xFFFFFFFF
                else self._entry(step, 5, _category(error))
            )
            self._store(fault)
            if step == self.pending:
                self.done.append(fault)
                self.pending = None
                if step not in (Step.PYTHON, Step.INSTANCE):
                    self._store()

    def storage(self, keep: bool) -> None:
        """Coordinate the persistent privacy switch with the launcher and Setup."""
        with self.lock:
            if not keep:
                self.keep = False
            if keep == self.keep and keep == _enabled():
                return
            with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as key:
                winreg.SetValueEx(key, "NoHistory", 0, winreg.REG_DWORD, int(not keep))
            self.keep = keep
            self.done.clear()

    def clear(self) -> None:
        """Remove only the named diagnostic values, preserving the privacy choice."""
        with self.lock:
            self.done.clear()
            _purge(all_records=True)


_active: Startup | None = None


def advance(step: Step) -> None:
    """Update the desktop session when started through the application entry point."""
    if _active:
        _active.advance(step)


def settings_error(error: BaseException) -> None:
    """Keep a recoverable settings failure even if the user later closes the window."""
    if _active:
        _active.failure(error, Step.SETTINGS)


def storage(keep: bool) -> None:
    """Change the native storage preference only in an actual desktop session."""
    if _active:
        _active.storage(keep)


def history_allowed(preference: bool) -> bool:
    """Respect an opt-out from either the local settings or the bootstrap preference."""
    if _active is None:
        return preference
    if not preference:
        try:
            _active.storage(False)
        except OSError:
            return False
    return preference and _active.keep


def clear() -> None:
    """Clear the current user's bootstrap history together with the main history."""
    if _active:
        _active.clear()


def attach(root: "Tk") -> None:
    """Capture Tk callback errors and preserve Tk's existing error handler."""
    session = _active
    if session is None:
        return
    previous = root.report_callback_exception

    def report(kind: type[BaseException], error: BaseException, tb: TracebackType | None) -> None:
        session.failure(error, Step.CALLBACK)
        previous(kind, error, tb)

    root.report_callback_exception = report  # type: ignore[method-assign]


@contextmanager
def capture(admin: bool) -> Iterator[None]:
    """Record fatal startup errors and unhandled worker failures for one desktop process."""
    global _active
    previous = _active
    session = Startup(admin)
    _active = session
    prior_hook = threading.excepthook

    def worker(args: threading.ExceptHookArgs) -> None:
        if args.exc_value is not None:
            session.failure(args.exc_value, Step.THREAD)
        prior_hook(args)

    threading.excepthook = worker
    try:
        session.advance(Step.PYTHON)
        if session.keep:
            try:
                _purge(all_records=False)
            except OSError:
                pass
        yield
    except Exception as error:
        session.failure(error)
        raise
    finally:
        threading.excepthook = prior_hook
        _active = previous
