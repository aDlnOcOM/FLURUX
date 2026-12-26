"""Activate the existing FLURUX window in this Windows user session."""

import ctypes as ct
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes as wt
from pathlib import Path

from route_manager import PROFILE, startup
from route_manager.private_files import current_sid
from route_manager.windows import close_handle, wait_handle

_kernel = ct.WinDLL("kernel32", use_last_error=True)
_kernel.CreateEventW.argtypes = (ct.c_void_p, wt.BOOL, wt.BOOL, wt.LPCWSTR)
_kernel.CreateEventW.restype = wt.HANDLE
_kernel.SetEvent.argtypes = (wt.HANDLE,)
_kernel.SetEvent.restype = wt.BOOL
_ALREADY_EXISTS = 183
_TABS = ("connection", "settings", "mesh", "zapret", "flurux")


class WindowRequests:
    """Accept focus and navigation signals only, without a command channel."""

    def __init__(self, handles: dict[str, int]) -> None:
        self._handles = handles

    def poll(self) -> str | None:
        """Return a tab name, an empty focus request, or None when idle."""
        for name, handle in self._handles.items():
            if wait_handle(handle, 0):
                return name
        return None


@contextmanager
def desktop_window(*, admin: bool, tab: str = "") -> Iterator[WindowRequests | None]:
    """Claim a window role or signal its owner, including during initialization."""
    role = "vpn" if admin else "desktop"
    prefix = f"Local\\{PROFILE}.{current_sid()}.{role}."
    handles: dict[str, int] = {}
    try:
        # Create the role event last so all tab events exist before registration.
        # Elevated windows accept only the request to bring the window forward.
        for name in ("",) if admin else (*_TABS, ""):
            ct.set_last_error(0)
            handle = _kernel.CreateEventW(None, False, False, prefix + (name or "focus"))
            error = ct.get_last_error()
            if not handle:
                raise ct.WinError(error)
            handles[name] = int(handle)
            if not name and error == _ALREADY_EXISTS:
                if not _kernel.SetEvent(handles.get(tab, handles[""])):
                    raise ct.WinError(ct.get_last_error())
                yield None
                return
        yield WindowRequests(handles)
    finally:
        for handle in handles.values():
            close_handle(handle)


def launch(
    data: Path,
    entry: Path,
    *,
    admin: bool = False,
    tab: str = "",
    hosted: bool = False,
) -> None:
    """Forward a repeat launch before loading Tk and the desktop's route modules."""
    startup.advance(startup.Step.INSTANCE)
    with desktop_window(admin=admin, tab=tab) as requests:
        if requests is None:
            return
        startup.advance(startup.Step.IMPORT)
        from route_manager.gui import run_window

        run_window(data, entry, admin, tab, requests, hosted=hosted)
    startup.advance(startup.Step.EXIT)
