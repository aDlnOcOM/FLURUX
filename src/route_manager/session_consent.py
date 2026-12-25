"""Bound the unsplit administrator's consent request to this desktop session."""

import ctypes as ct
import os
import re
import struct
from ctypes import wintypes as wt
from pathlib import Path
from time import monotonic, sleep

from route_manager.operation_detail import REASONS

_SESSION = os.environ.pop("FLURUX_CONSENT_SESSION", "")
_KERNEL = ct.WinDLL("kernel32", use_last_error=True)
_KERNEL.CreateFileW.argtypes = (
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    ct.c_void_p,
    wt.DWORD,
    wt.DWORD,
    wt.HANDLE,
)
_KERNEL.CreateFileW.restype = wt.HANDLE
_KERNEL.GetNamedPipeServerProcessId.argtypes = (wt.HANDLE, ct.POINTER(wt.ULONG))
_KERNEL.GetNamedPipeServerProcessId.restype = wt.BOOL
_KERNEL.CloseHandle.argtypes = (wt.HANDLE,)
_KERNEL.PeekNamedPipe.argtypes = (
    wt.HANDLE,
    ct.c_void_p,
    wt.DWORD,
    ct.c_void_p,
    ct.POINTER(wt.DWORD),
    ct.c_void_p,
)
_KERNEL.ReadFile.argtypes = _KERNEL.WriteFile.argtypes = (
    wt.HANDLE,
    ct.c_void_p,
    wt.DWORD,
    ct.POINTER(wt.DWORD),
    ct.c_void_p,
)


# The high DWORD is set only by consent::install_failure. A 1.0.0
# launcher returned 1610 for every failure of the installation check.
_INSTALL_FAILURES = {
    (1, 1610): "install_registration",
    (2, 5): "install_ancestor",
    (3, 5): "install_directory",
    (4, 1338): "install_component",
    (0, 1610): "install_unknown",
}


class InstallCheckError(OSError):
    """Report an installation refusal before the privileged helper started."""

    def __init__(self, reason: str, code: int) -> None:
        super().__init__(f"Проверка установки · Windows {code}. {REASONS[reason]}")
        self.winerror = code
        self.incident_reason = reason


def _decode_reply(reply: bytes) -> int:
    """Accept only an unambiguous success or an identified launch failure."""
    encoded, handle = struct.unpack("<QQ", reply)
    tag, code = divmod(encoded, 1 << 32)
    if encoded:
        if handle:
            raise ct.WinError(13)
        if reason := _INSTALL_FAILURES.get((tag, code)):
            raise InstallCheckError(reason, code)
        raise ct.WinError(13 if tag else code)
    if not handle:
        raise ct.WinError(6)
    return int(handle)


def _exchange(pipe: int, request: bytes) -> int:
    transferred = wt.DWORD()
    if not _KERNEL.WriteFile(pipe, request, len(request), ct.byref(transferred), None):
        raise ct.WinError(ct.get_last_error())
    if transferred.value != len(request):
        raise ct.WinError(13)
    limit = monotonic() + 110
    while True:
        available = wt.DWORD()
        if not _KERNEL.PeekNamedPipe(pipe, None, 0, None, ct.byref(available), None):
            raise ct.WinError(ct.get_last_error())
        if available.value:
            break
        if monotonic() >= limit:
            raise ct.WinError(1460)
        sleep(0.04)
    reply = ct.create_string_buffer(16)
    if not _KERNEL.ReadFile(pipe, reply, len(reply), ct.byref(transferred), None):
        raise ct.WinError(ct.get_last_error())
    if transferred.value != len(reply) or available.value != len(reply):
        raise ct.WinError(13)
    _KERNEL.WriteFile(pipe, b"1", 1, ct.byref(transferred), None)
    return _decode_reply(reply.raw)


def request_helper(exe: Path, args: list[str]) -> int | None:
    """Request one confirmed action or select standard UAC before sending anything."""
    if not _SESSION or not args:
        return None
    if exe.name == "FluruxGuard.exe" and args[0] in ("benchmark", "adaptive-v2", "zapret"):
        fields = args
    elif exe.name == "FLURUX-Components.exe" and args[0] == "/flowseal" and len(args) == 2:
        fields = ["components", args[1]]
    else:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,9}-[0-9a-f]{32}", _SESSION):
        raise ct.WinError(13)
    if not all(re.fullmatch("[a-z0-9][a-z0-9_,-]*", field) for field in fields):
        raise ct.WinError(87)
    request = "|".join(fields).encode("ascii")
    if len(request) > 4096:
        raise ct.WinError(87)
    # Local only. Read/write data, no pipe creation or impersonation rights.
    # The previous caller can finish a few milliseconds before the server
    # disconnects. Retry only the open, never a request or a denial.
    deadline = monotonic() + 1
    while True:
        pipe = _KERNEL.CreateFileW(
            r"\\.\pipe\FLURUX-Consent-" + _SESSION, 3, 0, None, 3, 0x00110000, None
        )
        if pipe != ct.c_void_p(-1).value:
            break
        code = ct.get_last_error()
        if code != 231 or monotonic() >= deadline:
            raise ct.WinError(code)
        sleep(0.02)
    try:
        server = wt.ULONG()
        if not _KERNEL.GetNamedPipeServerProcessId(pipe, ct.byref(server)):
            raise ct.WinError(ct.get_last_error())
        if server.value != int(_SESSION.split("-")[0]):
            raise ct.WinError(5)
        # A cancellation or broken channel must never cause a second launch via UAC.
        return _exchange(pipe, request)
    finally:
        _KERNEL.CloseHandle(pipe)
