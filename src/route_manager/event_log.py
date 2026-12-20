"""Local, read-only Windows Event Log queries with bounded XML and no text rendering."""

import ctypes as ct
import time
from collections.abc import Callable
from ctypes import wintypes as wt
from dataclasses import dataclass
from datetime import UTC, datetime

MAX_EVENTS = 50
MAX_XML_BYTES = 64 * 1024
ERROR_NO_MORE_ITEMS = 259
ERROR_INSUFFICIENT_BUFFER = 122


@dataclass(frozen=True, slots=True)
class Channel:
    """Describe one fixed Windows channel, provider and allowlist of event IDs."""

    name: str
    provider: str
    ids: tuple[int, ...]
    max_version: int


CHANNELS = {
    "integrity": Channel(
        "Microsoft-Windows-CodeIntegrity/Operational",
        "Microsoft-Windows-CodeIntegrity",
        (3076, 3077),
        5,
    ),
    "applocker": Channel(
        "Microsoft-Windows-AppLocker/EXE and DLL", "Microsoft-Windows-AppLocker", (8003, 8004), 0
    ),
    "folders": Channel(
        "Microsoft-Windows-Windows Defender/Operational",
        "Microsoft-Windows-Windows Defender",
        (1123, 1124),
        0,
    ),
    "network": Channel("Security", "Microsoft-Windows-Security-Auditing", (5157,), 1),
}


def _library() -> ct.WinDLL:
    api = ct.WinDLL("wevtapi.dll", use_last_error=True)
    handle = wt.HANDLE
    number = wt.DWORD
    api.EvtClose.argtypes = [handle]
    api.EvtOpenChannelConfig.argtypes = [handle, wt.LPCWSTR, number]
    api.EvtOpenChannelConfig.restype = handle
    api.EvtGetChannelConfigProperty.argtypes = [
        handle,
        number,
        number,
        number,
        ct.c_void_p,
        ct.POINTER(number),
    ]
    api.EvtQuery.argtypes = [handle, wt.LPCWSTR, wt.LPCWSTR, number]
    api.EvtQuery.restype = handle
    api.EvtNext.argtypes = [handle, number, ct.POINTER(handle), number, number, ct.POINTER(number)]
    api.EvtRender.argtypes = [
        handle,
        handle,
        number,
        number,
        ct.c_void_p,
        ct.POINTER(number),
        ct.POINTER(number),
    ]
    return api


def _enabled(api: ct.WinDLL, channel: str) -> bool:
    config = api.EvtOpenChannelConfig(None, channel, 0)
    if not config:
        raise ct.WinError(ct.get_last_error())
    try:
        # EVT_VARIANT stores the Boolean in the first DWORD of its 8-byte union.
        value = (wt.DWORD * 4)()
        used = wt.DWORD()
        if not api.EvtGetChannelConfigProperty(
            config, 0, 0, ct.sizeof(value), value, ct.byref(used)
        ):
            raise ct.WinError(ct.get_last_error())
        return bool(value[0])
    finally:
        api.EvtClose(config)


def _stamp(ms: int) -> str:
    return (
        datetime.fromtimestamp(ms / 1000, UTC)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _xpath(channel: Channel, start: int, end: int) -> str:
    ids = " or ".join(f"EventID={value}" for value in channel.ids)
    return (
        f"*[System[Provider[@Name='{channel.provider}'] and ({ids}) and "
        f"TimeCreated[@SystemTime >= '{_stamp(start)}' and @SystemTime <= '{_stamp(end)}']]]"
    )


def read_events(
    source: str, start: int, end: int, visit: Callable[[str], None], deadline: float
) -> str:
    """Visit at most 50 records in a 40-second window on the calling thread.

    Args:
        source: Key of a fixed local provider.
        start: UTC window start in milliseconds.
        end: UTC window end in milliseconds.
        visit: Consumer for one ephemeral XML record.
        deadline: Monotonic deadline shared by all channels of one pass.

    Returns:
        A fixed coverage code. Permission errors never trigger elevation.
    """
    channel = CHANNELS[source]
    if not 0 <= end - start <= 40_000:
        raise ValueError("Недопустимое окно диагностики.")
    if time.monotonic() >= deadline:
        return "timeout"
    try:
        api = _library()
        if not _enabled(api, channel.name):
            return "disabled"
        # EvtQueryChannelPath | EvtQueryReverseDirection. Do not tolerate invalid filters.
        query = api.EvtQuery(None, channel.name, _xpath(channel, start, end), 0x201)
        if not query:
            raise ct.WinError(ct.get_last_error())
        try:
            buffer = ct.create_unicode_buffer(MAX_XML_BYTES // ct.sizeof(ct.c_wchar))
            used, count, returned = wt.DWORD(), wt.DWORD(), wt.DWORD()
            status = "ok"
            for index in range(MAX_EVENTS + 1):
                remaining = int((deadline - time.monotonic()) * 1000)
                if remaining <= 0:
                    return "timeout"
                event = wt.HANDLE()
                if not api.EvtNext(
                    query, 1, ct.byref(event), min(250, remaining), 0, ct.byref(returned)
                ):
                    code = ct.get_last_error()
                    if code == ERROR_NO_MORE_ITEMS:
                        return status
                    raise ct.WinError(code)
                try:
                    # Retrieve one extra handle only to distinguish exactly 50 from overflow.
                    if index == MAX_EVENTS:
                        return "limited"
                    if not api.EvtRender(
                        None, event, 1, ct.sizeof(buffer), buffer, ct.byref(used), ct.byref(count)
                    ):
                        code = ct.get_last_error()
                        if code == ERROR_INSUFFICIENT_BUFFER:
                            status = "limited"
                            continue
                        raise ct.WinError(code)
                    visit(buffer.value)
                finally:
                    api.EvtClose(event)
            return status
        finally:
            api.EvtClose(query)
    except OSError as exc:
        return {5: "denied", 1460: "timeout", 258: "timeout", 15007: "missing"}.get(
            getattr(exc, "winerror", 0), "unavailable"
        )
