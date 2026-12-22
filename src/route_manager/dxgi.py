"""Enumerate DXGI adapters locally without retaining names, IDs or handles."""

import ctypes as ct
import uuid
from typing import Any


class _Desc(ct.Structure):
    _fields_ = [
        ("description", ct.c_wchar * 128),
        ("ids", ct.c_uint32 * 4),
        ("memory", ct.c_size_t * 3),
        ("luid", ct.c_uint32 * 2),
        ("flags", ct.c_uint32),
    ]


def _call(obj: ct.c_void_p, index: int, *args: Any) -> int:
    table = ct.cast(obj, ct.POINTER(ct.POINTER(ct.c_void_p)))[0]
    prototype = (
        ct.WINFUNCTYPE(ct.c_uint32, ct.c_void_p, *([ct.c_void_p] * len(args)))
        if index != 12
        else ct.WINFUNCTYPE(ct.c_uint32, ct.c_void_p, ct.c_uint32, ct.c_void_p)
    )
    return int(prototype(table[index])(obj, *args))


def adapter_counts() -> list[int] | None:
    """Count hardware and software devices separately, independently of WMI order."""
    try:
        dxgi = ct.WinDLL("dxgi.dll", winmode=0x800)
        create = dxgi.CreateDXGIFactory1
        create.argtypes = [ct.c_void_p, ct.POINTER(ct.c_void_p)]
        create.restype = ct.c_long
        iid = uuid.UUID("770aae78-f26f-4dba-a829-253c83d1b387").bytes_le
        factory = ct.c_void_p()
        if create(iid, ct.byref(factory)) != 0 or not factory:
            return None
        try:
            counts = [0, 0]
            for i in range(33):
                adapter = ct.c_void_p()
                hr = _call(factory, 12, i, ct.byref(adapter))
                if hr == 0x887A0002:
                    return counts
                if hr or not adapter:
                    return None
                try:
                    info = _Desc()
                    if _call(adapter, 10, ct.byref(info)):
                        return None
                    counts[int(bool(info.flags & 2))] += 1
                finally:
                    _call(adapter, 2)
        finally:
            _call(factory, 2)
    except (AttributeError, OSError, ValueError, ct.ArgumentError):
        return None
    return None
