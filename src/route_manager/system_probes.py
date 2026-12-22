"""Read local Windows environment facts with independent timeouts and no elevation."""

import ctypes as ct
import json
import os
import subprocess
import time
from collections.abc import Callable
from functools import partial
from pathlib import Path
from typing import Any

from route_manager import FOLDER, readiness
from route_manager.security import program_files, protected_path
from route_manager.system_snapshot import SOURCES, Reading, Snapshot

_MACHINES = {0x8664: "x64", 0x14C: "x86", 0xAA64: "arm64", 0x1C4: "arm"}
_QUERIES = {
    "processor": r"""
$row = CimCmdlets\Get-CimInstance Win32_Processor -Property Name,Manufacturer -OperationTimeoutSec 3 | Select-Object -First 1
$result=@{name=$row.Name.Trim();manufacturer=$row.Manufacturer.Trim()}
""",
    "device_guard": r"""
$row=CimCmdlets\Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -Property VirtualizationBasedSecurityStatus,SecurityServicesRunning,SecurityServicesConfigured -OperationTimeoutSec 3
$result=@{vbs=$row.VirtualizationBasedSecurityStatus;configured=$null;running=$null}
if ($null -ne $row.SecurityServicesConfigured) {$result.configured=$row.SecurityServicesConfigured -contains 2}
if ($null -ne $row.SecurityServicesRunning) {$result.running=$row.SecurityServicesRunning -contains 2}
""",
    "video": r"""
$adapters=@(CimCmdlets\Get-CimInstance Win32_VideoController -Property Name,DriverVersion,DriverDate -OperationTimeoutSec 3 | Select-Object -First 16 | ForEach-Object {
    $date=$null
    if ($_.DriverDate -is [datetime]) { $date=$_.DriverDate.ToString('yyyy-MM-dd',[Globalization.CultureInfo]::InvariantCulture) }
    @{name=$_.Name.Trim();version=$_.DriverVersion;date=$date}
})
$result=@{adapters=$adapters}
""",
}
_PREFIX = r"""
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)
try {
"""
_SUFFIX = r"""
[Console]::WriteLine((Microsoft.PowerShell.Utility\ConvertTo-Json -InputObject $result -Depth 4 -Compress))
} catch {
    if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.HResult -in @(-2147024891,-2147217405) -or $_.CategoryInfo.Category -eq 'PermissionDenied' -or $_.Exception.StatusCode -eq 'AccessDenied') {exit 5}
    if ($_.Exception -is [TimeoutException] -or $_.CategoryInfo.Category -eq 'OperationTimeout') {exit 10}
    exit 1
}
"""


def _architecture() -> dict[str, Any]:
    kernel = ct.WinDLL("kernel32", use_last_error=True)
    query = kernel.IsWow64Process2
    query.argtypes = (ct.c_void_p, ct.POINTER(ct.c_ushort), ct.POINTER(ct.c_ushort))
    query.restype = ct.c_int
    process, native = ct.c_ushort(), ct.c_ushort()
    if not query(ct.c_void_p(-1), ct.byref(process), ct.byref(native)):
        raise ct.WinError(ct.get_last_error())
    return {"os": _MACHINES[native.value], "process": _MACHINES[process.value or native.value]}


def _command(args: list[str], *, env: dict[str, str] | None = None) -> dict[str, Any]:
    result = subprocess.run(
        args,
        cwd=Path(args[0]).parent,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        timeout=6,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode == 5:
        raise PermissionError
    if result.returncode == 10:
        raise TimeoutError
    if result.returncode or len(result.stdout) > 16384:
        raise ValueError
    value = json.loads(result.stdout)
    if not isinstance(value, dict):
        raise ValueError
    return value


def _cim(key: str) -> dict[str, Any]:
    buffer = ct.create_unicode_buffer(32768)
    if (
        not 0
        < ct.WinDLL("kernel32", use_last_error=True).GetSystemDirectoryW(buffer, len(buffer))
        < len(buffer)
    ):
        raise ct.WinError(ct.get_last_error())
    exe = Path(buffer.value) / "WindowsPowerShell/v1.0/powershell.exe"
    return _command(
        [
            str(exe),
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            _PREFIX + _QUERIES[key] + _SUFFIX,
        ],
        env=dict(os.environ, PSModulePath=str(exe.parent / "Modules")),
    )


def _wpf() -> dict[str, Any]:
    tier, remote, animation = os.environ["FLURUX_WPF_INFO"].split(",")
    if remote not in ("0", "1") or animation not in ("0", "1"):
        raise ValueError
    result: dict[str, Any] = {
        "tier": int(tier),
        "remote": remote == "1",
        "animation": animation == "1",
    }
    if stats := os.environ.get("FLURUX_WPF_STATS"):
        from route_manager.dxgi import adapter_counts

        dpi, active, background, latency, software, mode = stats.split(",")
        if software not in ("0", "1"):
            raise ValueError
        result.update(
            dpi=int(dpi),
            software=software == "1",
            mode=mode,
            active_ms=int(active) if active else None,
            background_ms=int(background) if background else None,
            input_ms=int(latency) if latency else None,
            dxgi=adapter_counts(),
        )
    return result


def observe(source: str, probe: Callable[[], dict[str, Any]]) -> Reading:
    """Isolate a missing or malformed source from the rest of the snapshot."""
    start = time.monotonic_ns()
    stamp = int(time.time())

    def elapsed() -> int:
        return min(0xFFFFFFFF, (time.monotonic_ns() - start) // 1_000_000)

    try:
        data = probe()
        return Reading(source, "ok", elapsed(), stamp, data)
    except PermissionError:
        status = "denied"
    except (TimeoutError, subprocess.TimeoutExpired):
        status = "timeout"
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        OverflowError,
        AttributeError,
        RecursionError,
        subprocess.SubprocessError,
    ):
        status = "unavailable"
    return Reading(source, status, elapsed(), stamp, {})


def collect(root: Path, session: str, identifier: str, number: int, *, hosted: bool) -> Snapshot:
    """Collect only on request. Never run an unverified Core or start a driver."""

    def inventory() -> dict[str, Any]:
        count, bad, verified = readiness._inventory(root, program_files() / FOLDER)
        return {"files": count, "problems": len(bad), "core_verified": verified}

    def core() -> dict[str, Any]:
        binary = root / "FLURUX.Core.exe"
        protected_path(binary)
        return _command([str(binary), "--cpu-status"])

    def absent(key: str, status: str = "not_applicable") -> Reading:
        return Reading(key, status, 0, int(time.time()), {})

    readings = {
        "architecture": observe("architecture", _architecture),
        "inventory": observe("inventory", inventory),
    }
    readings["wpf"] = observe("wpf", _wpf) if hosted else absent("wpf")
    readings["cpuid"] = (
        observe("cpuid", core)
        if hosted and readings["inventory"].data.get("core_verified")
        else absent("cpuid", "not_requested")
    )
    for key in _QUERIES:
        readings[key] = observe(key, partial(_cim, key))
    return Snapshot(session, identifier, number, tuple(readings[name] for name in SOURCES))
