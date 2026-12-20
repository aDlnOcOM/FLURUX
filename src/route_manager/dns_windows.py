"""Windows IPv4 adapter DNS. Never change interface addresses, routes or IPv6."""

import ctypes as ct
import ipaddress
import socket
import struct
import winreg
from ctypes import wintypes as wt
from dataclasses import dataclass
from uuid import UUID

from route_manager.windows import IPHLPAPI, _InterfaceRow

LOOPBACK = ("127.0.0.1",)
Servers = tuple[str, ...]


@dataclass(frozen=True)
class Adapter:
    """A stable interface identity and its current Windows display label."""

    guid: UUID
    label: str


class _Guid(ct.Structure):
    _fields_ = [("bytes", ct.c_ubyte * 16)]


class _DnsSettings(ct.Structure):
    """DNS_INTERFACE_SETTINGS_VERSION1 from netioapi.h."""

    _fields_ = [
        ("version", wt.ULONG),
        ("flags", ct.c_uint64),
        ("domain", wt.LPWSTR),
        ("nameserver", wt.LPWSTR),
        ("search", wt.LPWSTR),
        ("registration", wt.ULONG),
        ("register_name", wt.ULONG),
        ("llmnr", wt.ULONG),
        ("query_name", wt.ULONG),
        ("profile_nameserver", wt.LPWSTR),
    ]


def _call(name: str, guid: UUID, settings: _DnsSettings) -> None:
    function = getattr(IPHLPAPI, name, None)
    if function is None:
        raise ValueError("Для DNS адаптера требуется Windows 10 версии 2004 или новее.")
    function.argtypes = (_Guid, ct.POINTER(_DnsSettings))
    function.restype = wt.DWORD
    code = function(_Guid.from_buffer_copy(guid.bytes_le), ct.byref(settings))
    if code:
        raise ct.WinError(code)


def adapters() -> list[Adapter]:
    """List active IPv4 interfaces by GUID, excluding loopback and filter drivers."""
    choices = []
    for index, _ in socket.if_nameindex():
        row = _InterfaceRow(index=index)
        if IPHLPAPI.GetIfEntry2(ct.byref(row)) or row.status[0] != 1:
            continue
        if row.flags & 2 or row.mtu_through_direction[1] == 24 or not any(row.interface):
            continue
        guid = UUID(bytes_le=bytes(row.interface))
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _key(guid)):
                choices.append(Adapter(guid, f"{row.alias}  (#{index})"))
        except FileNotFoundError:
            continue
    return sorted(choices, key=lambda item: item.label.casefold())


def _key(guid: UUID) -> str:
    return rf"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{{{guid}}}"


def _addresses(value: str) -> Servers:
    return tuple(str(ipaddress.IPv4Address(s)) for s in value.replace(",", " ").split())


def read_servers(guid: UUID) -> Servers:
    """Read static IPv4 DNS in order. The empty tuple means automatic configuration."""
    # Never turn a DHCP lease into a static list during rollback.
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _key(guid)) as key:
        try:
            raw, kind = winreg.QueryValueEx(key, "NameServer")
        except FileNotFoundError:
            raw, kind = "", winreg.REG_SZ
    if kind != winreg.REG_SZ or not isinstance(raw, str):
        raise ValueError("Неизвестный формат настроек DNS адаптера.")
    servers = _addresses(raw)
    settings = _DnsSettings(version=1)
    _call("GetInterfaceDnsSettings", guid, settings)
    free = IPHLPAPI.FreeInterfaceDnsSettings
    free.argtypes = (ct.POINTER(_DnsSettings),)
    free.restype = None
    try:
        if settings.profile_nameserver or _addresses(settings.nameserver or "") != servers:
            raise ValueError(
                "Профиль сети или политика Windows задаёт другие DNS. Проверьте адаптер."
            )
    finally:
        free(ct.byref(settings))
    return servers


def write_servers(guid: UUID, servers: Servers) -> None:
    """Set only static IPv4 servers, or clear that override for automatic DNS."""
    value = ",".join(str(ipaddress.IPv4Address(ip)) for ip in servers)
    settings = _DnsSettings(version=1, flags=2, nameserver=value)
    _call("SetInterfaceDnsSettings", guid, settings)


def _owners(tcp: bool, port: int) -> set[int]:
    # TCP_TABLE_OWNER_PID_LISTENER / UDP_TABLE_OWNER_PID. IPv4 rows are DWORD-aligned.
    query = IPHLPAPI.GetExtendedTcpTable if tcp else IPHLPAPI.GetExtendedUdpTable
    query.argtypes = (ct.c_void_p, ct.POINTER(wt.DWORD), wt.BOOL, wt.ULONG, ct.c_int, wt.ULONG)
    query.restype = wt.DWORD
    size = wt.DWORD(4096)
    for _ in range(4):
        buffer = ct.create_string_buffer(size.value)
        code = query(buffer, ct.byref(size), False, socket.AF_INET, 3 if tcp else 1, 0)
        if code == 122:  # ERROR_INSUFFICIENT_BUFFER
            continue
        if code:
            raise ct.WinError(code)
        count = struct.unpack_from("<I", buffer)[0]
        layout = struct.Struct("<I4sH10xI" if tcp else "<4sH2xI")
        owners = set()
        for index in range(count):
            addr, encoded, pid = layout.unpack_from(buffer, 4 + index * layout.size)[-3:]
            if encoded == socket.htons(port) and addr in (b"\x7f\0\0\1", bytes(4)):
                owners.add(pid)
        return owners
    raise OSError("Не удалось проверить владельца порта DNS.")


def verify_listeners(pid: int, port: int = 53) -> None:
    """Require both IPv4 DNS sockets to belong exclusively to the managed process."""
    for tcp in (False, True):
        if _owners(tcp, port) != {pid}:
            protocol = "TCP" if tcp else "UDP"
            raise ValueError(f"Порт {protocol} {port} недоступен для DNS FLURUX.")
