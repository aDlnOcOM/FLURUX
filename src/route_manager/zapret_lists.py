"""Editable starter lists and the bounded wire format for a Windows engine session."""

import ipaddress
import mmap
import re
import struct
import uuid
from collections.abc import Iterator
from contextlib import contextmanager

MAX_LIST_BYTES = 1024 * 1024
type Lists = tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...]]

# Domain suffixes cover their subdomains. Network sources and snapshot date are in the manual.
BASE_DOMAINS = (
    "youtube.com",
    "youtu.be",
    "googlevideo.com",
    "ytimg.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "telegram.org",
    "t.me",
    "telegra.ph",
)
BASE_EXCLUDED_DOMAINS = ("home.arpa", "windowsupdate.com", "update.microsoft.com")
BASE_IPS = (
    "91.108.56.0/22",
    "91.108.4.0/22",
    "91.108.8.0/22",
    "91.108.16.0/22",
    "91.108.12.0/22",
    "149.154.160.0/20",
    "91.105.192.0/23",
    "91.108.20.0/22",
    "185.76.151.0/24",
    "2001:b28:f23d::/48",
    "2001:b28:f23f::/48",
    "2001:67c:4e8::/48",
    "2001:b28:f23c::/48",
    "2a0a:f280::/32",
)
BASE_EXCLUDED_IPS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1",
    "fc00::/7",
    "fe80::/10",
)


def entries(raw: str) -> Iterator[str]:
    """Read a plain hostlist or ipset, ignoring comments, delimiters and a UTF-8 BOM."""
    if len(raw) > MAX_LIST_BYTES * 2:
        raise ValueError(
            "Список слишком большой. Максимальный объём нормализованных списков — 1 МиБ."
        )
    for line in raw.lstrip("\ufeff").splitlines():
        yield from filter(None, re.split(r"[\s,;]+", line.partition("#")[0].strip()))


HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")


def domain_name(value: str) -> str:
    """Normalize a domain for a zapret host list."""
    try:
        domain = value.rstrip(".").encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError(f"Некорректный домен: {value}") from exc
    if (
        len(domain) > 253
        or "." not in domain
        or not all(HOST_LABEL.fullmatch(label) for label in domain.split("."))
    ):
        raise ValueError(f"Укажите домен без URL, порта и маски: {value}")
    return domain


def parse_ips(raw: str) -> tuple[str, ...]:
    """Normalize and deduplicate IPv4 and IPv6 addresses and CIDR networks."""
    result: dict[str, None] = {}
    for item in entries(raw):
        try:
            if "%" in item:
                raise ValueError
            addr = ipaddress.ip_network(item) if "/" in item else ipaddress.ip_address(item)
            if (
                isinstance(addr, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                and addr.num_addresses == 1
            ):
                addr = addr.network_address
        except ValueError as exc:
            raise ValueError(f"Некорректный IP или сеть CIDR: {item[:80]}") from exc
        result[str(addr)] = None
    return tuple(result)


def validate_size(lists: Lists) -> None:
    """Enforce the same total payload bound as the native helper."""
    if sum(sum(len(item) + 1 for item in group) for group in lists) > MAX_LIST_BYTES:
        raise ValueError("Четыре списка вместе могут занимать до 1 МиБ.")


@contextmanager
def shared_lists(lists: Lists) -> Iterator[str]:
    """Transfer data only; the administrator process chooses its own fixed file paths."""
    validate_size(lists)
    groups = [("".join(item + "\n" for item in group)).encode("ascii") for group in lists]
    nonce = uuid.uuid4().hex
    with mmap.mmap(-1, 16 + MAX_LIST_BYTES, tagname="Local\\FLURUX-lists-" + nonce) as mapping:
        mapping.write(struct.pack("<4I", *(len(group) for group in groups)))
        for group in groups:
            mapping.write(group)
        yield nonce
