"""Verify the two files of the reviewed Russian network snapshot as one release unit."""

import hashlib
import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime
from functools import cache
from pathlib import Path
from typing import Any

SOURCE = "https://stat.ripe.net/data/country-resource-list/data.json?resource=RU&v4_format=prefix"
ASSETS = Path(__file__).with_name("assets")
MANIFEST_SHA256 = "69c2b40cafe0d981f10d402632f5406eea2c59febef67b7c5be84db182ac5af2"
ERROR = "Не удалось проверить базу сетей РФ. Восстановите установку или отключите «Сети РФ»."
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def strict_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Reject conflicting repeated fields instead of accepting the last one."""
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Повтор поля в JSON.")
    return obj


def snapshot_date(stamp: str) -> str:
    """Accept only a valid country-resource query date at midnight."""
    if not isinstance(stamp, str) or not re.fullmatch(
        r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T00:00:00(?:\.0+)?(?:Z|\+00:00)?)?", stamp
    ):
        raise ValueError("Некорректная дата базы сетей РФ.")
    return datetime.fromisoformat(stamp).date().isoformat()


def network(value: str, version: int) -> Network:
    """Reject host ranges, non-canonical CIDRs, mixed families and overbroad prefixes."""
    if type(value) is not str or "%" in value or "/" not in value:
        raise ValueError(f"Некорректная сеть IPv{version}.")
    net = ipaddress.ip_network(value)
    if (
        net.version != version
        or net.prefixlen < (8 if version == 4 else 19)
        or not net.is_global
        or net.is_multicast
    ):
        raise ValueError(f"Недопустимый диапазон IPv{version}.")
    return net


@dataclass(frozen=True, slots=True)
class Manifest:
    """Bind a country and observation time to the input and compiled prefix list."""

    query_time: str
    source_sha256: str
    list_sha256: str
    ipv4: int
    ipv6: int
    country: str = "RU"
    source: str = SOURCE
    schema: int = 1

    def __post_init__(self) -> None:
        snapshot_date(self.query_time)
        if (
            self.country != "RU"
            or self.source != SOURCE
            or type(self.schema) is not int
            or self.schema != 1
            or any(type(n) is not int or not 500 < n < 50000 for n in (self.ipv4, self.ipv6))
            or any(
                not isinstance(h, str) or not re.fullmatch("[a-f0-9]{64}", h)
                for h in (self.list_sha256, self.source_sha256)
            )
        ):
            raise ValueError(ERROR)

    def encode(self) -> bytes:
        """Emit deterministic UTF-8 with LF line endings."""
        return (json.dumps(asdict(self), sort_keys=True, indent=2) + "\n").encode("ascii")


@dataclass(frozen=True, slots=True)
class Snapshot:
    """Keep the verified metadata and networks from the same pair of files."""

    manifest: Manifest
    networks: tuple[str, ...]


def read_snapshot(folder: Path, expected_digest: str) -> Snapshot:
    """Verify the manifest pin before trusting its public prefix counts or hashes."""
    try:
        raw = (folder / "tor-ru.json").read_bytes()
        if hashlib.sha256(raw).hexdigest() != expected_digest:
            raise ValueError(ERROR)
        manifest = Manifest(**json.loads(raw, object_pairs_hook=strict_object))
        data = (folder / "tor-ru.txt").read_bytes()
        if hashlib.sha256(data).hexdigest() != manifest.list_sha256:
            raise ValueError(ERROR)
        lines = data.decode("ascii").splitlines()
        if (
            lines[:2]
            != [f"# RIPE NCC / RIPEstat RU {snapshot_date(manifest.query_time)}", f"# {SOURCE}"]
            or len(lines) != 2 + manifest.ipv4 + manifest.ipv6
        ):
            raise ValueError(ERROR)
        rows = lines[2:]
        end = -1
        for i, row in enumerate(rows):
            if i == manifest.ipv4:
                end = -1
            net = network(row, 4 if i < manifest.ipv4 else 6)
            if row != str(net) or int(net.network_address) <= end:
                raise ValueError(ERROR)
            end = int(net.broadcast_address)
        return Snapshot(manifest, tuple(rows))
    except (OSError, TypeError, ValueError, RecursionError) as exc:
        raise ValueError(ERROR) from exc


@cache
def bundled() -> Snapshot:
    """Load the exact snapshot reviewed for this release, never a profile override."""
    return read_snapshot(ASSETS, MANIFEST_SHA256)
