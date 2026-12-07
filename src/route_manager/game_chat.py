"""FLURUX destination policy for text and voice channels on the pinned Windows engine."""

import ipaddress
import re
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from dataclasses import dataclass

from route_manager.zapret_lists import (
    MAX_LIST_BYTES,
    Lists,
    domain_name,
    entries,
    parse_ips,
    validate_size,
)

MODE = "@game-chat"
LABEL = "FLURUX · игровой чат"
CHANNEL_LABELS = {"text": "Текст", "voice": "Голос", "media": "Медиа"}
CHANNEL_SETS = {
    "text": ("text",),
    "voice": ("voice",),
    "both": ("text", "voice"),
    "media": ("media",),
    "text_media": ("text", "media"),
    "voice_media": ("voice", "media"),
    "all": ("text", "voice", "media"),
}
PORT_FIELDS = {
    "text": {"TCP": "chat_tcp", "UDP": "chat_text_udp", "QUIC": "chat_text_quic"},
    "voice": {"TCP": "chat_voice_tcp", "UDP": "chat_udp", "QUIC": "chat_voice_quic"},
    "media": {"TCP": "chat_media_tcp", "UDP": "chat_media_udp", "QUIC": "chat_media_quic"},
}
EXTRA_PORT_FIELDS = tuple(
    k
    for fields in PORT_FIELDS.values()
    for k in fields.values()
    if k not in ("chat_tcp", "chat_udp")
)


type Interval = tuple[int, int]


def _merged(ranges: Iterable[Interval]) -> list[Interval]:
    merged: list[Interval] = []
    for low, high in sorted(ranges):
        if merged and low <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged


def _range_label(low: int, high: int) -> str:
    return str(low) if low == high else f"{low}-{high}"


def port_ranges(raw: str) -> str:
    """Validate destination ports and compact overlapping inclusive intervals."""
    parts = raw.split(",")
    if len(parts) > 16 or len(raw) > 191:
        raise ValueError("Укажите до 16 портов или диапазонов через запятую.")
    ranges = []
    for part in parts:
        match = re.fullmatch(r"([0-9]{1,5})(?:-([0-9]{1,5}))?", part.strip())
        if not match:
            raise ValueError("Укажите порт или диапазон, например 443 или 50000-50100.")
        low, high = int(match[1]), int(match[2] or match[1])
        if not 1 <= low <= high <= 65535:
            raise ValueError("Порты должны быть от 1 до 65535, начало диапазона — до конца.")
        ranges.append((low, high))
    return ",".join(_range_label(a, b) for a, b in _merged(ranges))


def _ports(value: str) -> tuple[Interval, ...]:
    ranges = []
    for entry in value.split(","):
        first, _, last = entry.partition("-")
        ranges.append((int(first), int(last or first)))
    return tuple(ranges)


@dataclass(frozen=True)
class PortException:
    """A direct connection scoped to one destination network, transport and port set."""

    protocol: str
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    ports: str

    @classmethod
    def parse(cls, protocol: str, address: str, ports: str) -> "PortException":
        """Validate one exception from the editor or a saved profile."""
        protocol = protocol.upper()
        if protocol not in ("TCP", "UDP"):
            raise ValueError("Выберите TCP или UDP.")
        # Require one literal; list delimiters and engine options cannot enter the wire format.
        if "%" in address:
            raise ValueError("Укажите один IPv4, IPv6 или сеть CIDR.")
        try:
            network = ipaddress.ip_network(address)
        except ValueError as exc:
            raise ValueError(
                "Укажите один IPv4, IPv6 или сеть CIDR с адресом начала сети."
            ) from exc
        return cls(protocol, network, port_ranges(ports))

    def line(self) -> str:
        """Serialize a canonical exception for the bounded helper message."""
        address = (
            str(self.network.network_address)
            if self.network.num_addresses == 1
            else str(self.network)
        )
        return f"{self.protocol} {address} {self.ports}"


def parse_exceptions(raw: str) -> tuple[tuple[str, ...], tuple[PortException, ...]]:
    """Accept existing plain IP lists and explicit 'UDP network ports' lines."""
    if len(raw) > MAX_LIST_BYTES * 2:
        raise ValueError("Список исключений слишком большой.")
    plain = []
    scoped: dict[PortException, None] = {}
    for number, line in enumerate(raw.lstrip("\ufeff").splitlines(), 1):
        parts = line.partition("#")[0].split(maxsplit=2)
        if not parts or parts[0].upper() not in ("TCP", "UDP"):
            plain.append(line)
            continue
        try:
            if len(parts) != 3:
                raise ValueError("Введите протокол, адрес и порты, например UDP 192.0.2.10 50005.")
            scoped[PortException.parse(*parts)] = None
        except ValueError as exc:
            raise ValueError(f"Исключение в строке {number}. {exc}") from exc
        if len(scoped) > 64:
            raise ValueError("Поддерживается до 64 исключений по портам.")
    return parse_ips("\n".join(plain)), tuple(scoped)


def _intervals(entries: tuple[str, ...]) -> dict[int, list[Interval]]:
    groups: dict[int, list[Interval]] = {4: [], 6: []}
    for entry in entries:
        net = ipaddress.ip_network(entry)
        groups[net.version].append((int(net.network_address), int(net.broadcast_address)))
    return {family: _merged(addresses) for family, addresses in groups.items()}


@dataclass(frozen=True)
class Coverage:
    """Distinct destination addresses in a channel and IP family."""

    channel: str
    family: int
    total: int
    excluded: int
    example: str
    ports: str = ""
    protocol: str = ""

    @property
    def status(self) -> str:
        """Describe the effective scope after all applicable IP exclusions."""
        if not self.excluded:
            return "Все адреса в правиле"
        if self.total == self.excluded:
            return "Всё исключено"
        return "Часть исключена"


def _intersections(included: list[Interval], excluded: list[Interval]) -> Iterator[Interval]:
    left = right = 0
    while left < len(included) and right < len(excluded):
        a, b = included[left]
        c, d = excluded[right]
        low, high = max(a, c), min(b, d)
        if low <= high:
            yield low, high
        if b <= d:
            left += 1
        if d <= b:
            right += 1


class _AddressCounts:
    """Count addresses in any interval without rescanning the full IP list for each port."""

    def __init__(self, ranges: list[Interval]) -> None:
        self.ranges = ranges
        self.ends = [b for _, b in ranges]
        self.prefix = [0]
        for a, b in ranges:
            self.prefix.append(self.prefix[-1] + b - a + 1)

    def before(self, limit: int) -> int:
        index = bisect_left(self.ends, limit)
        tail = max(0, limit - self.ranges[index][0]) if index < len(self.ranges) else 0
        return self.prefix[index] + tail

    def first(self, low: int) -> int:
        return max(low, self.ranges[bisect_left(self.ends, low)][0])


def _port_groups(ports: str, rules: list[PortException]) -> Iterator[tuple[list[Interval], str]]:
    """Partition captured ports into groups with identical destination exceptions."""
    events: dict[int, list[tuple[int, bool]]] = {}
    for i, rule in enumerate(rules):
        for start, end in _ports(rule.ports):
            events.setdefault(start, []).append((i, True))
            events.setdefault(end + 1, []).append((i, False))
    active: set[int] = set()
    points = sorted(events)
    pos = 0
    for start, end in _ports(ports):
        while start <= end:
            while pos < len(points) and points[pos] <= start:
                for i, enable in events[points[pos]]:
                    if enable:
                        active.add(i)
                    else:
                        active.discard(i)
                pos += 1
            last = min(end, points[pos] - 1) if pos < len(points) else end
            merged = _merged(
                (int(rules[i].network.network_address), int(rules[i].network.broadcast_address))
                for i in active
            )
            yield merged, _range_label(start, last)
            start = last + 1


@dataclass(frozen=True)
class ChannelRule:
    """An enabled protocol on a single application channel."""

    channel: str
    protocol: str
    ports: str
    nets: tuple[str, ...]

    def accepts(self, port: int) -> bool:
        """Test a destination port against this rule's own transport settings."""
        return any(low <= port <= high for low, high in _ports(self.ports))


@dataclass(frozen=True)
class ChatPolicy:
    """The executable scopes and port selections for a game profile."""

    text: tuple[str, ...]
    voice: tuple[str, ...]
    media: tuple[str, ...]
    hosts: tuple[str, ...]
    discord: bool
    bypass: tuple[str, ...]
    port_exceptions: tuple[PortException, ...]
    rules: tuple[ChannelRule, ...]

    @classmethod
    def parse(
        cls,
        text: str,
        voice: str,
        bypass: str,
        global_bypass: str,
        tcp: str,
        udp: str,
        channels: str,
        *,
        media: str = "",
        discord: str = "off",
        extra: dict[str, str] | None = None,
        draft: bool = False,
    ) -> "ChatPolicy":
        """Compile editable settings into bounded scopes and enabled transports."""
        if channels not in CHANNEL_SETS or discord not in ("on", "off"):
            raise ValueError("Проверьте выбор каналов и режима Discord.")
        active = CHANNEL_SETS[channels]
        detect = "voice" in active and discord == "on"
        hosts: dict[str, None] = {}
        addresses: list[str] = []
        if "media" in active:
            for item in entries(media):
                try:
                    addresses.extend(parse_ips(item))
                except ValueError:
                    if re.fullmatch(r"[0-9.]+", item):
                        raise ValueError(f"Некорректный IP для медиа: {item}") from None
                    hosts[domain_name(item)] = None
        scopes = {
            "text": parse_ips(text) if "text" in active else (),
            "voice": parse_ips(voice) if "voice" in active else (),
            "media": tuple(dict.fromkeys(addresses)),
        }
        values = {"chat_tcp": tcp, "chat_udp": udp, **(extra or {})}
        rules = []
        for role in active:
            nets = scopes[role]
            if any(ipaddress.ip_network(item).prefixlen == 0 for item in nets):
                raise ValueError("Укажите сеть назначения с маской больше нуля.")
            has_ports = False
            for proto, key in PORT_FIELDS[role].items():
                value = values.get(key, "").strip()
                if not value:
                    continue
                has_ports = True
                try:
                    ports = port_ranges(value)
                except ValueError as exc:
                    raise ValueError(f"{CHANNEL_LABELS[role]} · {proto}. {exc}") from exc
                named_media = role == "media" and hosts and proto != "UDP"
                discord_voice = role == "voice" and detect and proto == "UDP"
                if not nets and not named_media and not discord_voice and not draft:
                    raise ValueError(
                        f"{CHANNEL_LABELS[role]} · {proto}. Добавьте IP или подсеть сервера."
                    )
                rules.append(ChannelRule(role, proto, ports, nets))
            if not has_ports and not draft:
                raise ValueError(f"{CHANNEL_LABELS[role]}. Укажите порты хотя бы одного протокола.")
        plain, scoped = parse_exceptions(bypass)
        result = cls(
            scopes["text"],
            scopes["voice"],
            scopes["media"],
            tuple(hosts),
            detect,
            tuple(dict.fromkeys((*plain, *parse_ips(global_bypass)))),
            scoped,
            tuple(rules),
        )
        validate_size(result.lists)
        return result

    def _capture(self, transport: str) -> str:
        ranges = _merged(
            interval
            for rule in self.rules
            if (rule.protocol == "TCP") == (transport == "TCP")
            for interval in _ports(rule.ports)
        )
        return ",".join(_range_label(a, b) for a, b in ranges)

    @property
    def tcp(self) -> str:
        """TCP ports captured by any enabled channel."""
        return self._capture("TCP")

    @property
    def udp(self) -> str:
        """UDP ports captured by UDP and QUIC rules together."""
        return self._capture("UDP")

    @property
    def lists(self) -> Lists:
        """Keep the original message for legacy profiles and tag additional rule data."""
        metadata = [rule.line() for rule in self.port_exceptions]
        if self.discord or any(
            (r.channel, r.protocol) not in (("text", "TCP"), ("voice", "UDP")) for r in self.rules
        ):
            metadata.extend(f"P {r.channel} {r.protocol} {r.ports}" for r in self.rules)
            metadata.extend(f"I {net}" for net in self.media)
            metadata.extend(f"H {host}" for host in self.hosts)
            if self.discord:
                metadata.append("D discord")
        return self.text, self.voice, tuple(metadata), self.bypass

    def fully_excluded(self) -> bool:
        """Include possible service endpoints when checking whether exclusions cover all traffic."""
        return all(row.total == row.excluded for row in self.coverage(dynamic=True))

    def coverage(self, *, dynamic: bool = False) -> list[Coverage]:
        """Compute channel coverage, counting overlapping IPs and exclusions only once."""
        excluded = _intervals(self.bypass)
        rows = []
        for rule in self.rules:
            channel, protocol, ports = CHANNEL_LABELS[rule.channel], rule.protocol, rule.ports
            addresses = rule.nets
            if dynamic and (
                (rule.channel == "media" and self.hosts and protocol != "UDP")
                or (rule.channel == "voice" and self.discord and protocol == "UDP")
            ):
                addresses = ("0.0.0.0/0", "::/0")
            for family, nets in _intervals(addresses).items():
                if not nets:
                    continue
                destinations = _AddressCounts(nets)
                unconditional = _AddressCounts(list(_intersections(nets, excluded[family])))
                address = ipaddress.IPv4Address if family == 4 else ipaddress.IPv6Address
                rules = [
                    rule
                    for rule in self.port_exceptions
                    if rule.protocol == ("UDP" if protocol == "QUIC" else protocol)
                    and rule.network.version == family
                ]
                for extra, group in _port_groups(ports, rules):
                    skipped = unconditional.prefix[-1]
                    first = unconditional.ranges[0][0] if unconditional.ranges else None
                    for a, b in extra:
                        matched = destinations.before(b + 1) - destinations.before(a)
                        skipped += matched - (unconditional.before(b + 1) - unconditional.before(a))
                        if first is None and matched:
                            first = destinations.first(a)
                    rows.append(
                        Coverage(
                            channel,
                            family,
                            destinations.prefix[-1],
                            skipped,
                            "" if first is None else str(address(first)),
                            group,
                            protocol,
                        )
                    )
        return rows

    def route(self, host: str, protocol: str, port: str, hostname: str = "") -> str:
        """Return the channel or bypass reason for a concrete endpoint."""
        try:
            value = host.strip()
            if "%" in value:
                raise ValueError
            addr = ipaddress.ip_address(value)
        except ValueError as exc:
            raise ValueError("Для проверки введите один IPv4 или IPv6 без маски.") from exc
        if (
            protocol not in ("TCP", "UDP", "QUIC", "Discord/STUN")
            or not re.fullmatch(r"[0-9]{1,5}", port)
            or not 1 <= int(port) <= 65535
        ):
            raise ValueError("Выберите протокол и один порт от 1 до 65535.")

        def match(nets: tuple[str, ...]) -> bool:
            return any(addr in ipaddress.ip_network(net) for net in nets)

        if match(self.bypass):
            return "bypass"
        number = int(port)
        for rule in self.port_exceptions:
            if (
                rule.protocol == ("TCP" if protocol == "TCP" else "UDP")
                and addr in rule.network
                and any(a <= number <= b for a, b in _ports(rule.ports))
            ):
                return "port_bypass"
        name = domain_name(hostname) if hostname else ""
        # Specific QUIC and recognised service rules precede generic UDP and IP rules.
        for proto in (
            ("QUIC", "UDP")
            if protocol == "QUIC"
            else ("UDP",)
            if protocol == "Discord/STUN"
            else (protocol,)
        ):
            matching = [r for r in self.rules if r.protocol == proto and r.accepts(number)]
            if (
                proto != "UDP"
                and any(r.channel == "media" for r in matching)
                and any(name == h or name.endswith("." + h) for h in self.hosts)
            ):
                return "media"
            if (
                protocol == "Discord/STUN"
                and self.discord
                and any(r.channel == "voice" for r in matching)
            ):
                return "voice"
            for r in matching:
                if match(r.nets):
                    return r.channel
        return "direct"

    def classify(self, host: str, protocol: str, port: str, hostname: str = "") -> str:
        """Explain the selected rule without sending any traffic."""
        return {
            "media": "Медиа · правило FLURUX",
            "text": "Текст · правило FLURUX",
            "voice": "Голос · правило FLURUX",
            "bypass": "Напрямую · исключение",
            "port_bypass": "Напрямую · исключение по порту",
            "direct": "Напрямую · вне правил чата",
        }[self.route(host, protocol, port, hostname)]
