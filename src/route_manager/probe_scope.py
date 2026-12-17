"""Select a test destination without silently probing excluded network addresses."""

import ipaddress
import socket
import threading
from dataclasses import dataclass, field, replace
from queue import Empty, SimpleQueue
from time import monotonic
from urllib.parse import urlsplit

from route_manager import flurux_policy
from route_manager.config import Settings, parse_domains, port_list
from route_manager.zapret_lists import parse_ips

type Networks = tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]
DNS_TIMEOUT = 5


@dataclass(slots=True, repr=False)
class ProbeCache:
    """Share normalized rules and DNS only inside one round, never between profiles."""

    dns: dict[tuple[str, int, int], tuple[str, ...]] = field(default_factory=dict)
    lookup_ms: float | None = None
    reused: bool = False
    alternative: str = ""
    _domains: dict[str, frozenset[str]] = field(default_factory=dict)
    _networks: dict[str, Networks] = field(default_factory=dict)

    def lookup_summary(self) -> str:
        """Describe the most recent resolver operation without disclosing its target."""
        if self.reused:
            return "DNS · из кэша проверки"
        if self.lookup_ms is None:
            return ""
        return f"DNS {self.lookup_ms:.0f} мс"

    def matches(self, raw: str, hostname: str) -> bool:
        """Match only exact DNS suffixes without scanning all domains for each URL."""
        if not raw:
            return False
        if raw not in self._domains:
            self._domains[raw] = frozenset(parse_domains(raw))
        domains = self._domains[raw]
        suffix = hostname
        while "." in suffix:
            if suffix in domains:
                return True
            suffix = suffix.partition(".")[2]
        return False

    def networks(self, raw: str) -> Networks:
        """Keep IPv4 and IPv6 exclusions intact across TCP and UDP probes."""
        if raw not in self._networks:
            self._networks[raw] = tuple(ipaddress.ip_network(v) for v in parse_ips(raw))
        return self._networks[raw]


def covered_address(
    url: str,
    cfg: Settings,
    *,
    pin: bool = False,
    stop: threading.Event | None = None,
    cache: ProbeCache | None = None,
) -> tuple[str, str]:
    """Choose one covered address and pin curl to it when IP filters are in use."""
    reason, addresses = covered_addresses(url, cfg, pin=pin, stop=stop, cache=cache)
    if cache is not None:
        # Take only post-filter addresses. The raw DNS cache may include excluded IPs.
        cache.alternative = addresses[1] if len(addresses) > 1 else ""
    return reason, addresses[0] if addresses else ""


def covered_addresses(
    url: str,
    cfg: Settings,
    *,
    pin: bool = True,
    quic: bool = False,
    stop: threading.Event | None = None,
    cache: ProbeCache | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Check protocol and port before resolving all allowed addresses in resolver order."""
    uri = urlsplit(url)
    if cfg.flow_profile == flurux_policy.MODE:
        p = flurux_policy.Policy.read(cfg.flurux_options)
        if not p.web:
            return "В профиле включена только голосовая связь.", ()
        if quic and not p.quic:
            return "В профиле отключён QUIC.", ()
        cfg = replace(
            cfg,
            flow_profile="",
            tcp_ports=p.udp if quic else p.tcp,
            domains="\n".join((*p.builtin, cfg.domains if p.custom else "")),
            ips=cfg.ips if p.custom else "",
        )
    elif cfg.flow_profile:
        # An upstream profile has independent host, IP and protocol rules. Report end-to-end availability.
        return ("", ()) if uri.scheme in ("https", "http") else ("Требуется HTTP(S).", ())
    port_number = uri.port or 443
    if uri.scheme != "https" or str(port_number) not in port_list(cfg.tcp_ports).split(","):
        return (
            "Порт QUIC отсутствует в фильтре." if quic else "HTTPS-порт цели отсутствует в фильтре."
        ), ()
    hostname = (uri.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    return _addresses(hostname, port_number, cfg, pin, stop, udp=quic, cache=cache)


def stun_addresses(
    hostname: str,
    port: int,
    cfg: Settings,
    stop: threading.Event,
    cache: ProbeCache | None = None,
) -> tuple[str, tuple[str, ...]]:
    """Allow only the explicitly selected STUN control, retaining both exclusion lists."""
    if (
        cfg.flow_profile != flurux_policy.MODE
        or not flurux_policy.Policy.read(cfg.flurux_options).voice
    ):
        return "Проверка голоса выключена в профиле.", ()
    name = hostname.rstrip(".").encode("idna").decode("ascii").lower()
    return _addresses(name, port, cfg, True, stop, udp=True, control=True, cache=cache)


def _lookup(
    hostname: str,
    port: int,
    family: int,
    udp: bool,
    stop: threading.Event | None,
) -> tuple[str, ...]:
    def resolve() -> tuple[str, ...]:
        infos = socket.getaddrinfo(
            hostname, port, family=family, type=socket.SOCK_DGRAM if udp else socket.SOCK_STREAM
        )
        return tuple(dict.fromkeys(str(info[4][0]) for info in infos))

    if stop is None:
        return resolve()
    replies: SimpleQueue[tuple[str, ...] | OSError] = SimpleQueue()

    def lookup() -> None:
        try:
            replies.put(resolve())
        except OSError as exc:
            replies.put(exc)

    if stop.is_set():
        raise InterruptedError("Проверка отменена.")
    threading.Thread(target=lookup, daemon=True).start()
    deadline = monotonic() + DNS_TIMEOUT
    while not stop.is_set():
        try:
            reply = replies.get(timeout=0.1)
        except Empty:
            if monotonic() >= deadline:
                raise TimeoutError("Истекло время ожидания DNS.") from None
            continue
        if isinstance(reply, OSError):
            raise reply
        return reply
    raise InterruptedError("Проверка отменена.")


def _addresses(
    hostname: str,
    port_number: int,
    cfg: Settings,
    pin: bool,
    stop: threading.Event | None,
    *,
    udp: bool,
    control: bool = False,
    cache: ProbeCache | None = None,
) -> tuple[str, tuple[str, ...]]:
    if stop is not None and stop.is_set():
        raise InterruptedError("Проверка отменена.")
    rules = cache or ProbeCache()
    rules.lookup_ms = None
    rules.reused = False
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None

    def matches(raw: str) -> bool:
        return literal is None and rules.matches(raw, hostname)

    if matches(cfg.exclude_domains):
        return "Домен входит в исключения.", ()
    by_name = control or matches(cfg.domains)
    included = () if control else rules.networks(cfg.ips)
    excluded = rules.networks(cfg.exclude_ips)
    if not included and not by_name:
        return "Адрес отсутствует в списках профиля.", ()
    if not included and not excluded and not pin:
        return "", ()
    family = {"both": socket.AF_UNSPEC, "ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}[
        cfg.ip_family
    ]
    if literal is None:
        # Reuse a DNS answer only inside one run. Reapply the protocol and IP rules each time.
        key = (hostname, port_number, family)
        values = rules.dns.get(key)
        if values is None:
            started = monotonic()
            try:
                values = _lookup(hostname, port_number, family, udp, stop)
            finally:
                rules.lookup_ms = (monotonic() - started) * 1000
            rules.dns[key] = values
        else:
            rules.reused = True
        candidates = [ipaddress.ip_address(value) for value in values]
    else:
        candidates = [literal] if cfg.ip_family in ("both", f"ipv{literal.version}") else []
    allowed = tuple(
        str(address)
        for address in candidates
        if cfg.ip_family in ("both", f"ipv{address.version}")
        and not any(address in net for net in excluded)
        and (by_name or any(address in net for net in included))
    )
    if allowed:
        return "", allowed
    return "IP назначения вне выбранных сетей или входит в исключения.", ()
