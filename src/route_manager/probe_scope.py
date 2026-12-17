"""Select a test destination without silently probing excluded network addresses."""

import ipaddress
import socket
from dataclasses import replace
from urllib.parse import urlsplit

from route_manager import flurux_policy
from route_manager.config import Settings, parse_domains, port_list
from route_manager.zapret_lists import parse_ips


def covered_address(url: str, cfg: Settings, *, pin: bool = False) -> tuple[str, str]:
    """Choose one covered address and pin curl to it when IP filters are in use."""
    uri = urlsplit(url)
    if cfg.flow_profile == flurux_policy.MODE:
        p = flurux_policy.Policy.read(cfg.flurux_options)
        if not p.web:
            return "В профиле включена только голосовая связь.", ""
        cfg = replace(
            cfg,
            flow_profile="",
            tcp_ports=p.tcp,
            domains="\n".join((*p.builtin, cfg.domains if p.custom else "")),
            ips=cfg.ips if p.custom else "",
        )
    elif cfg.flow_profile:
        # An upstream profile has independent host, IP and protocol rules. Report end-to-end availability.
        return ("", "") if uri.scheme in ("https", "http") else ("Требуется HTTP(S).", "")
    port_number = uri.port or 443
    if uri.scheme != "https" or str(port_number) not in port_list(cfg.tcp_ports).split(","):
        return "HTTPS-порт цели отсутствует в фильтре.", ""
    hostname = (uri.hostname or "").rstrip(".").encode("idna").decode("ascii").lower()
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None

    def matches(raw: str) -> bool:
        return literal is None and any(
            hostname == entry or hostname.endswith("." + entry) for entry in parse_domains(raw)
        )

    if matches(cfg.exclude_domains):
        return "Домен входит в исключения.", ""
    by_name = matches(cfg.domains)
    included = tuple(ipaddress.ip_network(v) for v in parse_ips(cfg.ips))
    excluded = tuple(ipaddress.ip_network(v) for v in parse_ips(cfg.exclude_ips))
    if not included and not by_name:
        return "Адрес отсутствует в списках профиля.", ""
    if not included and not excluded and not pin:
        return "", ""
    family = {"both": socket.AF_UNSPEC, "ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}[
        cfg.ip_family
    ]
    if literal is None:
        infos = socket.getaddrinfo(hostname, port_number, family=family, type=socket.SOCK_STREAM)
        candidates = [ipaddress.ip_address(str(info[4][0])) for info in infos]
    else:
        candidates = [literal] if cfg.ip_family in ("both", f"ipv{literal.version}") else []
    for address in candidates:
        if any(address in net for net in excluded):
            continue
        if by_name or any(address in net for net in included):
            return "", str(address)
    return "IP назначения вне выбранных сетей или входит в исключения.", ""
