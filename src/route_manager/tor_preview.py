"""Explain a TOR routing draft locally. Never resolve a name or open a socket."""

import ipaddress
import re
from dataclasses import dataclass
from functools import cache
from pathlib import PureWindowsPath
from typing import Literal

from route_manager.tor_scope import TorScope, program_name, ru_networks, rule_groups
from route_manager.zapret_lists import domain_name

type Action = Literal["tor", "direct", "reject", "local", "dns"]
type Network = ipaddress.IPv4Network | ipaddress.IPv6Network
type Address = ipaddress.IPv4Address | ipaddress.IPv6Address

LABELS: dict[Action, str] = {
    "tor": "Через Tor",
    "direct": "Напрямую · виден ваш IP",
    "reject": "Заблокировано · Tor не передаёт UDP",
    "local": "Зависит от настройки SOCKS5 в программе",
    "dns": "DNS через Tor",
}


@dataclass(frozen=True, slots=True)
class Decision:
    """Describe the first match and additional overlapping rules for the current draft."""

    action: Action
    reasons: tuple[str, ...]
    missing: tuple[str, ...] = ()
    ru_network: bool = False

    def summary(self) -> str:
        """Show the result with the known limits of a local prediction."""
        result = LABELS[self.action]
        if self.missing:
            result += " · предварительно"
        return result


@cache
def _ru_ranges() -> tuple[Network, ...]:
    # Cache public networks only. The entered address and private rules stay transient.
    return tuple(ipaddress.ip_network(item) for item in ru_networks())


def _match(
    scope: TorScope, exe: str, host: str, address: Address | None
) -> tuple[list[str], list[str], bool]:
    ru_network = False
    found: list[str] = []
    missing: list[str] = []
    for origin, selectors in rule_groups(scope):
        key, values = next(iter(selectors.items()))
        if key == "process_path_regex":
            if any(re.search(expr, exe) for expr in values):
                found.append("Программа из вашего списка")
            elif not exe or ("\\" not in exe and any(v.startswith("(?i)^") for v in values)):
                missing.append("полный путь программы")
        elif key == "domain_suffix":
            if not host:
                missing.append("домен")
            else:
                suffix = next((s for s in values if host == s or host.endswith("." + s)), None)
                if suffix:
                    label = "Домены РФ" if origin == "ru_domains" else "Ваш домен"
                    found.append(f"{label} · {suffix}")
        elif key == "ip_cidr":
            if address is None:
                missing.append("IP сайта")
            else:
                networks = (
                    _ru_ranges()
                    if origin == "ru_ips"
                    else tuple(ipaddress.ip_network(v) for v in values)
                )
                network = next((net for net in networks if address in net), None)
                if network:
                    ru_network |= origin == "ru_ips"
                    label = "Сети РФ" if origin == "ru_ips" else "Ваша сеть"
                    found.append(f"{label} · {network}")
    # One positive selector is sufficient. Further selectors cannot reverse its action.
    return found, [] if found else list(dict.fromkeys(missing)), ru_network


def preview(
    scope: TorScope,
    *,
    program: str = "",
    domain: str = "",
    ip: str = "",
    protocol: str = "tcp",
    port: str = "443",
    probe: str = "",
    bypass: tuple[str, ...] = (),
) -> Decision:
    """Evaluate one hypothetical intercepted connection against the unsaved settings."""
    scope.validate()
    if (
        protocol not in ("tcp", "udp")
        or not re.fullmatch(r"[0-9]{1,5}", port)
        or not 1 <= int(port) <= 65535
    ):
        raise ValueError("Выберите TCP или UDP и укажите порт от 1 до 65535.")
    program, domain, ip = program.strip(), domain.strip(), ip.strip()
    if not any((program, domain, ip)):
        raise ValueError("Укажите программу, домен или IP для проверки.")
    exe = program_name(program) if program else ""
    if domain and (re.fullmatch(r"[0-9.]+", domain) or ":" in domain):
        raise ValueError("Введите IP в поле «IP сайта».")
    host = domain_name(domain) if domain else ""
    try:
        if "%" in ip:
            raise ValueError
        address = ipaddress.ip_address(ip) if ip else None
    except ValueError as exc:
        raise ValueError("Укажите один адрес IPv4 или IPv6 без маски.") from exc
    if scope.mode == "local":
        return Decision("local", ("Системный адаптер отключён. Правила списков не действуют.",))
    if int(port) == 53:
        return Decision("dns", ("Перехват порта 53 имеет приоритет над списками.",))
    if exe and any(PureWindowsPath(exe) == PureWindowsPath(path) for path in bypass):
        return Decision("direct", ("Служебный процесс Tor. Для транспорта нужен прямой выход.",))
    if (
        scope.mode in ("include", "exclude")
        and exe
        and exe == probe
        and protocol == "tcp"
        and int(port) == 443
        and host == "check.torproject.org"
    ):
        return Decision("tor", ("Контрольный HTTPS-запрос системного curl.",))
    matches, missing, ru_network = _match(scope, exe, host, address)
    selected = bool(matches) if scope.mode == "include" else not matches
    action: Action = "direct" if not selected else ("tor" if protocol == "tcp" else "reject")
    reasons = matches or (
        ["Всё устройство"] if scope.mode == "device" else ["Нет совпадения по указанным данным"]
    )
    return Decision(action, tuple(reasons), tuple(missing), ru_network)
