"""Compile the routing policy for the Windows Tor adapter, independent of other routes."""

import hashlib
import ipaddress
import json
import re
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from functools import cache
from pathlib import Path, PureWindowsPath

from route_manager.zapret_lists import domain_name

SCOPES = {
    "local": "Только SOCKS5 и окно Edge",
    "device": "Всё устройство",
    "include": "Только выбранные",
    "exclude": "Всё, кроме исключений",
}
# National and regional zones plus service domains outside those zones.
RU_DOMAINS = tuple(
    name.encode("idna").decode("ascii")
    for name in """
    ru рф su рус москва moscow татар tatar spb.ru
    yandex.com ya.cc yandex.net yandex.st yandex.cloud yandex-team.com
    yastatic.net yandexwebcache.net yandeximages.net yandexadexchange.net
    yandexvideo.net yandexmusic.net storage.yandexcloud.net yandexcloud.net
    vk.com vk.me vk.cc vk.team vk-cdn.net vkuser.net userapi.com vkontakte.com
    mycdn.me ok.me odnoklassniki.com mailru.com imgsmail.ru vkvideo.com
    rambler.com lenta.ru rt.com ria.ru tass.com gazeta.ru iz.ru smotrim.ru
    rutube.ru kinopoisk.ru ivi.ru okko.tv more.tv premier.one start.ru
    sberbank.com sberbank.ru sber.ru sberdevices.ru sbermarket.ru sbercloud.ru
    tinkoff.ru tbank.ru tcsbank.ru alfabank.ru vtb.ru mironline.ru nspk.ru
    gosuslugi.ru mos.ru government.ru nalog.gov.ru pfr.gov.ru gosweb.gosuslugi.ru
    ozon.ru ozon.com ozonusercontent.com ozonusercontent.ru wildberries.ru
    wildberries.com wbbasket.ru wb.ru avito.ru avito.com avito.st
    2gis.com 2gis.ru dgis.com cian.ru drom.ru auto.ru hh.ru headhunter.ru
    mts.ru beeline.ru megafon.ru t2.ru rt.ru rostelecom.ru domru.ru
    rzd.ru aeroflot.ru pochta.ru russianpost.ru cdek.ru
    kaspersky.com kaspersky-labs.com drweb.com 1c.ru 1c.com habr.com habrastorage.org
    """.split()
)
MAX_POLICY = 48000


@cache
def ru_networks() -> tuple[str, ...]:
    """Read the shipped snapshot. A missing or malformed list must stop activation."""
    source = Path(__file__).with_name("assets") / "tor-ru.txt"
    text = source.read_text(encoding="ascii")
    if (
        hashlib.sha256(text.encode("ascii")).hexdigest()
        != "af3ee18059f11bbf2649bd893a5608110af9958555100704a8f28d395f6c6a92"
    ):
        raise ValueError("Список сетей РФ изменён. Восстановите установку FLURUX.")
    rows = text.splitlines()
    nets = tuple(ipaddress.ip_network(row) for row in rows if row and not row.startswith("#"))
    if not 500 < len(nets) < 50000 or any(
        not n.is_global or n.is_multicast or n.prefixlen < (8 if n.version == 4 else 19)
        for n in nets
    ):
        raise ValueError("Повреждён список сетей РФ. Восстановите установку FLURUX.")
    return tuple(map(str, nets))


def program_name(value: str) -> str:
    """Validate a literal Windows executable name or its complete path."""
    path = PureWindowsPath(value)
    if (
        not 4 < len(value) <= 512
        or path.suffix.lower() != ".exe"
        or re.search(r'[\x00-\x1f<>"/|?*]', value)
        or ".." in path.parts
        or (":" in value or "\\" in value)
        and not re.fullmatch(r"[A-Za-z]:\\[^:]+", value)
    ):
        raise ValueError("Укажите имя программы.exe или полный путь Windows без маски.")
    return str(path)


def _target(item: str) -> str:
    try:
        if "%" not in item:
            net = ipaddress.ip_network(item)
            if net.prefixlen == 0:
                raise ValueError
            return str(net)
    except ValueError:
        pass
    if re.fullmatch("[0-9.]+", item):
        raise ValueError("Проверьте IP-адрес.")
    host = domain_name(item.removeprefix("*."))
    if re.fullmatch("[0-9.]+", host):
        raise ValueError("Проверьте IP-адрес.")
    return host


@dataclass(frozen=True, slots=True)
class Rule:
    """A normalized selector or an invalid draft token with its original position."""

    kind: str
    line: int
    column: int
    raw: str
    value: str

    @property
    def location(self) -> str:
        """Return an editor location without exposing the typed value."""
        field = "Программы" if self.kind == "program" else "Сайты и сети"
        return f"{field} · строка {self.line}, позиция {self.column}"

    @property
    def error(self) -> str:
        """Describe how to repair a malformed entry."""
        if self.kind == "program":
            return "Укажите имя файла .exe или полный путь Windows. Одна программа на строку."
        return "Укажите домен без URL и порта, IP или сеть CIDR. Проверьте границы сети и маску."


@dataclass(frozen=True, slots=True)
class Targets:
    """Store applications separately from normalized domains and IP networks."""

    programs: str = ""
    sites: str = ""

    def rules(self) -> Iterator[Rule]:
        """Parse the same tokens for the editor, rule checker and TUN compiler."""
        for number, line in enumerate(self.programs.splitlines(), 1):
            name = line.strip()
            if name:
                try:
                    value = program_name(name)
                except ValueError:
                    value = ""
                yield Rule("program", number, line.index(name) + 1, name, value)
        for number, line in enumerate(self.sites.splitlines(), 1):
            body = line.partition("#")[0]
            start = len(body) - len(body.lstrip("\ufeff")) if number == 1 else 0
            for match in re.compile(r"[^\s,;]+").finditer(body, start):
                item = match.group()
                try:
                    value = _target(item)
                except ValueError:
                    value = ""
                yield Rule(
                    "network" if "/" in value else "domain", number, match.start() + 1, item, value
                )

    def selectors(self) -> list[dict[str, list[str]]]:
        """Return independent matchers. A matching program OR destination selects the route."""
        fields: dict[str, list[str]] = {}
        for rule in self.rules():
            if not rule.value:
                raise ValueError(f"{rule.location}. {rule.error}")
            if rule.kind == "program":
                path = rule.value
                # sing-box compares literal paths case-sensitively, unlike Windows.
                # Quote all user text. Only the generated basename boundary can vary.
                start = "^" if "\\" in path else r"(?:^|\\)"
                literal = "".join(("\\" + c) if c in r"\.+*?()|[]{}^$" else c for c in path)
                fields.setdefault("process_path_regex", []).append("(?i)" + start + literal + "$")
            else:
                key = "ip_cidr" if rule.kind == "network" else "domain_suffix"
                fields.setdefault(key, []).append(rule.value)
        if len(fields.get("process_path_regex", [])) > 256:
            raise ValueError("Укажите не более 256 программ в одном списке.")
        return [{k: list(dict.fromkeys(v))} for k, v in fields.items()]


@dataclass(frozen=True, slots=True)
class TorScope:
    """Persist two independent lists. No past version opts into system routing."""

    mode: str = "local"
    include: Targets = field(default_factory=Targets)
    exclude: Targets = field(default_factory=Targets)
    ru_domains: bool = True
    ru_ips: bool = True

    def validate(self) -> None:
        """Reject invalid settings rather than silently switching to another scope."""
        if (
            self.mode not in SCOPES
            or type(self.ru_domains) is not bool
            or type(self.ru_ips) is not bool
            or any(
                not isinstance(x, str)
                for t in (self.include, self.exclude)
                for x in (t.programs, t.sites)
            )
        ):
            raise ValueError("Проверьте правила маршрутизации Tor.")
        if len(self.encode().encode()) > MAX_POLICY:
            raise ValueError("Сократите списки маршрутизации Tor до 48 КБ.")
        try:
            chosen = self.include.selectors()
        except ValueError as exc:
            raise ValueError(f"«{SCOPES['include']}». {exc}") from exc
        try:
            self.exclude.selectors()
        except ValueError as exc:
            raise ValueError(f"«{SCOPES['exclude']}». {exc}") from exc
        if self.mode == "include" and not chosen:
            raise ValueError("Добавьте хотя бы одну программу, сайт или IP-адрес.")

    @classmethod
    def read(cls, raw: str) -> "TorScope":
        """Decode a bounded settings value, also used by the privileged receiver."""
        if raw == "":
            return cls()
        try:
            if len(raw) > MAX_POLICY:
                raise ValueError
            obj = json.loads(raw)
            if not isinstance(obj, dict) or obj.keys() != cls.__dataclass_fields__.keys():
                raise ValueError
            for key in ("include", "exclude"):
                if (
                    not isinstance(obj[key], dict)
                    or obj[key].keys() != Targets.__dataclass_fields__.keys()
                ):
                    raise ValueError
            value = cls(
                **dict(obj, include=Targets(**obj["include"]), exclude=Targets(**obj["exclude"]))
            )
            value.validate()
            return value
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            raise ValueError("Проверьте параметры в разделе «Маршрутизация TOR».") from exc

    def encode(self) -> str:
        """Serialize settings for the existing encrypted store."""
        return json.dumps(asdict(self), ensure_ascii=False, separators=(",", ":"))

    def summary(self) -> str:
        """Describe the scope without listing personal sites or application paths."""
        if self.mode == "local":
            return "Tor работает в окне Edge и программах с SOCKS5."
        return SCOPES[self.mode] + " · TCP через Tor. На этом пути UDP и QUIC заблокированы."


def rule_groups(scope: TorScope) -> list[tuple[str, dict[str, list[str]]]]:
    """Return the ordered match groups used by both the adapter and the offline preview."""
    if scope.mode not in ("include", "exclude"):
        return []
    custom = scope.include if scope.mode == "include" else scope.exclude
    groups = [("custom", selector) for selector in custom.selectors()]
    if scope.mode == "exclude":
        if scope.ru_domains:
            groups.append(("ru_domains", {"domain_suffix": list(RU_DOMAINS)}))
        if scope.ru_ips:
            groups.append(("ru_ips", {"ip_cidr": list(ru_networks())}))
    return groups


def tun_config(
    scope: TorScope, port: int, bypass: list[str], *, probe: Path | None = None
) -> dict[str, object]:
    """Build the fixed Tor adapter from validated settings in the system helper."""
    scope.validate()
    if scope.mode == "local" or type(port) is not int or not 1024 <= port <= 65535 or not bypass:
        raise ValueError("Не задан системный маршрут Tor.")
    rules: list[dict[str, object]] = [
        {"port": 53, "action": "hijack-dns"},
        {"process_path": bypass, "action": "route", "outbound": "direct"},
    ]
    if scope.mode in ("include", "exclude"):
        rules.append({"action": "sniff", "sniffer": ["http", "tls", "quic"], "timeout": "300ms"})
        # Only the system probe to this exact HTTPS host is reserved in split mode.
        if probe:
            rules.append(
                {
                    "process_path": [str(probe)],
                    "domain": ["check.torproject.org"],
                    "network": "tcp",
                    "port": 443,
                    "action": "route",
                    "outbound": "tor",
                }
            )
        for _, match in rule_groups(scope):
            if scope.mode == "include":
                rules.append({**match, "network": "tcp", "action": "route", "outbound": "tor"})
                rules.append({**match, "action": "reject"})
            else:
                rules.append({**match, "action": "route", "outbound": "direct"})
    if scope.mode != "include":
        rules.append({"network": ["udp", "icmp"], "action": "reject"})
    return {
        "log": {"level": "info", "timestamp": False},
        "dns": {
            "servers": [
                {
                    "type": "https",
                    "tag": "secure",
                    "server": "1.1.1.1",
                    "tls": {"enabled": True, "server_name": "cloudflare-dns.com"},
                    "detour": "tor",
                }
            ],
            "final": "secure",
            "reverse_mapping": True,
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "input",
                "interface_name": "FLURUX-Tor",
                "address": ["172.28.255.1/30", "fdfe:dcba:9876::1/126"],
                "auto_route": True,
                "strict_route": True,
                "stack": "mixed",
            }
        ],
        "outbounds": [
            {
                "type": "socks",
                "tag": "tor",
                "server": "127.0.0.1",
                "server_port": port,
                "version": "5",
                "network": "tcp",
            },
            {"type": "direct", "tag": "direct"},
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": "secure",
            "rules": rules,
            "final": "direct" if scope.mode == "include" else "tor",
        },
    }
