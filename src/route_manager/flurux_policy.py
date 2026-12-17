"""Windows-only Zapret-FLURUX profile and its bounded guard protocol."""

import ipaddress
import json
from dataclasses import asdict, dataclass, fields

from route_manager.zapret_lists import domain_name

MODE = "@flurux"
LABEL = "Zapret-FLURUX"
METHODS = {"split": "Разделение", "disorder": "Перестановка", "overlap": "Перекрытие"}
# Stable adaptive-v2 IDs. The first method applies to Discord and custom lists.
# The optional second method applies only to the built-in YouTube scope.
SELECTIONS = (
    "split",
    "disorder",
    "overlap",
    "split+disorder",
    "split+overlap",
    "disorder+split",
    "disorder+overlap",
    "overlap+split",
    "overlap+disorder",
)
CHOICES = {**METHODS, "auto": "Автоподбор по HTTPS"}
YOUTUBE = ("youtube.com", "youtu.be", "googlevideo.com", "ytimg.com", "ggpht.com")
DISCORD = ("discord.com", "discord.gg", "discordapp.net", "discordapp.com", "discord.media")
VOICE_PORTS = "19294-19344,50000-50100"
INTERVALS = ("30", "60", "120", "300")
WORKERS = {"auto": "Авто", "1": "По очереди", "2": "До 2 сайтов", "4": "До 4 сайтов"}
PRESETS = {
    "Экономный": ("split", "4", "2"),
    "Баланс": ("disorder", "10", "4"),
    "Совместимость": ("overlap", "20", "10"),
}


def method_label(selection: str) -> str:
    """Show both effective methods whenever the two site rules differ."""
    base, _, youtube = selection.partition("+")
    if not youtube:
        return METHODS[base]
    return f"YouTube · {METHODS[youtube]} / Discord · {METHODS[base]}"


def matches(host: str, domains: tuple[str, ...]) -> bool:
    """Match complete DNS labels including subdomains."""
    return any(host == d or host.endswith("." + d) for d in domains)


def compact(domains: tuple[str, ...], parents: tuple[str, ...] = ()) -> tuple[str, ...]:
    """Drop redundant subdomains for the active session only."""
    known = set(domains) | set(parents)

    def covered(host: str) -> bool:
        labels = host.split(".")
        return host in parents or any(".".join(labels[i:]) in known for i in range(1, len(labels)))

    return tuple(host for host in domains if not covered(host))


@dataclass(frozen=True, slots=True)
class Policy:
    """Select fixed Lua actions without passing executable text to the Windows service."""

    method: str = "disorder"
    youtube: bool = True
    discord: bool = True
    voice: bool = True
    custom: bool = False
    quic: bool = True
    tcp_limit: str = "10"
    udp_limit: str = "4"
    tcp: str = "443"
    udp: str = "443"
    watch: bool = False
    target: str = "www.youtube.com"
    interval: str = "60"
    include_services: bool = False
    workers: str = "auto"
    remember: bool = True
    youtube_method: str = ""

    @classmethod
    def read(cls, raw: str) -> "Policy":
        """Decode saved settings, rejecting unexpected values and fields."""
        try:
            values = json.loads(raw)
            if not isinstance(values, dict):
                raise TypeError
            obj = cls(**values)
            if any(type(getattr(obj, f.name)) is not f.type for f in fields(cls)):
                raise TypeError
            if (
                obj.method not in CHOICES
                or (obj.youtube_method and obj.youtube_method not in METHODS)
                or obj.interval not in INTERVALS
                or obj.workers not in WORKERS
            ):
                raise ValueError
            for limit, maximum in ((obj.tcp_limit, 20), (obj.udp_limit, 10)):
                if limit not in {str(i) for i in range(1, maximum + 1)}:
                    raise ValueError
            return obj
        except (ValueError, TypeError) as exc:
            raise ValueError("Проверьте метод, лимиты и интервал Zapret-FLURUX.") from exc

    def encode(self) -> str:
        """Serialize with fixed field order for protected settings."""
        return json.dumps(asdict(self), separators=(",", ":"))

    @property
    def web(self) -> bool:
        """Return whether any TLS scope is enabled."""
        return self.youtube or self.discord or self.custom

    @property
    def builtin(self) -> tuple[str, ...]:
        """List enabled built-in DNS suffixes."""
        return (YOUTUBE if self.youtube else ()) + (DISCORD if self.discord else ())

    def check_target(self, domains: tuple[str, ...], excluded: tuple[str, ...], tcp: str) -> str:
        """Accept only a hostname covered by one of the selected HTTPS rules."""
        host = domain_name(self.target.strip())
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError("Для проверки HTTPS укажите домен сайта вместо IP-адреса.")
        if (
            "443" not in tcp.split(",")
            or not matches(host, self.builtin + (domains if self.custom else ()))
            or matches(host, excluded)
        ):
            raise ValueError(
                "Для проверки нужен домен из включённых правил без исключения и TCP-порт 443."
            )
        return host

    def check_hosts(
        self, domains: tuple[str, ...], excluded: tuple[str, ...], tcp: str
    ) -> tuple[str, ...]:
        """Include the explicit target once, optionally adding enabled service homepages."""
        hosts = [self.check_target(domains, excluded, tcp)]
        if self.include_services:
            if self.youtube:
                hosts.append("www.youtube.com")
            if self.discord:
                hosts.append("discord.com")
        return tuple(dict.fromkeys(hosts))

    @property
    def initial_method(self) -> str:
        """Retain a manual override while a service is disabled or automatic selection is on."""
        if (
            self.method != "auto"
            and self.youtube
            and self.discord
            and self.youtube_method
            and self.youtube_method != self.method
        ):
            return f"{self.method}+{self.youtube_method}"
        return self.method

    def code(self, method: str | None = None) -> str:
        """Encode one fixed selection, five switches and two packet budgets."""
        selected = (
            ("split" if self.method == "auto" else self.initial_method)
            if method is None
            else method
        )
        if selected not in SELECTIONS or ("+" in selected and not (self.youtube and self.discord)):
            raise ValueError("Метод несовместим с выбранными сервисами.")
        bits = (self.youtube, self.discord, self.voice, self.custom, self.web and self.quic)
        flags = "".join(str(int(x)) for x in bits)
        return f"flx-{SELECTIONS.index(selected)}{flags}{int(self.tcp_limit):02d}{int(self.udp_limit):02d}"

    def selection_id(self, code: str) -> int:
        """Validate the entire code against this lease before sending a numeric ID."""
        if len(code) == 14 and code[4] in "012345678":
            index = int(code[4])
            if self.code(SELECTIONS[index]) == code:
                return index
        raise ValueError("Параметры метода не совпадают с профилем Zapret-FLURUX.")
