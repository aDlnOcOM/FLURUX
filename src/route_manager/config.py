import base64
import json
import re
from dataclasses import asdict, dataclass, field, fields, replace
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit

from route_manager import FOLDER, flowseal, flowseal_install, flurux_policy, game_chat, offline
from route_manager.noise import Noise, https_path, stored
from route_manager.profiles import protect
from route_manager.security import program_files, verify_external
from route_manager.task_policy import DEFAULT_RULES, IPSETS, TASK_MODE, validate_rules
from route_manager.tor_access import TorAccessError, tor_file_access
from route_manager.tor_bundle import check_packaged_tor, packaged_tor, preferred_tor
from route_manager.tor_video import TorVideo
from route_manager.zapret_lists import (
    BASE_DOMAINS,
    BASE_EXCLUDED_DOMAINS,
    BASE_EXCLUDED_IPS,
    BASE_IPS,
    Lists,
    entries,
    parse_ips,
    validate_size,
)
from route_manager.zapret_lists import (
    domain_name as domain_name,
)
from route_manager.zapret_presets import FAMILIES, METHODS, QUIC_METHODS

MODES = {
    "zapret": "Только Zapret",
    "tor": "TOR",
    "both": "Zapret + Tor",
    "cascade": "WebTunnel через Zapret",
}
STRATEGIES = METHODS
TRANSPORTS = {
    "webtunnel": "WebTunnel",
    "obfs4": "obfs4",
    "snowflake": "Snowflake",
    "direct": "Прямое подключение",
}
TOR_CHECK = "https://check.torproject.org/api/ip"


@dataclass(frozen=True, slots=True)
class Settings:
    """User configuration stored beside the application."""

    mode: str = "tor"
    flow_profile: str = ""
    game_filter: str = "off"
    youtube_ws: str = "ws-disorder"
    auto_flow: str = "on"
    winws: str = ""
    strategy: str = "split"
    domains: str = ""
    exclude_domains: str = ""
    ips: str = ""
    exclude_ips: str = ""
    tcp_ports: str = "443"
    udp_ports: str = "443"
    ip_family: str = "both"
    tor: str = ""
    transport: str = "direct"
    webtunnel_bridges: str = ""
    obfs4_bridges: str = ""
    snowflake_bridges: str = ""
    socks_port: str = "19050"
    target: str = ""
    task_rules: str = DEFAULT_RULES
    task_checks: str = "{}"
    flow_ipset: str = "package"
    task_good: str = ""
    chat_text: str = ""
    chat_voice: str = ""
    chat_bypass: str = ""
    chat_channels: str = "voice"
    chat_tcp: str = "443"
    chat_udp: str = "50000-50100"
    chat_text_udp: str = ""
    chat_text_quic: str = ""
    chat_voice_tcp: str = ""
    chat_voice_quic: str = ""
    chat_discord: str = "off"
    chat_media: str = "youtube.com\ngooglevideo.com\nytimg.com"
    chat_media_tcp: str = "443"
    chat_media_udp: str = ""
    chat_media_quic: str = "443"

    exit_country: str = ""
    noise_profiles: str = "{}"
    flurux_options: str = "{}"
    dumb_mode: str = "on"
    simple_options: str = "{}"
    recovery_mode: str = "confirm"
    youtube_backup: str = "off"
    youtube_route: str = "tor"
    youtube_opening: str = "edge"
    youtube_pair: str = field(default="", repr=False)
    youtube_browser_exe: str = ""
    youtube_quality: str = "0"
    youtube_feedback: str = "on"
    tor_video: str = ""
    tor_scope: str = field(default="", repr=False)
    tor_recheck: str = "on"
    setup_history: str = "{}"
    motion: str = "system"
    desktop_layout: str = "{}"
    diagnostic_history: str = "on"

    def noise_key(self) -> str:
        """Identify the selected route, including the catalogue preset or Flowseal profile."""
        parts = [self.mode]
        if self.mode != "zapret":
            parts.append(self.transport)
        if self.mode != "tor":
            parts.extend(
                [self.flow_profile]
                if self.flow_profile
                else [self.strategy, self.ip_family, self.tcp_ports.strip(), self.udp_ports.strip()]
            )
        if self.mode != "tor" and self.flow_profile == TASK_MODE:
            parts.append(self.task_rules)
        if self.mode != "tor" and self.flow_profile == flurux_policy.MODE:
            policy = flurux_policy.Policy.read(self.flurux_options)
            parts.extend((policy.method, policy.code(), self.ip_family))
        return json.dumps(parts, separators=(",", ":"))

    def noise(self) -> Noise:
        """Read and validate only the selected route's overrides."""
        value = Noise.read(stored(self.noise_profiles).get(self.noise_key(), {}))
        value.validate(https_path(self.mode), tor=self.mode != "zapret", zapret=self.has_fake())
        return value

    def has_fake(self) -> bool:
        """Identify strategies that can contain native Fake actions."""
        if self.mode != "tor" and self.flow_profile == flurux_policy.MODE:
            policy = flurux_policy.Policy.read(self.flurux_options)
            return policy.voice or (policy.web and policy.quic)
        return self.mode != "tor" and (bool(self.flow_profile) or self.strategy in QUIC_METHODS)

    def chat_policy(self, *, draft: bool = False) -> game_chat.ChatPolicy:
        """Compile the game-chat settings including global IP exclusions."""
        return game_chat.ChatPolicy.parse(
            self.chat_text,
            self.chat_voice,
            self.chat_bypass,
            self.exclude_ips,
            self.chat_tcp,
            self.chat_udp,
            self.chat_channels,
            media=self.chat_media,
            discord=self.chat_discord,
            extra={key: getattr(self, key) for key in game_chat.EXTRA_PORT_FIELDS},
            draft=draft,
        )


@dataclass(frozen=True, slots=True)
class TorConfig:
    """Validated Tor executable, transport and local endpoint."""

    exe: Path
    plugin: Path | None
    transport: str
    bridges: tuple[str, ...]
    port: int
    noise: Noise = Noise()
    video: TorVideo = TorVideo()


@dataclass(frozen=True, slots=True)
class ZapretConfig:
    """Validated executable, packet strategy and DNS suffixes."""

    exe: Path
    strategy: str
    domains: tuple[str, ...]

    excluded: tuple[str, ...] = ()
    tcp_ports: str = "443"
    udp_ports: str = "443"
    ip_family: str = "both"

    ips: tuple[str, ...] = ()
    excluded_ips: tuple[str, ...] = ()

    ipset: str = "package"
    chat: game_chat.ChatPolicy | None = None
    repeats: int = 0
    adaptive: flurux_policy.Policy | None = None

    @property
    def lists(self) -> Lists:
        """Return domain and IP inclusions and exclusions in wire order."""
        if self.chat is not None:
            return self.chat.lists
        return self.domains, self.excluded, self.ips, self.excluded_ips


def load_settings(path: Path) -> Settings:
    """Read saved strings and fill missing fields from defaults."""
    if not path.exists():
        return Settings(
            tor=preferred_tor(path.parent, ""),
            auto_flow="off" if offline.enabled() else "on",
            flow_profile="general",
            domains="\n".join(BASE_DOMAINS),
            exclude_domains="\n".join(BASE_EXCLUDED_DOMAINS),
            ips="\n".join(BASE_IPS),
            exclude_ips="\n".join(BASE_EXCLUDED_IPS),
        )
    settings, encrypted = read_settings_file(path)
    settings = replace(settings, tor=preferred_tor(path.parent, settings.tor))
    if not encrypted:
        save_settings(path, settings)
    return settings


def read_settings_file(path: Path) -> tuple[Settings, bool]:
    """Validate an existing profile without migrating or writing to its source."""
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise ValueError("Файл настроек должен содержать объект JSON.")
    encrypted = "protected" in data
    if encrypted:
        if not isinstance(data["protected"], str) or data.get("version", 2) != 2:
            raise ValueError("Не удалось определить формат защищённых настроек.")
        data = json.loads(protect(base64.b64decode(data["protected"], validate=True), decrypt=True))
        if not isinstance(data, dict):
            raise ValueError("Повреждён защищённый файл настроек.")
    allowed = {field.name for field in fields(Settings)}
    if not allowed.intersection(data) or any(
        not isinstance(data[name], str) for name in allowed.intersection(data)
    ):
        raise ValueError("Файл не содержит читаемых настроек FLURUX.")
    settings = Settings(
        **{key: value for key, value in data.items() if key in allowed and isinstance(value, str)}
    )
    return settings, encrypted


def save_settings(path: Path, settings: Settings) -> None:
    """Replace the settings file atomically."""
    path.parent.mkdir(parents=True, exist_ok=True)
    blob = protect(json.dumps(asdict(settings), ensure_ascii=False).encode())
    temporary = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, delete=False
        ) as handle:
            temporary = Path(handle.name)
            json.dump({"version": 2, "protected": base64.b64encode(blob).decode()}, handle)
        temporary.replace(path)
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)


def parse_domains(raw: str) -> tuple[str, ...]:
    """Accept domains separated by spaces, commas or newlines."""
    return tuple(dict.fromkeys(domain_name(token) for token in entries(raw)))


def parse_bridge_lines(raw: str, transport: str) -> tuple[str, ...]:
    """Accept complete bridge lines for the selected transport."""
    bridges: list[str] = []
    for number, raw_line in enumerate(raw.splitlines(), 1):
        parts = raw_line.split()
        if not parts:
            continue
        if parts[0].lower() == "bridge":
            parts = parts[1:]
        if (
            len(parts) < 3
            or parts[0] != transport
            or any(
                ord(char) < 33 or ord(char) > 126 or char in '#"\\'
                for part in parts
                for char in part
            )
        ):
            raise ValueError(f"Строка моста {number} не соответствует транспорту {transport}.")
        bridges.append(" ".join(parts))
    return tuple(dict.fromkeys(bridges))


def bundled_snowflake(exe: Path) -> tuple[str, ...]:
    """Read Snowflake bridge lines shipped with the selected Expert Bundle."""
    for folder in (exe.parent / "pluggable_transports", exe.parent.parent / "data", exe.parent):
        path = folder / "pt_config.json"
        if path.is_file():
            entries = json.loads(path.read_text(encoding="utf-8"))["bridges"]["snowflake"]
            if isinstance(entries, list) and all(isinstance(entry, str) for entry in entries):
                return parse_bridge_lines("\n".join(entries), "snowflake")
    return ()


def executable(value: str, name: str) -> Path:
    """Resolve a selected binary and reject missing or incorrect files."""
    exe = Path(value).expanduser().resolve()
    if exe.name.lower() != name or not exe.is_file():
        if name == "tor.exe":
            raise ValueError(
                "Не найден tor.exe. В настройках Tor выберите «Восстановить» или укажите файл."
            )
        raise ValueError(f"В настройках выберите файл {name} из официальной сборки.")
    return exe


def socks_port(value: str) -> int:
    """Validate a Tor listener port before downloading or starting an engine."""
    if (
        not value.isascii()
        or not value.isdecimal()
        or len(value) > 5
        or not 1024 <= int(value) <= 65535
    ):
        raise ValueError("Порт SOCKS5 должен быть целым числом от 1024 до 65535.")
    return int(value)


def prepare_tor(settings: Settings) -> TorConfig:
    """Validate Tor settings before a session starts."""
    packaged = Path(settings.tor) == packaged_tor()
    if packaged:
        check_packaged_tor()
    with tor_file_access("tor_packaged" if packaged else "tor_files"):
        exe = executable(settings.tor, "tor.exe")
        verify_external(exe, "tor")
    transport = settings.transport
    if transport not in TRANSPORTS:
        raise ValueError("Выберите транспорт Tor.")
    port = socks_port(settings.socks_port)
    video = TorVideo.read(settings.tor_video)
    if transport == "direct":
        return TorConfig(exe, None, transport, (), port, settings.noise(), video)
    bridge_sets = {
        "webtunnel": settings.webtunnel_bridges,
        "obfs4": settings.obfs4_bridges,
        "snowflake": settings.snowflake_bridges,
    }
    bridges = parse_bridge_lines(bridge_sets[transport], transport)
    if not bridges and transport == "snowflake":
        try:
            with tor_file_access("tor_bridges"):
                bridges = bundled_snowflake(exe)
        except TorAccessError:
            raise
        except (KeyError, OSError, TypeError, ValueError):
            bridges = ()
    if not bridges:
        raise ValueError(f"Вставьте хотя бы одну полную строку моста {transport}.")
    names = (
        ("lyrebird.exe", "snowflake-client.exe") if transport == "snowflake" else ("lyrebird.exe",)
    )
    folders = (
        exe.parent / "pluggable_transports",
        exe.parent.parent / "pluggable_transports",
        exe.parent,
    )
    with tor_file_access("tor_transport"):
        plugin = next(
            (folder / name for name in names for folder in folders if (folder / name).is_file()),
            None,
        )
        if plugin is None:
            raise ValueError(
                "Распакуйте Tor Expert Bundle целиком. Для моста нужен транспорт из сборки."
            )
        verify_external(plugin, plugin.stem)
    return TorConfig(exe, plugin, transport, bridges, port, settings.noise(), video)


def webtunnel_domains(config: TorConfig) -> tuple[str, ...]:
    """Find the actual TLS names used by configured WebTunnel bridges."""
    if config.transport != "webtunnel":
        raise ValueError("Каскад требует выбрать транспорт WebTunnel.")
    domains: list[str] = []
    for line in config.bridges:
        options = dict(token.split("=", 1) for token in line.split()[2:] if "=" in token)
        target = urlsplit(options.get("url", ""))
        if target.scheme != "https" or not target.hostname:
            raise ValueError("В каждой строке WebTunnel для каскада нужен параметр url=https://…")
        port = urlsplit(f"//{options['addr']}").port if "addr" in options else target.port or 443
        if port != 443:
            raise ValueError("Каскад zapret2 поддерживает мосты WebTunnel на порту 443.")
        domains.append(domain_name(options.get("servername") or target.hostname))
    return tuple(dict.fromkeys(domains))


def port_list(value: str) -> str:
    """Validate and normalize up to sixteen destination ports."""
    items = re.split(r"[\s,;]+", value.strip())
    if not all(
        p.isascii() and p.isdecimal() and len(p) <= 5 and 1 <= int(p) <= 65535 for p in items
    ):
        raise ValueError("Введите порты от 1 до 65535 через запятую.")
    ports = list(dict.fromkeys(str(int(p)) for p in items))
    if len(ports) > 16:
        raise ValueError("Можно задать до 16 портов для каждого протокола.")
    return ",".join(ports)


def zapret_options(
    settings: Settings, bridges: tuple[str, ...] = (), *, require_domains: bool = True
) -> tuple[tuple[str, ...], tuple[str, ...], str, str]:
    """Validate scope, exclusions and ports before starting the worker."""
    if settings.flow_profile == game_chat.MODE:
        if bridges:
            raise ValueError("Для моста WebTunnel выберите профиль с обработкой доменов.")
        chat = settings.chat_policy(draft=not require_domains)
        return (), (), chat.tcp or "off", chat.udp or "off"
    if settings.ip_family not in FAMILIES:
        raise ValueError("Выберите IPv4, IPv6 или оба семейства.")
    if settings.strategy not in STRATEGIES:
        raise ValueError("Выберите стратегию zapret2.")
    policy = (
        flurux_policy.Policy.read(settings.flurux_options)
        if settings.flow_profile == flurux_policy.MODE
        else None
    )
    custom = policy is None or policy.custom
    domains = tuple(dict.fromkeys((*parse_domains(settings.domains), *bridges))) if custom else ()
    excluded = parse_domains(settings.exclude_domains)
    ips = parse_ips(settings.ips) if custom else ()
    validate_size((domains, excluded, ips, parse_ips(settings.exclude_ips)))
    if policy:
        tcp = port_list(policy.tcp) if policy.web else "off"
        udp = port_list(policy.udp) if policy.web and policy.quic else "off"
        if not policy.web and not policy.voice:
            raise ValueError("Включите хотя бы одно правило Zapret-FLURUX.")
        if bridges and (
            not custom
            or "443" not in tcp.split(",")
            or any(flurux_policy.matches(b, excluded) for b in bridges)
        ):
            raise ValueError("Для WebTunnel включите «Мои списки», TCP 443 и проверьте исключения.")
        if require_domains and custom and not (domains or ips):
            raise ValueError("Заполните «Мои списки» или отключите это правило.")
        if policy.watch or policy.method == "auto":
            policy.check_target(domains, excluded, tcp)
        return (
            flurux_policy.compact(domains, policy.builtin),
            flurux_policy.compact(excluded),
            tcp,
            udp,
        )
    tasks = settings.flow_profile == TASK_MODE
    if settings.flow_ipset not in IPSETS:
        raise ValueError("Выберите область IPSet из списка.")
    if tasks:
        rules = validate_rules(settings.task_rules)
        if require_domains and rules[:3] == "000" and (rules[3] == "0" or not (domains or ips)):
            raise ValueError("Включите метод хотя бы для одной задачи с адресами.")
        if bridges and rules[3] == "0":
            raise ValueError("Для мостов включите метод в строке «Мои домены и IP».")
    if (
        settings.flow_profile
        and not tasks
        and (
            not re.fullmatch("[a-z0-9-]{1,48}", settings.flow_profile)
            or settings.game_filter not in flowseal.GAME
            or settings.youtube_ws not in flowseal.YOUTUBE
        )
    ):
        raise ValueError("Выберите профиль Flowseal и режимы из списка.")
    if not domains and not ips and require_domains and not settings.flow_profile:
        raise ValueError("Добавьте хотя бы один сайт, IP или сеть CIDR.")
    excluded_set = set(excluded)

    def skipped(name: str) -> bool:
        labels = name.split(".")
        return any(".".join(labels[i:]) in excluded_set for i in range(len(labels)))

    tcp = "443" if settings.flow_profile and not tasks else port_list(settings.tcp_ports)
    udp = (
        port_list(settings.udp_ports)
        if tasks or (not settings.flow_profile and settings.strategy in QUIC_METHODS)
        else "443"
    )
    if bridges and ("443" not in tcp.split(",") or any(skipped(b) for b in bridges)):
        raise ValueError(
            "Для WebTunnel включите TCP-порт 443 и уберите домены мостов из исключений."
        )
    if not settings.flow_profile and domains and not ips and all(skipped(d) for d in domains):
        raise ValueError("Исключения охватывают все выбранные сайты.")
    return domains, excluded, tcp, udp


def prepare_zapret(settings: Settings, bridge_domains: tuple[str, ...] = ()) -> ZapretConfig:
    """Validate the selected winws2 bundle and the list of destinations."""
    security = program_files() / FOLDER / "Security"
    if settings.flow_profile == game_chat.MODE:
        if bridge_domains:
            raise ValueError("Для моста WebTunnel выберите профиль с обработкой доменов.")
        policy = settings.chat_policy()
        if policy.fully_excluded():
            raise ValueError(
                "Все адреса чата исключены. Откройте «Охват сетей» и проверьте списки «Напрямую» и общие исключения IP."
            )
        root = flowseal_install.require_pinned_base(security)
        return ZapretConfig(
            root / "bin" / "winws2.exe",
            "chat200",
            (),
            tcp_ports=policy.tcp or "off",
            udp_ports=policy.udp or "off",
            chat=policy,
            repeats=settings.noise().repeats,
        )
    domains, excluded, tcp, udp = zapret_options(settings, bridge_domains)
    if settings.flow_profile == flurux_policy.MODE:
        adaptive = flurux_policy.Policy.read(settings.flurux_options)
        root = flowseal_install.require_pinned_base(security)
        return ZapretConfig(
            root / "bin" / "winws2.exe",
            adaptive.code(),
            domains,
            excluded,
            tcp,
            udp,
            settings.ip_family,
            parse_ips(settings.ips) if adaptive.custom else (),
            parse_ips(settings.exclude_ips),
            repeats=settings.noise().repeats,
            adaptive=adaptive,
        )
    if settings.flow_profile == TASK_MODE:
        root = flowseal_install.require_pinned_base(security)
        return ZapretConfig(
            root / "bin" / "winws2.exe",
            "tasks-" + settings.task_rules,
            domains,
            excluded,
            tcp,
            udp,
            settings.ip_family,
            parse_ips(settings.ips),
            parse_ips(settings.exclude_ips),
            repeats=settings.noise().repeats,
        )
    package = flowseal_install.active(security)
    modern = package.is_dir()
    exe = package / "bin" / "winws2.exe" if modern else security / "engine" / "winws2.exe"
    if not exe.is_file() or (settings.flow_profile and not modern):
        raise ValueError("Откройте «Zapret → Управление» и установите пакет Flowseal.")
    if settings.flow_profile:
        if not (package / "profiles" / (settings.flow_profile + ".txt")).is_file():
            raise ValueError("Профиль отсутствует в установленном выпуске. Выберите другой.")
        return ZapretConfig(
            exe,
            "fs-" + settings.flow_profile,
            domains,
            excluded,
            settings.game_filter,
            settings.youtube_ws,
            settings.ip_family,
            parse_ips(settings.ips),
            parse_ips(settings.exclude_ips),
            settings.flow_ipset,
            repeats=settings.noise().repeats,
        )
    required = [
        "lua/zapret-lib.lua",
        "lua/zapret-antidpi.lua",
        "WinDivert.dll",
        "WinDivert64.sys",
        "cygwin1.dll",
    ]
    if settings.strategy in QUIC_METHODS:
        required.append("files/quic_initial_www_google_com.bin")
    if modern:
        required = [
            ("../" + item if item.startswith("lua/") else item.removeprefix("files/"))
            for item in required
        ]
    missing = [item for item in required if not (exe.parent / item).is_file()]
    if missing:
        raise ValueError("Распакуйте сборку zapret целиком. Не найдены: " + ", ".join(missing))
    return ZapretConfig(
        exe,
        settings.strategy,
        domains,
        excluded,
        tcp,
        udp,
        settings.ip_family,
        parse_ips(settings.ips),
        parse_ips(settings.exclude_ips),
        repeats=settings.noise().repeats,
    )


def validated_url(raw: str) -> str:
    """Accept an HTTP(S) test URL, adding HTTPS to bare domains."""
    value = raw.strip()
    if not value or any(char.isspace() or ord(char) < 32 or char == "\\" for char in value):
        raise ValueError("Укажите адрес сайта для проверки.")
    candidate = value if "://" in value else f"https://{value}"
    result = urlsplit(candidate)
    if result.scheme not in ("http", "https") or not result.hostname or result.username is not None:
        raise ValueError("Укажите URL http:// или https:// без учётных данных.")
    if result.port == 0:
        raise ValueError("Порт сайта должен быть больше нуля.")
    return candidate


def zapret_args(config: ZapretConfig, hostlist: Path) -> list[str]:
    """Build winws2 arguments using the official Lua strategies."""
    hosts = f"--hostlist={hostlist}"
    exceptions = (
        ["--hostlist-exclude-domains=" + ",".join(config.excluded)] if config.excluded else []
    )
    method = "multidisorder" if config.strategy in ("disorder", "disorder_quic") else "multisplit"
    args = [
        str(config.exe),
        *([] if config.ip_family == "both" else ["--wf-l3=" + config.ip_family]),
        f"--wf-tcp-out={config.tcp_ports}",
        "--lua-init=@lua/zapret-lib.lua",
        "--lua-init=@lua/zapret-antidpi.lua",
    ]
    if config.strategy in QUIC_METHODS:
        args.extend(
            (
                f"--wf-udp-out={config.udp_ports}",
                "--blob=quic:@files/quic_initial_www_google_com.bin",
            )
        )
    scopes = ([hosts] if config.domains else []) + (
        ["--ipset-ip=" + ",".join(config.ips)] if config.ips else []
    )
    if not scopes:
        raise ValueError("Пустая область действия zapret2.")
    if config.excluded_ips:
        exceptions.append("--ipset-exclude-ip=" + ",".join(config.excluded_ips))
    for i, scope in enumerate(scopes):
        if i:
            args.append("--new")
        args.extend(
            (
                f"--filter-tcp={config.tcp_ports}",
                "--filter-l7=tls",
                scope,
                *exceptions,
                "--out-range=-d10",
                "--payload=tls_client_hello",
                f"--lua-desync={method}:pos=1,midsld",
            )
        )
        if config.strategy in QUIC_METHODS:
            args.extend(
                (
                    "--new",
                    f"--filter-udp={config.udp_ports}",
                    "--filter-l7=quic",
                    scope,
                    *exceptions,
                    "--out-range=-d10",
                    "--payload=quic_initial",
                    f"--lua-desync=fake:blob=quic:repeats={config.repeats or 6}",
                )
            )
    return args


def torrc(config: TorConfig) -> str:
    """Generate a Tor client configuration with a loopback-only SOCKS port."""
    directives = [
        f"SocksPort 127.0.0.1:{config.port}",
        "ClientOnly 1",
        "SafeLogging 1",
        "Log notice stdout",
        "AvoidDiskWrites 1",
        *config.video.directives(),
        *config.noise.tor_lines(),
    ]
    if config.plugin:
        directives.extend(
            (
                "UseBridges 1",
                f"ClientTransportPlugin {config.transport} exec ./{config.plugin.name}",
            )
        )
        directives.extend(f"Bridge {line}" for line in config.bridges)
    return "\n".join(directives) + "\n"
