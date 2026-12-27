"""On-demand, profile-scoped service checks with no persisted network targets."""

import hmac
import socket
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field, replace
from secrets import token_bytes
from time import monotonic
from urllib.parse import urlsplit

from route_manager.config import Settings, validated_url
from route_manager.diagnostics import (
    DEFAULT_UDP,
    PAGE_TIMEOUT,
    HttpTrace,
    Targets,
    cancelled,
    http3_available,
    http_sample,
    site_types,
    stun,
    stun_samples,
)
from route_manager.flurux_policy import MODE, VOICE_PORTS, Policy
from route_manager.probe_scope import DNS_TIMEOUT, ProbeCache, covered_addresses, stun_addresses
from route_manager.task_checks import TaskChecks
from route_manager.windows import route_interface, route_network
from route_manager.zapret_lists import domain_name

SEGMENT_TYPES = ("audio/", "video/", "application/octet-stream", "application/mp4")
_SESSION_KEY = token_bytes(32)
FAMILIES = {"both": "Авто", "split": "Сравнить IPv4 и IPv6", "ipv4": "IPv4", "ipv6": "IPv6"}
CURL_ERRORS = {
    "curl 6": "DNS · имя не разрешено",
    "curl 7": "Соединение не установлено",
    "curl 18": "Неполная передача",
    "curl 28": "Истекло время ожидания",
    "curl 35": "Ошибка согласования TLS",
    "curl 56": "Ошибка при получении данных",
    "curl 60": "Сертификат не прошёл проверку",
    "curl 63": "Ответ превышает 1 МиБ",
    "curl 95": "Ошибка HTTP/3",
    "curl 96": "Ошибка соединения QUIC",
}


@dataclass(frozen=True, slots=True)
class Checks:
    """One manual run. Segment links are held in memory only for this request."""

    web: bool = True
    video: bool = False
    voice: bool = False
    quic: bool = False
    media: str = field(default="", repr=False)
    udp: str = DEFAULT_UDP
    family: str = "both"

    def validate(self, cfg: Settings) -> Policy:
        """Check all user inputs before starting any network activity."""
        if cfg.mode not in ("zapret", "both") or cfg.flow_profile != MODE:
            raise ValueError("Сначала запустите Zapret-FLURUX.")
        p = Policy.read(cfg.flurux_options)
        if not any((self.web, self.quic, self.video, self.voice)):
            raise ValueError("Выберите хотя бы одну проверку.")
        if (
            ((self.web or self.video or self.quic) and not p.web)
            or (self.voice and not p.voice)
            or (self.quic and not p.quic)
        ):
            raise ValueError("Эта проверка выключена в активном профиле.")
        if self.family not in FAMILIES or cfg.ip_family not in ("both", self.family):
            raise ValueError("Выберите семейство IP из активного профиля.")
        if (self.web or self.quic) and not _websites(p):
            raise ValueError("В профиле не задан сайт для проверки.")
        if self.voice:
            if not Targets.parse("example.org", "", self.udp).udp_host:
                raise ValueError("Укажите сервер STUN.")
        if self.video and self.media.strip():
            try:
                links = self.segments()
                if not 2 <= len(links) <= 6 or len(set(links)) != len(links):
                    raise ValueError
            except ValueError:
                raise ValueError(
                    "Укажите от 2 до 6 разных HTTPS-ссылок на сегменты через пробел."
                ) from None
        return p

    def segments(self) -> list[str]:
        """Normalize and bound explicit media URLs without retaining fragments."""
        result = []
        for value in self.media.split():
            url = validated_url(value)
            if not value.lower().startswith("https://") or "#" in value or len(value) > 8192:
                raise ValueError("Нужна прямая HTTPS-ссылка.")
            result.append(url)
        return result


@dataclass(frozen=True, slots=True)
class Measurement:
    """Keep numeric evidence and process-local equality keys, never addresses or URLs."""

    target: bytes = field(repr=False)
    network: bytes = field(repr=False)
    ms: float | None = None
    mbps: float | None = None
    loss: float | None = None
    jitter: float | None = None


def network_marker(network: bytes) -> bytes:
    """Compare network identities during this process without exporting them."""
    return hmac.digest(_SESSION_KEY, network, "sha256") if network else b""


def _route(address: str) -> tuple[int, bytes]:
    index = route_interface(address)
    return index, network_marker(route_network(index))


def _evidence(target: str, route: tuple[int, bytes]) -> Measurement:
    return Measurement(hmac.digest(_SESSION_KEY, target.encode(), "sha256"), route[1])


@dataclass(frozen=True, slots=True)
class Reading:
    """Evidence for a single service, without the URL, IP or credentials."""

    name: str
    family: str
    status: str
    value: str
    detail: str
    limited: bool = False
    measurement: Measurement | None = None
    voice_in_scope: bool | None = None
    route_changed: bool = False

    @property
    def comparable(self) -> bool:
        """Only a completed probe on a known target may participate in A/B comparisons."""
        return (
            self.measurement is not None
            and not self.limited
            and self.status in ("Успешно", "Частично", "Сбой")
        )


def _changed(name: str, family: str, limited: bool = False) -> Reading:
    return Reading(
        name,
        family,
        "Пропущено",
        "—",
        "Во время запроса изменилась сеть. Повторите проверку после подключения.",
        limited,
        route_changed=True,
    )


def _websites(p: Policy) -> dict[str, str]:
    targets: dict[str, str] = {}
    if p.youtube:
        targets["www.youtube.com"] = "YouTube"
    if p.discord:
        targets["discord.com"] = "Discord"
    if p.custom and p.target.strip():
        try:
            targets.setdefault(domain_name(p.target.strip()), "Свой сайт")
        except ValueError:
            if not targets:
                raise ValueError("Укажите домен для проверки в профиле Zapret-FLURUX.") from None
    return targets


def _protocol(address: str) -> str:
    return "IPv6" if ":" in address else "IPv4"


def _transport_failure(
    name: str,
    target: str,
    address: str,
    route: tuple[int, bytes],
    stop: threading.Event,
    error: ConnectionError | TimeoutError | subprocess.TimeoutExpired,
) -> Reading:
    """Retain failures after target selection, except across a route change or cancellation."""
    cancelled(stop)
    family = _protocol(address)
    if _route(address) != route:
        return _changed(name, family)
    reason = (
        "Соединение прервано или отклонено."
        if isinstance(error, ConnectionError)
        else "Истекло время ожидания ответа."
    )
    return Reading(name, family, "Сбой", "—", reason, measurement=_evidence(target, route))


def _page(
    name: str,
    url: str,
    cfg: Settings,
    stop: threading.Event,
    cache: ProbeCache,
    *,
    quic: bool = False,
    image: bool = False,
    media: bool = False,
) -> Reading:
    family = FAMILIES[cfg.ip_family]
    if quic and not http3_available():
        return Reading(name, family, "Не измерено", "—", "Системный curl без поддержки HTTP/3.")
    try:
        reason, addresses = covered_addresses(url, cfg, quic=quic, stop=stop, cache=cache)
    except (socket.gaierror, TimeoutError) as error:
        cancelled(stop)
        cause = (
            f"Истекло время поиска адреса · лимит {DNS_TIMEOUT} с."
            if isinstance(error, TimeoutError)
            else "Нет адреса для выбранной версии IP или ошибка DNS."
        )
        return Reading(name, family, "Не измерено", "DNS", f"{cache.lookup_summary()} · {cause}")
    if reason or not addresses:
        return Reading(name, family, "Пропущено", "—", reason or "Нет подходящего адреса.")
    types: tuple[str, ...] = SEGMENT_TYPES if media else ("image/",) if image else ()
    if not types:
        types = site_types(urlsplit(url).hostname)
    attempts: list[str] = []
    for index, address in enumerate(addresses[:2]):
        cancelled(stop)
        family = _protocol(address)
        route = _route(address)
        trace = HttpTrace()
        label = "Второй адрес" if index else "Первый адрес"
        prefix = f"{label} · {family} · лимит {PAGE_TIMEOUT} с"
        if not index and cache.lookup_summary():
            prefix += " · " + cache.lookup_summary()
        try:
            code, first, speed, protocol = http_sample(
                url,
                None,
                stop,
                address=address,
                family=cfg.ip_family,
                follow=False,
                quic=quic,
                video=media,
                content_types=types,
                require_body=True,
                timeout=PAGE_TIMEOUT,
                minimum_bytes=65536 if media else 0,
                trace=trace,
            )
        except (ConnectionError, TimeoutError, subprocess.TimeoutExpired) as exc:
            failure = _transport_failure(name, url, address, route, stop, exc)
            if failure.status == "Пропущено":
                return failure
            attempts.append(f"{prefix} · {failure.detail} Этап не определён.")
            return replace(failure, detail="\n".join(attempts))
        cancelled(stop)
        if _route(address) != route:
            return _changed(name, family, code == 429)
        stage = trace.timeout_stage(quic=quic) if protocol == "curl 28" else ""
        cause = "Тайм-аут · " + stage if stage else CURL_ERRORS.get(protocol, protocol)
        timeline = trace.timeline(quic=quic)
        line = " · ".join(part for part in (prefix, "" if code else cause, timeline) if part)
        attempts.append(line)
        if code or media or image or protocol not in ("curl 7", "curl 28", "curl 56", "curl 96"):
            break
    note = "\n".join(attempts)
    evidence = _evidence(url, route)
    if not code:
        return Reading(
            name,
            family,
            "Сбой",
            stage or "—",
            note,
            measurement=evidence,
        )
    if not 200 <= code < 300:
        hint = (
            "Перенаправление не открывалось."
            if 300 <= code < 400
            else "Проверьте срок действия ссылки."
            if media and code in (401, 403, 404, 410)
            else "Сервер ограничил число запросов."
            if code == 429
            else "Сервер отклонил запрос."
        )
        return Reading(
            name,
            family,
            "Сбой",
            f"HTTP {code}",
            f"{note} · {hint}",
            limited=code == 429,
            measurement=evidence,
        )
    if quic and protocol not in ("HTTP/3", "HTTP/3.0"):
        return Reading(
            name,
            family,
            "Сбой",
            "—",
            note + " · Согласование HTTP/3 не подтверждено.",
            measurement=evidence,
        )
    elapsed = f"{first:.0f} мс" if first is not None else "—"
    value = f"{speed:.1f} Мбит/с" if speed is not None else elapsed
    detail = f"{protocol} · код {code}."
    if trace.first_ms is None:
        detail += f" Первый байт {elapsed}."
    if media:
        detail += " Получено не менее 64 КиБ медиаданных."
    elif image:
        detail += " Получено изображение. Воспроизведение видео проверяется отдельно."
    return Reading(
        name,
        family,
        "Успешно",
        value,
        f"{note} · {detail}",
        measurement=replace(evidence, ms=first, mbps=speed),
    )


def voice_port(port: int) -> bool:
    """Tell whether STUN is inside the configured voice filter of the pinned engine."""
    for interval in VOICE_PORTS.split(","):
        lo, hi = interval.split("-")
        if int(lo) <= port <= int(hi):
            return True
    return False


def service_datagrams(
    cfg: Settings, server: str, stop: threading.Event
) -> tuple[float, ...] | None:
    """Collect one opt-in series on the selected, permitted STUN control only."""
    if cfg.mode not in ("zapret", "both") or cfg.flow_profile != MODE:
        return None
    target = Targets.parse("example.org", "", server)
    if not target.udp_host:
        return None
    reason, addresses = stun_addresses(target.udp_host, target.udp_port, cfg, stop, ProbeCache())
    if reason or not addresses:
        return None
    cancelled(stop)
    address = addresses[0]
    before = _route(address)
    samples = stun_samples(replace(target, udp_host=address), stop, family=cfg.ip_family)
    return samples if before == _route(address) else None


def _voice(options: Checks, cfg: Settings, stop: threading.Event, cache: ProbeCache) -> Reading:
    target = Targets.parse("example.org", "", options.udp)
    reason, addresses = stun_addresses(target.udp_host, target.udp_port, cfg, stop, cache)
    name = "Голос · STUN"
    if reason or not addresses:
        return Reading(
            name, FAMILIES[cfg.ip_family], "Пропущено", "—", reason or "Нет подходящего адреса."
        )
    cancelled(stop)
    route = _route(addresses[0])
    endpoint = f"stun://[{target.udp_host}]:{target.udp_port}"
    try:
        delay, jitter, loss = stun(
            replace(target, udp_host=addresses[0]), stop, family=cfg.ip_family
        )
    except (ConnectionError, TimeoutError) as exc:
        return replace(
            _transport_failure(name, endpoint, addresses[0], route, stop, exc),
            voice_in_scope=voice_port(target.udp_port),
        )
    cancelled(stop)
    if _route(addresses[0]) != route:
        return _changed(name, _protocol(addresses[0]))
    evidence = _evidence(endpoint, route)
    scope = (
        "Порт голосового правила."
        if voice_port(target.udp_port)
        else "Контроль UDP вне голосовых портов."
    )
    status = "Сбой" if delay is None else "Частично" if loss else "Успешно"
    value = f"{delay:.0f} мс" if delay is not None else "Нет ответа"
    spread = f"{jitter:.0f} мс" if jitter is not None else "нет данных"
    detail = f"{scope} Потери {loss:.0f}%, джиттер {spread}. Звонок проверяется в Discord."
    return Reading(
        name,
        _protocol(addresses[0]),
        status,
        value,
        detail,
        measurement=replace(evidence, ms=delay, jitter=jitter, loss=loss),
        voice_in_scope=voice_port(target.udp_port),
    )


def _measure(
    name: str,
    url: str,
    cfg: Settings,
    opts: Checks,
    stop: threading.Event,
    cache: ProbeCache,
    **flags: bool,
) -> Reading:
    cancelled(stop)
    try:
        return (
            _page(name, url, cfg, stop, cache, **flags) if url else _voice(opts, cfg, stop, cache)
        )
    except InterruptedError:
        raise
    except socket.gaierror:
        return Reading(
            name,
            FAMILIES[cfg.ip_family],
            "Не измерено",
            "DNS",
            "Нет адреса для выбранного IP или ошибка DNS.",
        )
    except TimeoutError:
        detail = "Истекло время ожидания DNS или сетевого запроса."
    except (OSError, ValueError, subprocess.SubprocessError):
        detail = "Проверьте адрес и доступность сети."
    return Reading(name, FAMILIES[cfg.ip_family], "Сбой", "—", detail)


def _tasks(policy: Policy, options: Checks) -> list[tuple[str, str | None, dict[str, bool]]]:
    tasks: list[tuple[str, str | None, dict[str, bool]]] = []
    hosts = _websites(policy) if options.web or options.quic else {}
    for host, name in hosts.items():
        url = f"https://{host}/"
        if options.web:
            tasks.append((f"Сайт · {name}", url, {}))
        if options.quic:
            tasks.append((f"HTTP/3 · {name}", url, {"quic": True}))
    if options.voice:
        tasks.append(("Голос · STUN", "", {}))
    if options.video and policy.youtube:
        tasks.append(("Видео · превью", TaskChecks().image, {"image": True}))
    if options.video:
        links = options.segments()
        for i, url in enumerate(links, 1):
            tasks.append((f"Видео · сегмент {i}/{len(links)}", url, {"media": True}))
        if not links:
            tasks.append(("Видео · сегменты", None, {}))
    return tasks


def _families(options: Checks) -> tuple[str, ...]:
    return ("ipv4", "ipv6") if options.family == "split" else (options.family,)


def check_labels(policy: Policy, options: Checks) -> tuple[str, ...]:
    """Describe upcoming result rows without resolving hosts or exposing private URLs."""
    tasks = _tasks(policy, options)
    return tuple(
        name if family == "both" else f"{name} · {FAMILIES[family]}"
        for family in _families(options)
        for name, _, _ in tasks
    )


def service_home(cfg: Settings, key: str, stop: threading.Event) -> Reading:
    """Probe one enabled built-in homepage without custom targets or a shared minute budget."""
    if (
        cfg.mode not in ("zapret", "both")
        or cfg.flow_profile != MODE
        or key not in ("youtube", "discord")
    ):
        raise ValueError("Проверьте активный профиль и сайт.")
    policy = Policy.read(cfg.flurux_options)
    name = "YouTube" if key == "youtube" else "Discord"
    if not (policy.youtube if key == "youtube" else policy.discord):
        return Reading(name, "—", "Пропущено", "—", "Сервис выключен в правилах.")
    url = "https://www.youtube.com/" if key == "youtube" else "https://discord.com/"
    return _measure(name, url, cfg, Checks(web=True), stop, ProbeCache())


def service_checks(cfg: Settings, options: Checks, stop: threading.Event) -> Iterator[Reading]:
    """Yield independent observations for this active profile without changing routes."""
    tasks = _tasks(options.validate(cfg), options)
    deadline = monotonic() + 60
    cache = ProbeCache()
    limited: set[str] = set()
    for family in _families(options):
        cancelled(stop)
        snapshot = replace(cfg, ip_family=family)
        for name, url, flags in tasks:
            cancelled(stop)
            if url is None:
                yield Reading(
                    name,
                    FAMILIES[family],
                    "Не измерено",
                    "—",
                    "Для проверки передачи видео укажите от 2 до 6 ссылок на сегменты.",
                )
                continue
            if monotonic() >= deadline:
                yield Reading(
                    name, FAMILIES[family], "Пропущено", "—", "Исчерпан минутный бюджет проверок."
                )
                continue
            host = urlsplit(url).hostname or ""
            if host in limited:
                yield Reading(
                    name,
                    FAMILIES[family],
                    "Пропущено",
                    "—",
                    "Сервер уже ответил HTTP 429. Повторите позже.",
                )
                continue
            result = _measure(name, url, snapshot, options, stop, cache, **flags)
            cancelled(stop)
            if result.limited:
                limited.add(host)
            yield result
