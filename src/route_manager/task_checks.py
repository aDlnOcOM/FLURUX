"""Independent, bounded checks for a workload profile and its direct-connection baseline."""

import ipaddress
import json
import socket
import threading
from collections.abc import Callable
from dataclasses import asdict, dataclass, fields
from queue import Empty, Queue
from statistics import median
from time import monotonic
from urllib.parse import urlsplit

from route_manager.config import validated_url
from route_manager.diagnostics import (
    DEFAULT_UDP,
    DEFAULT_VIDEO,
    Result,
    Targets,
    cancelled,
    http3_available,
    http_sample,
    stun,
)
from route_manager.task_policy import TASK_LABEL

CHECKS = {
    "web": "Страница HTTPS",
    "image": "Изображение",
    "media": "Медиасегменты",
    "speed": "Скорость файла",
    "h3": "HTTP/3",
    "udp": "UDP до STUN",
    "addresses": "Адреса DNS по отдельности",
    "control": "Контрольный сайт",
}
PRESET_CHECKS = {
    "Видео и превью YouTube": ("web image media control", "https://www.youtube.com"),
    "Голос Discord": ("web udp control", "https://discord.com"),
    "Изображения": ("image addresses control", "https://i.ytimg.com"),
    "Мои сайты": ("web h3 control", "https://example.org"),
}


@dataclass(frozen=True)
class TaskChecks:
    """User-selected measurements. Empty media input yields an explicit skipped row."""

    enabled: str = "web image media control"
    web: str = "https://www.youtube.com"
    image: str = "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
    media: str = ""
    speed: str = DEFAULT_VIDEO
    udp: str = DEFAULT_UDP
    control: str = "https://example.org"
    repeats: str = "1"
    scope: str = "saved"
    speed_drop: str = "20"

    @classmethod
    def load(cls, raw: str) -> "TaskChecks":
        """Decode saved options without interpreting them as commands."""
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Неверные параметры проверок.")
        return cls(
            **{f.name: data[f.name] for f in fields(cls) if isinstance(data.get(f.name), str)}
        )

    def encode(self) -> str:
        """Serialize options into the protected settings record."""
        return json.dumps(asdict(self), ensure_ascii=False)

    def validate(self) -> None:
        """Reject unavailable checks, ambiguous segments and excessive repetition."""
        if self.speed_drop not in ("10", "20", "30", "50"):
            raise ValueError("Выберите допустимое снижение скорости.")
        flags = self.enabled.split()
        if not flags or set(flags) - CHECKS.keys() or len(flags) != len(set(flags)):
            raise ValueError("Выберите хотя бы одну проверку из списка.")
        if self.repeats not in ("1", "2", "3") or self.scope not in ("saved", "probe"):
            raise ValueError("Проверьте число повторов и область теста.")
        for url in self.urls():
            validated_url(url)
        if "media" in flags and self.media.strip():
            urls = self.media.split()
            if not 2 <= len(urls) <= 6 or len(set(urls)) != len(urls):
                raise ValueError("Укажите от двух до шести разных URL медиасегментов.")
        if "udp" in flags and not Targets.parse("example.org", "", self.udp).udp_host:
            raise ValueError("Укажите STUN-сервер.")

    def urls(self) -> list[str]:
        """Return exactly the HTTP destinations selected for the current comparison."""
        keys = set(self.enabled.split())
        urls = [self.web] if keys & {"web", "addresses", "h3"} else []
        urls.extend(getattr(self, k) for k in ("image", "speed", "control") if k in keys)
        if "media" in keys:
            urls.extend(self.media.split())
        return urls


def _addresses(url: str, family: str, stop: threading.Event) -> list[str]:
    uri = urlsplit(validated_url(url))
    results: Queue[list[str] | OSError] = Queue()

    def resolve() -> None:
        try:
            af = {"both": socket.AF_UNSPEC, "ipv4": socket.AF_INET, "ipv6": socket.AF_INET6}[family]
            values = socket.getaddrinfo(uri.hostname, uri.port or 443, af, socket.SOCK_STREAM)
            results.put(list(dict.fromkeys(str(v[4][0]) for v in values)))
        except OSError as exc:
            results.put(exc)

    threading.Thread(target=resolve, daemon=True).start()
    deadline = monotonic() + 6
    while monotonic() < deadline:
        cancelled(stop)
        try:
            answer = results.get(timeout=0.12)
        except Empty:
            continue
        if isinstance(answer, OSError):
            raise answer
        # Include one address of each available family before further CDN nodes.
        first: dict[int, str] = {}
        for addr in answer:
            first.setdefault(ipaddress.ip_address(addr).version, addr)
        return list(dict.fromkeys([*first.values(), *answer]))[:4]
    raise TimeoutError("Истекло время ожидания DNS.")


def workload_results(
    name: str,
    opts: TaskChecks,
    family: str,
    stop: threading.Event,
    progress: Callable[[list[Result]], None] | None = None,
) -> list[Result]:
    """Measure the same targets on each side of the comparison, without account credentials."""
    opts.validate()
    rows: list[Result] = []
    for attempt in range(1, int(opts.repeats) + 1):
        for key in opts.enabled.split():
            cancelled(stop)
            row = Result(
                f"{name} · {CHECKS[key]}", via=name, detail=f"Попытка {attempt} из {opts.repeats}. "
            )
            rows.append(row)
            try:
                if key == "udp":
                    target = Targets.parse("example.org", "", opts.udp)
                    row.udp_ms, row.jitter, row.loss = stun(target, stop, family=family)
                    row.ping_ms, row.ping_kind = row.udp_ms, "UDP"
                    row.status = "Ответ STUN" if row.udp_ms is not None else "Нет ответа"
                    row.detail += f"{opts.udp}. Голосовой вызов проверяется в Discord."
                    continue
                if key == "h3" and not http3_available():
                    row.status = "Не измерено"
                    row.detail += "Системный curl без поддержки HTTP/3."
                    continue
                if key == "media" and not opts.media.strip():
                    row.status = "Нужны URL сегментов"
                    row.detail += "Укажите URL последовательных медиасегментов в настройках целей."
                    continue
                raw = opts.web if key in ("h3", "addresses") else getattr(opts, key)
                urls = (
                    [validated_url(s) for s in raw.split()]
                    if key == "media"
                    else [validated_url(raw)]
                )
                addresses = _addresses(urls[0], family, stop) if key == "addresses" else [""]
                passed = 0
                details = []
                longest = 0.0
                for url in urls:
                    for address in addresses:
                        cancelled(stop)
                        types = {
                            "media": (
                                "video/",
                                "audio/",
                                "application/octet-stream",
                                "application/mp4",
                            ),
                            "image": ("image/",),
                        }.get(key, ())
                        code, first, speed, protocol = http_sample(
                            url,
                            None,
                            stop,
                            family=family,
                            address=address,
                            follow=False,
                            video=key == "speed",
                            quic=key == "h3",
                            content_types=types,
                        )
                        ok = (
                            200 <= code < 300
                            and (key != "h3" or protocol.startswith("HTTP/3"))
                            and (key != "speed" or speed is not None)
                        )
                        passed += int(ok)
                        if row.ttfb_ms is None:
                            row.ttfb_ms = first
                        longest = max(longest, first or 0)
                        row.mbps = speed
                        details.append(
                            f"{address or urlsplit(url).hostname} {code or '—'} ({protocol})"
                        )
                        if key in ("web", "image", "control", "h3"):
                            row.http = code
                total = len(urls) * len(addresses)
                row.status = (
                    "Успешно"
                    if total and passed == total
                    else "Частично"
                    if passed
                    else "Нет результата"
                )
                row.detail += f"{passed}/{total}. " + ", ".join(details)
                if key == "media":
                    row.detail += (
                        f". Максимальное ожидание первого байта сегмента {longest:.0f} мс."
                    )
            except InterruptedError:
                raise
            except (OSError, ValueError) as exc:
                row.status = "Ошибка проверки"
                row.detail += str(exc)
            finally:
                if progress and not stop.is_set() and row.status != "В очереди":
                    progress(rows.copy())
    return rows


def comparison_summary(rows: list[Result], opts: TaskChecks) -> str:
    """Summarize matching probes from both legs and explicitly identify incomplete checks."""
    notes = []
    for key in opts.enabled.split():
        title = CHECKS[key]

        def select(route: str) -> list[Result]:
            return [r for r in rows if r.name == route + " · " + title]

        base, live = select("Прямое подключение"), select(TASK_LABEL)
        if not live or any(r.status in ("Не измерено", "Нужны URL сегментов") for r in live):
            notes.append(title + " — нет замера")
            continue

        def successes(items: list[Result]) -> int:
            return sum(r.status in ("Успешно", "Ответ STUN") for r in items)

        n = successes(live)
        summary = f"{n}/{len(live)}"
        if base:
            summary += f" (прямое {successes(base)}/{len(base)})"
        if key == "speed":
            speeds = [r.mbps for r in live if r.mbps is not None]
            before = [r.mbps for r in base if r.mbps is not None]
            if speeds and before and median(before) > 0:
                delta = 100 * (median(speeds) / median(before) - 1)
                summary += f" {delta:+.0f}%"
                if delta < -int(opts.speed_drop):
                    summary += " · снижение выше допуска"
        notes.append(f"{title} {summary}")
    return " · ".join(notes)
