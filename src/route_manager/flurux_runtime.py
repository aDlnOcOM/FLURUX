"""User-initiated HTTPS selection and optional monitoring within a single Windows lease."""

import subprocess
import threading
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import replace
from time import monotonic

from route_manager.benchmark import Benchmark
from route_manager.config import Settings, ZapretConfig
from route_manager.diagnostics import http_sample
from route_manager.flurux_policy import METHODS, MODE
from route_manager.probe_scope import covered_address

type Report = Callable[[str], None]


def check_service(url: str, settings: Settings, stop: threading.Event) -> str:
    """Check a single HTTPS endpoint inside the active profile without following redirects."""
    if stop.is_set():
        raise InterruptedError("Проверка остановлена.")
    if settings.flow_profile != MODE:
        raise ValueError("Профиль Zapret-FLURUX не активен.")
    reason, address = covered_address(url, settings, pin=True)
    if reason:
        return "Проверка пропущена · " + reason
    if stop.is_set():
        raise InterruptedError("Проверка остановлена.")
    status, ms, _, detail = http_sample(
        url, None, stop, family=settings.ip_family, address=address, follow=False
    )
    if not status:
        return "Нет ответа HTTPS · " + detail
    timing = f" · первый байт за {ms:.0f} мс" if ms is not None else ""
    redirect = " · перенаправление" if 300 <= status < 400 else ""
    return f"HTTP {status}" + redirect + timing


def sample(url: str, address: str, family: str, stop: threading.Event) -> float | None:
    """Measure time to the first HTTPS byte without following redirects."""
    try:
        status, ms, _, _ = http_sample(
            url, None, stop, family=family, follow=False, address=address
        )
    except InterruptedError:
        raise
    except (OSError, subprocess.SubprocessError):
        return None
    return ms if 200 <= status < 400 else None


def choose(
    bench: Benchmark,
    cfg: ZapretConfig,
    url: str,
    address: str,
    stop: threading.Event,
    log: Report,
    previous: str = "",
) -> str:
    """Compare TLS actions on a single address, retaining an existing method on total failure."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    scores: dict[str, float] = {}
    for method, label in METHODS.items():
        if stop.is_set():
            raise InterruptedError("Подбор остановлен.")
        with bench.running(replace(cfg, strategy=p.code(method)), stop) as alive:
            ms = sample(url, address, cfg.ip_family, stop)
            alive()
            if ms is not None:
                scores[method] = ms
            log(label + (" · нет ответа HTTPS" if ms is None else f" · первый байт за {ms:.0f} мс"))
    if scores:
        return min(scores, key=scores.__getitem__)
    if previous:
        log("Нет успешных ответов. Возвращаем прежний метод.")
        return previous
    raise OSError(
        "Ни один метод не получил ответа HTTPS 2xx/3xx. Проверьте сайт или выберите метод вручную."
    )


def run_adaptive(
    cfg: ZapretConfig,
    stop: threading.Event,
    log: Report,
    changing: Callable[[], None],
    ready: Report,
) -> None:
    """Run the selected method and recheck alternatives only after two failed probes."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    host = p.check_target(cfg.domains, cfg.excluded, cfg.tcp_ports)
    url = "https://" + host + "/"
    settings = Settings(
        flow_profile=MODE,
        flurux_options=p.encode(),
        ip_family=cfg.ip_family,
        domains="\n".join(cfg.domains),
        exclude_domains="\n".join(cfg.excluded),
        exclude_ips="\n".join(cfg.excluded_ips),
    )

    def resolve() -> str:
        reason, address = covered_address(url, settings, pin=True)
        if reason:
            raise ValueError(reason)
        return address

    with ExitStack() as stack:
        bench = Benchmark(stack)
        method = p.method
        if method == "auto":
            address = resolve()
            changing()
            method = choose(bench, cfg, url, address, stop, log)
        while not stop.is_set():
            with bench.running(replace(cfg, strategy=p.code(method)), stop) as alive:
                ready(METHODS[method])
                failures = 0
                deadline = monotonic() + int(p.interval)
                while not stop.wait(0.25):
                    alive()
                    if not p.watch or monotonic() < deadline:
                        continue
                    try:
                        address = resolve()
                    except (ValueError, OSError) as exc:
                        log("Проверка пропущена · " + str(exc))
                        failures = 0
                    else:
                        ms = sample(url, address, cfg.ip_family, stop)
                        alive()
                        failures = failures + 1 if ms is None else 0
                        if failures:
                            log(f"Проверка HTTPS не прошла · {failures} из 2")
                        if failures >= 2:
                            changing()
                            break
                    deadline = monotonic() + int(p.interval)
            if not stop.is_set():
                method = choose(bench, cfg, url, address, stop, log, method)
