"""User-initiated HTTPS selection and optional monitoring within a single Windows lease."""

import subprocess
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from time import monotonic

from route_manager.benchmark import Benchmark
from route_manager.config import Settings, ZapretConfig
from route_manager.diagnostics import cancelled, http_sample
from route_manager.flurux_policy import METHODS, MODE
from route_manager.flurux_selection import Reply, Trial, site_name, worker_limit
from route_manager.probe_scope import covered_address
from route_manager.windows import route_interface

type Report = Callable[[str], None]
type Outcome = Callable[[str, bool], None]
PROBE_SECONDS = 4
SEARCH_SECONDS = 36


def check_service(url: str, settings: Settings, stop: threading.Event) -> str:
    """Check a single HTTPS endpoint inside the active profile without following redirects."""
    if stop.is_set():
        raise InterruptedError("Проверка остановлена.")
    if settings.flow_profile != MODE:
        raise ValueError("Профиль Zapret-FLURUX не активен.")
    reason, address = covered_address(url, settings, pin=True, stop=stop)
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


def sample(host: str, address: str, family: str, stop: threading.Event) -> Reply:
    """Check one pinned HTTPS page with a short timeout and no redirect traversal."""
    cancelled(stop)
    try:
        code, ms, _, detail = http_sample(
            f"https://{host}/",
            None,
            stop,
            family=family,
            follow=False,
            address=address,
            timeout=PROBE_SECONDS,
            require_body=True,
        )
    except InterruptedError:
        raise
    except (OSError, subprocess.SubprocessError):
        return Reply(0, None)
    return Reply(code, ms, detail)


class RouteChanged(OSError):
    """The current round no longer uses the original Windows interfaces."""


@dataclass(slots=True)
class Sites:
    """Keep the same allowed addresses and rate limits for an entire comparison."""

    addresses: dict[str, str]
    family: str
    workers: int
    unavailable: dict[str, str]
    interfaces: dict[str, int] = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self.interfaces = {host: route_interface(ip) for host, ip in self.addresses.items()}

    def _check_routes(self) -> None:
        if any(route_interface(ip) != self.interfaces[host] for host, ip in self.addresses.items()):
            raise RouteChanged(
                "Сетевой интерфейс изменился. Замеры сброшены. Повторите подключение."
            )

    def measure(self, stop: threading.Event) -> dict[str, Reply]:
        """Join every probe before the engine can change, including during cancellation."""
        cancelled(stop)
        self._check_routes()
        targets = [host for host in self.addresses if host not in self.unavailable]

        def run(host: str) -> Reply:
            cancelled(stop)
            return sample(host, self.addresses[host], self.family, stop)

        if len(targets) > 1 and self.workers > 1:
            with ThreadPoolExecutor(max_workers=self.workers, thread_name_prefix="https") as pool:
                results = dict(zip(targets, pool.map(run, targets), strict=True))
        else:
            results = {host: run(host) for host in targets}
        cancelled(stop)
        self._check_routes()
        for host, reason in self.unavailable.items():
            results[host] = Reply(0, None, reason)
        for host, reply in results.items():
            if reply.status == 429:
                self.unavailable[host] = "HTTP 429"
        return results


def resolve_sites(cfg: ZapretConfig, stop: threading.Event, log: Report) -> Sites:
    """Resolve once per comparison, isolating DNS and exclusion errors by site."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    hosts = p.check_hosts(cfg.domains, cfg.excluded, cfg.tcp_ports)
    settings = Settings(
        flow_profile=MODE,
        flurux_options=p.encode(),
        ip_family=cfg.ip_family,
        domains="\n".join(cfg.domains),
        exclude_domains="\n".join(cfg.excluded),
        exclude_ips="\n".join(cfg.excluded_ips),
    )
    addresses: dict[str, str] = {}
    unavailable: dict[str, str] = {}
    for host in hosts:
        cancelled(stop)
        try:
            reason, address = covered_address(f"https://{host}/", settings, pin=True, stop=stop)
        except InterruptedError:
            raise
        except OSError:
            reason, address = "Ошибка DNS", ""
        if reason or not address:
            unavailable[host] = reason or "Нет подходящего адреса"
            log(f"{site_name(host)} · проверка пропущена · {unavailable[host]}")
        else:
            addresses[host] = address
    cancelled(stop)
    return Sites(addresses, cfg.ip_family, worker_limit(p.workers, len(addresses)), unavailable)


def choose(
    bench: Benchmark,
    cfg: ZapretConfig,
    sites: Sites,
    stop: threading.Event,
    log: Report,
    previous: str = "",
) -> Trial | None:
    """Screen all methods, then repeat the best two without overlapping driver leases."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    cancelled(stop)
    trials = [Trial(key) for key in METHODS]
    log(f"Автоподбор · сайтов {len(sites.addresses)} · одновременно {sites.workers}")
    # Do not spend the comparison budget waiting for the first UAC prompt.
    deadline: float | None = None
    for phase in (1, 2):
        for trial in trials:
            cancelled(stop)
            if not sites.addresses.keys() - sites.unavailable.keys():
                break
            with bench.running(replace(cfg, strategy=p.code(trial.method)), stop) as alive:
                if deadline is None:
                    deadline = monotonic() + SEARCH_SECONDS
                for _ in range(phase):
                    if monotonic() >= deadline:
                        if previous:
                            log("Лимит времени подбора. Возвращаем прежний метод.")
                            return None
                        raise TimeoutError(
                            "Подбор занял слишком много времени. Выберите метод вручную."
                        )
                    trial.rounds.append(sites.measure(stop))
                    alive()
                    cancelled(stop)
                log("Автоподбор · " + trial.summary())
        # A 429 invalidates this site for all methods, even those measured before the limit.
        for trial in trials:
            for row in trial.rounds:
                for host, reason in sites.unavailable.items():
                    row[host] = Reply(0, None, reason)
        trials = [trial for trial in trials if trial.confirmed()]
        trials.sort(key=lambda item: item.rank(previous), reverse=True)
        trials = trials[:2]
        if not trials:
            break
    if trials:
        return trials[0]
    if previous:
        log("Нет устойчивых ответов HTTPS. Возвращаем прежний метод.")
        return None
    raise OSError("Нет устойчивых ответов HTTPS 2xx. Проверьте сайт или выберите метод вручную.")


def _watch(
    cfg: ZapretConfig,
    stop: threading.Event,
    alive: Callable[[], None],
    log: Report,
    outcome: Outcome | None,
    partial: bool,
) -> Sites | None:
    """Wait for two consecutive failures on the same site, ignoring skipped probes."""
    p = cfg.adaptive
    assert p is not None
    failed: dict[str, int] = {}
    deadline = monotonic() + int(p.interval)
    while not stop.wait(0.25):
        alive()
        if not p.watch or monotonic() < deadline:
            continue
        current = resolve_sites(cfg, stop, log)
        try:
            answers = current.measure(stop)
        except RouteChanged:
            failed.clear()
            log("Сетевой интерфейс изменился во время контроля. Счётчики сбоев сброшены.")
            deadline = monotonic() + int(p.interval)
            continue
        alive()
        errors = {host for host, reply in answers.items() if not reply.ok}
        previous = failed
        failed = {host: current.interfaces[host] for host in errors - current.unavailable.keys()}
        repeated = {host for host, index in failed.items() if previous.get(host) == index}
        for host in sorted(failed):
            attempt = 2 if host in repeated else 1
            log(f"{site_name(host)} · {answers[host].description} · сбой HTTPS {attempt} из 2")
        if repeated:
            return current
        if partial and not errors:
            partial = False
            if outcome:
                outcome("Все выбранные сайты снова отвечают по HTTPS.", True)
        deadline = monotonic() + int(p.interval)
    return None


def run_adaptive(
    cfg: ZapretConfig,
    stop: threading.Event,
    log: Report,
    changing: Callable[[], None],
    ready: Report,
    outcome: Outcome | None = None,
) -> None:
    """Select a method, verify it after activation and watch each site independently."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    with ExitStack() as stack:
        bench = Benchmark(stack)
        method = p.method
        sites = None
        rollback = False
        if method == "auto":
            changing()
            sites = resolve_sites(cfg, stop, log)
            if not sites.addresses:
                raise OSError("Нет разрешённых адресов для проверки. Проверьте DNS и исключения.")
        while not stop.is_set():
            trial = None
            if sites and not rollback:
                try:
                    trial = choose(bench, cfg, sites, stop, log, method if method != "auto" else "")
                except RouteChanged:
                    if method == "auto":
                        raise
                    log("Сетевой интерфейс изменился при подборе. Возвращаем прежний метод.")
            selected = trial.method if trial else method
            with bench.running(replace(cfg, strategy=p.code(selected)), stop) as alive:
                report = ""
                complete = False
                if sites and trial:
                    try:
                        answers = sites.measure(stop)
                    except RouteChanged:
                        if method == "auto":
                            raise
                        log(
                            "Сетевой интерфейс изменился при перепроверке. Возвращаем прежний метод."
                        )
                        rollback = True
                        continue
                    alive()
                    passed = {host for host, reply in answers.items() if reply.ok}
                    if not passed and method == "auto":
                        raise OSError(
                            "После запуска выбранного метода сайты не ответили. Повторите подбор."
                        )
                    if method not in ("auto", selected) and not trial.confirmed() <= passed:
                        log(
                            "Проверка после запуска не подтвердила результат. Возвращаем прежний метод."
                        )
                        rollback = True
                        continue
                    complete = len(passed) == len(answers) == len(trial.confirmed())
                    report = trial.summary()
                    for host in sorted(trial.confirmed() - passed):
                        report += f" · {site_name(host)} сейчас — {answers[host].description}"
                elif sites:
                    report = "Сохранён прежний метод. Доступность сайтов не подтверждена."
                method = selected
                rollback = False
                cancelled(stop)
                ready(METHODS[method])
                if report and outcome:
                    outcome(report, complete)
                sites = _watch(cfg, stop, alive, log, outcome, bool(report) and not complete)
                if sites:
                    changing()
