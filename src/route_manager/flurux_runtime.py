"""User-initiated HTTPS selection and optional monitoring within a single Windows lease."""

import subprocess
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from secrets import randbelow
from time import monotonic

from route_manager.benchmark import Benchmark
from route_manager.config import Settings, ZapretConfig
from route_manager.diagnostics import cancelled, http_sample
from route_manager.engine_metrics import EngineReading
from route_manager.flurux_memory import SelectionMemory, selection_key
from route_manager.flurux_policy import METHODS, MODE
from route_manager.flurux_selection import Reply, Trial, WatchPace, site_name, worker_limit
from route_manager.probe_scope import ProbeCache, covered_address
from route_manager.windows import internet_hint, route_interface, route_network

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
    networks: dict[int, bytes] = field(init=False, repr=False)
    working: frozenset[str] = field(default_factory=frozenset, init=False)
    affected: frozenset[str] = field(default_factory=frozenset, init=False)

    def __post_init__(self) -> None:
        self.interfaces = {host: route_interface(ip) for host, ip in self.addresses.items()}
        self.networks = {idx: route_network(idx) for idx in set(self.interfaces.values())}

    def route(self, host: str) -> tuple[int, int, bytes]:
        """Distinguish address families and Windows networks on the same adapter."""
        idx = self.interfaces[host]
        return idx, 6 if ":" in self.addresses[host] else 4, self.networks[idx]

    def memory_key(self, cfg: ZapretConfig) -> str:
        """Only a fully measurable profile may reuse or store a result."""
        if self.unavailable:
            return ""
        return selection_key(cfg, {host: self.route(host)[1:] for host in self.addresses})

    def improves(self, confirmed: set[str]) -> bool:
        """Preserve healthy sites and recover at least one repeated failure during monitoring."""
        return self.working <= confirmed and (
            not self.affected or not self.affected.isdisjoint(confirmed)
        )

    def _check_routes(self) -> None:
        if any(
            route_interface(ip) != self.interfaces[host] for host, ip in self.addresses.items()
        ) or any(route_network(idx) != key for idx, key in self.networks.items()):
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
        ips="\n".join(cfg.ips),
        exclude_domains="\n".join(cfg.excluded),
        exclude_ips="\n".join(cfg.excluded_ips),
    )
    addresses: dict[str, str] = {}
    unavailable: dict[str, str] = {}
    cache = ProbeCache()
    for host in hosts:
        cancelled(stop)
        try:
            reason, address = covered_address(
                f"https://{host}/", settings, pin=True, stop=stop, cache=cache
            )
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
    *,
    offset: int = 0,
) -> Trial | None:
    """Screen all methods, then repeat the best two without overlapping driver leases."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    cancelled(stop)
    trials = [Trial(key) for key in METHODS]
    offset %= len(trials)
    trials = trials[offset:] + trials[:offset]
    first = trials[0]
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
                    if sites.affected and not sites.improves(
                        sites.addresses.keys() - sites.unavailable.keys()
                    ):
                        log("Сайт ограничил запросы. Прерываем подбор и возвращаем прежний метод.")
                        return None
                log("Автоподбор · " + trial.summary())
        # A 429 invalidates this site for all methods, even those measured before the limit.
        for trial in trials:
            for row in trial.rounds:
                for host, reason in sites.unavailable.items():
                    row[host] = Reply(0, None, reason)
        trials = [trial for trial in trials if trial.confirmed()]
        # Prefer a useful recovery in the shortlist. One missed probe may still be transient.
        trials.sort(key=lambda item: item.rank(previous), reverse=True)
        if sites.affected:
            if phase == 1:
                trials.sort(key=lambda item: sites.improves(item.confirmed()), reverse=True)
            else:
                trials = [trial for trial in trials if sites.improves(trial.confirmed())]
        trials = trials[:2]
        if not trials:
            break
        if phase == 1 and trials[0] is first:
            trials.reverse()  # Change the opener while keeping each pair of probes on one lease.
    if trials:
        return trials[0]
    if previous:
        log("Не удалось улучшить доступность сайтов. Возвращаем прежний метод.")
        return None
    raise OSError("Нет устойчивых ответов HTTPS 2xx. Проверьте сайт или выберите метод вручную.")


def _can_compare(current: Sites, answers: dict[str, Reply], repeated: set[str]) -> bool:
    """Prefer direct evidence on the same route, otherwise ask Windows without probing third parties."""
    working = {current.route(host) for host, reply in answers.items() if reply.ok}
    affected = {current.route(host) for host in repeated}
    return all(route in working or internet_hint(route[0]) is True for route in affected)


def _watch(
    cfg: ZapretConfig,
    stop: threading.Event,
    alive: Callable[[], None],
    log: Report,
    outcome: Outcome | None,
    partial: bool,
    pace: WatchPace,
    check_now: threading.Event | None,
) -> Sites | None:
    """Switch only after repeated transport failures on a network with Internet access."""
    p = cfg.adaptive
    assert p is not None
    failed: dict[str, tuple[int, int, bytes]] = {}
    deadline = monotonic() + pace.delay
    while not stop.wait(0.25):
        alive()
        manual = check_now is not None and check_now.is_set()
        if not p.watch or (not manual and monotonic() < deadline):
            continue
        if manual and check_now is not None:
            check_now.clear()
        current = resolve_sites(cfg, stop, log)
        try:
            answers = current.measure(stop)
        except RouteChanged:
            failed.clear()
            pace.healthy = 0
            log("Сетевой интерфейс изменился во время контроля. Счётчики сбоев сброшены.")
            deadline = monotonic() + pace.delay
            continue
        alive()
        errors = {host for host, reply in answers.items() if not reply.ok}
        previous = failed
        failed = {
            host: current.route(host)
            for host in errors - current.unavailable.keys()
            if answers[host].retryable
        }
        repeated = {host for host, route in failed.items() if previous.get(host) == route}
        for host in sorted(failed):
            attempt = 2 if host in repeated else 1
            log(f"{site_name(host)} · {answers[host].description} · сбой HTTPS {attempt} из 2")
        if not errors:
            pace.success()
            if (partial or manual) and outcome:
                outcome(
                    f"Все выбранные сайты отвечают по HTTPS. Следующая проверка через {pace.delay} с.",
                    True,
                )
            partial = False
        elif repeated or not failed:
            pace.pause()
            if repeated and _can_compare(current, answers, repeated):
                cancelled(stop)
                current.working = frozenset(host for host, reply in answers.items() if reply.ok)
                current.affected = frozenset(repeated)
                return current
            reason = (
                "Доступ в интернет не подтверждён."
                if repeated
                else f"{site_name(min(errors))} · {answers[min(errors)].description}."
            )
            message = f"{reason} Подбор отложен. Следующая проверка через {pace.delay} с."
            if outcome:
                outcome(message, False)
            else:
                log(message)
            partial = True
        else:
            pace.healthy = 0
            if manual and outcome:
                outcome("Сбой HTTPS. Ожидаем вторую проверку перед сменой метода.", False)
                partial = True
        deadline = monotonic() + pace.delay
    return None


def _verify_saved(sites: Sites, stop: threading.Event, alive: Callable[[], None]) -> bool:
    """Keep the same engine running only after two complete, successful rounds."""
    for _ in range(2):
        replies = sites.measure(stop)
        alive()
        cancelled(stop)
        if (
            replies
            and all(answer.retryable for answer in replies.values())
            and all(internet_hint(index) is False for index in sites.networks)
        ):
            raise OSError(
                "Сайты не ответили, и Windows не подтверждает выход в интернет. "
                "Метод сохранён. Проверьте сеть и повторите подключение."
            )
        if not replies or not all(answer.ok for answer in replies.values()):
            return False
    return True


def run_adaptive(
    cfg: ZapretConfig,
    stop: threading.Event,
    log: Report,
    changing: Callable[[], None],
    ready: Report,
    outcome: Outcome | None = None,
    *,
    memory: SelectionMemory | None = None,
    check_now: threading.Event | None = None,
    metrics: Callable[[EngineReading], None] | None = None,
) -> None:
    """Select a method, verify it after activation and watch each site independently."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    with ExitStack() as stack:
        bench = Benchmark(stack)
        bench.metrics = metrics
        method = p.method
        pace = WatchPace(int(p.interval))
        offset = randbelow(len(METHODS))
        saved = ""
        sites = None
        rollback = False
        if method == "auto":
            changing()
            sites = resolve_sites(cfg, stop, log)
            if not sites.addresses:
                raise OSError("Нет разрешённых адресов для проверки. Проверьте DNS и исключения.")
            if memory and p.remember:
                saved = memory.read(sites.memory_key(cfg))
        while not stop.is_set():
            trial = None
            if sites and not rollback and not saved:
                try:
                    trial = choose(
                        bench,
                        cfg,
                        sites,
                        stop,
                        log,
                        method if method != "auto" else "",
                        offset=offset,
                    )
                    offset = (offset + 1) % len(METHODS)
                except RouteChanged:
                    if method == "auto":
                        raise
                    log("Сетевой интерфейс изменился при подборе. Возвращаем прежний метод.")
            selected = trial.method if trial else saved or method
            with bench.running(replace(cfg, strategy=p.code(selected)), stop) as alive:
                report = ""
                complete = False
                if sites and saved:
                    log("Автоподбор · проверяем сохранённый метод «" + METHODS[saved] + "».")
                    if not _verify_saved(sites, stop, alive):
                        if memory:
                            memory.forget()
                        log("Сохранённый метод не подтвердился. Запускаем полный подбор.")
                        saved = ""
                        continue
                    complete = True
                    report = f"{METHODS[saved]} · сохранённый метод · все сайты ответили 2/2."
                    saved = ""
                elif sites and trial:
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
                    confirmed = trial.confirmed()
                    if method == "auto" and confirmed.isdisjoint(passed):
                        raise OSError(
                            "После запуска ни один из подтверждённых сайтов не ответил. Повторите подбор."
                        )
                    if method not in ("auto", selected) and not confirmed <= passed:
                        log(
                            "Проверка после запуска не подтвердила результат. Возвращаем прежний метод."
                        )
                        rollback = True
                        continue
                    complete = passed == confirmed == answers.keys()
                    cancelled(stop)
                    if complete and memory and p.remember and p.method == "auto":
                        memory.save(sites.memory_key(cfg), selected)
                    report = trial.summary()
                    for host in sorted(confirmed - passed):
                        report += f" · {site_name(host)} сейчас — {answers[host].description}"
                elif sites:
                    report = "Сохранён прежний метод. Доступность сайтов не подтверждена."
                method = selected
                rollback = False
                cancelled(stop)
                ready(METHODS[method])
                if report and outcome:
                    outcome(report, complete)
                if pace.level:
                    log(f"Контроль HTTPS · следующая проверка через {pace.delay} с.")
                sites = _watch(
                    cfg, stop, alive, log, outcome, bool(report) and not complete, pace, check_now
                )
                if sites:
                    cancelled(stop)
                    changing()
