"""User-initiated HTTPS selection and optional monitoring within a single Windows lease."""

import subprocess
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from secrets import randbelow
from time import monotonic
from urllib.parse import urlsplit

from route_manager import route_trace
from route_manager.benchmark import Benchmark
from route_manager.config import Settings, ZapretConfig
from route_manager.diagnostics import PAGE_TIMEOUT, HttpTrace, cancelled, http_sample, site_types
from route_manager.engine_metrics import EngineReading
from route_manager.flurux_memory import HistoryDecision, SelectionMemory, selection_key
from route_manager.flurux_policy import METHODS, MODE, method_label
from route_manager.flurux_review import SelectionAttempt, SelectionReport, probe_result
from route_manager.flurux_selection import Reply, Trial, WatchPace, site_name, worker_limit
from route_manager.flurux_timeline import Recorder, RouteChanged, timed
from route_manager.probe_scope import DNS_TIMEOUT, ProbeCache, covered_address
from route_manager.recovery import RecoveryControl
from route_manager.video_feedback import VideoFeedback
from route_manager.windows import internet_hint, route_interface, route_network

type Report = Callable[[str], None]
type Outcome = Callable[[str, bool], None]
PROBE_SECONDS = 4
SEARCH_SECONDS = 36
YOUTUBE = "www.youtube.com"
DISCORD = "discord.com"


def check_service(url: str, settings: Settings, stop: threading.Event) -> str:
    """Check a single HTTPS endpoint inside the active profile without following redirects."""
    from route_manager.route_trace import checked

    if stop.is_set():
        raise InterruptedError("Проверка остановлена.")
    if settings.flow_profile != MODE:
        raise ValueError("Профиль Zapret-FLURUX не активен.")
    cache = ProbeCache()
    try:
        reason, address = covered_address(url, settings, pin=True, stop=stop, cache=cache)
    except TimeoutError:
        checked(0)
        return f"Тайм-аут DNS · лимит {DNS_TIMEOUT} с"
    if reason:
        checked(None)
        return "Проверка пропущена · " + reason
    if stop.is_set():
        raise InterruptedError("Проверка остановлена.")
    reply = _probe(url, address, settings.ip_family, stop, PAGE_TIMEOUT)
    checked(reply.status if reply.ok else 0)
    return " · ".join(item for item in (reply.description, cache.lookup_summary()) if item)


def sample(host: str, address: str, family: str, stop: threading.Event) -> Reply:
    """Check one pinned HTTPS page with a short timeout and no redirect traversal."""
    return _probe(f"https://{host}/", address, family, stop, PROBE_SECONDS)


def _probe(url: str, address: str, family: str, stop: threading.Event, timeout: int) -> Reply:
    cancelled(stop)
    trace = HttpTrace()
    try:
        code, ms, _, detail = http_sample(
            url,
            None,
            stop,
            family=family,
            follow=False,
            address=address,
            timeout=timeout,
            require_body=True,
            content_types=site_types(urlsplit(url).hostname),
            trace=trace,
        )
    except InterruptedError:
        raise
    except (TimeoutError, subprocess.TimeoutExpired):
        code, ms, detail = 0, None, "curl 28"
    except (OSError, subprocess.SubprocessError):
        return Reply(0, None)
    observation = ""
    stage = ""
    if detail == "curl 28":
        ip = "IPv6" if ":" in address else "IPv4"
        stage = trace.timeout_stage()
        observation = f"Тайм-аут · {stage} · {ip} · лимит {timeout} с"
    return Reply(code, ms, detail, observation, stage)


class HttpsUnavailable(OSError):
    """The measured sites did not return a successful HTTPS response."""

    incident_reason = "https_no_success"


class YouTubeUnavailable(HttpsUnavailable):
    """All initial YouTube-only candidates failed at transport level."""


@dataclass(slots=True)
class Sites:
    """Keep the same allowed addresses and rate limits for an entire comparison."""

    addresses: dict[str, str] = field(repr=False)
    family: str
    workers: int
    unavailable: dict[str, str]
    alternate: str = field(default="", repr=False)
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

    def check_routes(self) -> None:
        """Abort if any selected interface or network has changed."""
        if any(
            route_interface(ip) != self.interfaces[host] for host, ip in self.addresses.items()
        ) or any(route_network(idx) != key for idx, key in self.networks.items()):
            raise RouteChanged(
                "Сетевой интерфейс изменился. Замеры сброшены. Повторите подключение."
            )

    def measure(self, stop: threading.Event) -> dict[str, Reply]:
        """Join every probe before the engine can change, including during cancellation."""
        cancelled(stop)
        self.check_routes()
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
        self.check_routes()
        for host, reason in self.unavailable.items():
            results[host] = Reply(0, None, reason)
        for host, reply in results.items():
            if reply.status == 429:
                self.unavailable[host] = "HTTP 429"
        return results

    def youtube_still_failing(self, stop: threading.Event) -> bool:
        """Recheck the same approved endpoint and network before opening a backup."""
        if YOUTUBE not in self.addresses or YOUTUBE in self.unavailable:
            return False
        self.check_routes()
        reply = sample(YOUTUBE, self.addresses[YOUTUBE], self.family, stop)
        self.check_routes()
        cancelled(stop)
        return reply.retryable

    def compare_address(
        self,
        stop: threading.Event,
        log: Report,
        *,
        recorder: Recorder | None = None,
        method: str = "",
    ) -> str:
        """Check a second permitted YouTube address once without changing the primary score."""
        if not self.alternate or YOUTUBE in self.unavailable:
            return ""
        cancelled(stop)
        self.check_routes()
        address = self.alternate
        index = route_interface(address)
        network = route_network(index)
        with timed(recorder, "Другой адрес", method) as probes:
            answer = sample(YOUTUBE, address, self.family, stop)
            cancelled(stop)
            self.check_routes()
            if route_interface(address) != index or route_network(index) != network:
                raise RouteChanged("Сеть изменилась при сравнении адресов YouTube.")
            probes.append(probe_result(YOUTUBE, address, answer))
        family = "IPv6" if ":" in address else "IPv4"
        log(f"YouTube · второй адрес · {family} · {answer.description}")
        if answer.status == 429:
            self.unavailable[YOUTUBE] = "HTTP 429"
        if answer.ok:
            return "YouTube отвечает только на втором адресе. Сбой первого адреса сохраняется."
        if not answer.retryable:
            return f"YouTube · второй адрес · {answer.description}."
        return ""


def resolve_sites(cfg: ZapretConfig, stop: threading.Event, log: Report) -> Sites:
    """Resolve once per comparison, isolating DNS and exclusion errors by site."""
    route_trace.mark("resolve")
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
    alternate = ""
    cache = ProbeCache()
    for host in hosts:
        cancelled(stop)
        try:
            reason, address = covered_address(
                f"https://{host}/", settings, pin=True, stop=stop, cache=cache
            )
        except InterruptedError:
            raise
        except TimeoutError:
            reason, address = f"Истекло время поиска DNS · лимит {DNS_TIMEOUT} с", ""
        except OSError:
            reason, address = "Ошибка DNS", ""
        if reason or not address:
            unavailable[host] = reason or "Нет подходящего адреса"
            log(f"{site_name(host)} · проверка пропущена · {unavailable[host]}")
        else:
            addresses[host] = address
            if host == YOUTUBE:
                alternate = cache.alternative
            if cache.lookup_ms is not None:
                log(f"{site_name(host)} · {cache.lookup_summary()}")
    cancelled(stop)
    return Sites(
        addresses, cfg.ip_family, worker_limit(p.workers, len(addresses)), unavailable, alternate
    )


def _round(
    sites: Sites, stop: threading.Event, recorder: Recorder | None, phase: str, method: str
) -> dict[str, Reply]:
    route_trace.mark("https")
    if recorder is None:
        return sites.measure(stop)
    # Capture actual requests only. Previous DNS exclusions and HTTP 429 are not new probes.
    skipped = set(sites.unavailable)
    with timed(recorder, phase, method) as probes:
        replies = sites.measure(stop)
        probes.extend(
            probe_result(host, sites.addresses.get(host, ""), reply)
            for host, reply in replies.items()
            if host not in skipped
        )
        return replies


def _youtube_trials(
    bench: Benchmark,
    cfg: ZapretConfig,
    sites: Sites,
    stop: threading.Event,
    log: Report,
    incumbent: str,
    candidates: list[str],
    required: set[str],
    deadline: float,
    attempt: SelectionAttempt | None = None,
) -> Trial | None:
    """Change only YouTube. A single missed required site disqualifies this candidate."""
    p = cfg.adaptive
    assert p is not None
    base, _, active = incumbent.partition("+")
    recorder = attempt.recorder if attempt else None
    if p.discord:
        log(f"Подбор YouTube · метод Discord сохранён · {METHODS[base]}")
    for candidate in candidates:
        if candidate == (active or base):
            continue
        cancelled(stop)
        if monotonic() >= deadline or not required.isdisjoint(sites.unavailable):
            break
        selection = candidate if not p.discord or candidate == base else f"{base}+{candidate}"
        trial = Trial(selection, fallback=incumbent)
        if attempt:
            attempt.trials.append(trial)
        try:
            with ExitStack() as lease:
                with timed(recorder, "Запуск метода", selection):
                    alive = lease.enter_context(
                        bench.running(replace(cfg, strategy=p.code(selection)), stop)
                    )
                for _ in range(3):
                    if monotonic() >= deadline:
                        break
                    answers = _round(sites, stop, recorder, "Проверка YouTube", selection)
                    alive()
                    cancelled(stop)
                    trial.rounds.append(answers)
                    if not all(answers[host].ok for host in required):
                        break
                log("Раздельная проверка · " + trial.summary())
        except (InterruptedError, RouteChanged):
            raise
        except OSError:
            log("Не удалось проверить пару методов. Возвращаем прежний вариант.")
            return None
        if len(trial.rounds) == 3 and all(trial.rounds[-1][host].ok for host in required):
            return trial
        if trial.rounds:
            reply = trial.rounds[-1][YOUTUBE]
            if not reply.ok and not reply.retryable:
                break
    log("Раздельный подбор не подтвердился. Сохраняем прежний метод.")
    return None


def choose(
    bench: Benchmark,
    cfg: ZapretConfig,
    sites: Sites,
    stop: threading.Event,
    log: Report,
    previous: str = "",
    *,
    offset: int = 0,
    video: dict[str, int] | None = None,
    attempt: SelectionAttempt | None = None,
) -> Trial | None:
    """Screen all methods, then repeat the best two without overlapping driver leases."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    cancelled(stop)
    trials = [Trial(key) for key in METHODS]
    recorder = attempt.recorder if attempt else None
    offset %= len(trials)
    trials = trials[offset:] + trials[:offset]
    if attempt:
        attempt.trials.extend(trials)
    priorities = (
        video
        if video and p.youtube and YOUTUBE in sites.addresses and not sites.unavailable
        else {}
    )
    if any(priorities.values()):
        log("Автоподбор · при равной доступности учитываем замеры плеера в этой сети.")

    def rank(trial: Trial) -> tuple[int, float, int, float, bool]:
        coverage, rate, speed, incumbent = trial.rank(previous)
        score = (
            priorities.get(trial.method, 0)
            if coverage == len(sites.addresses) and not sites.unavailable
            else 0
        )
        return coverage, rate, score, speed, incumbent

    first = trials[0]
    screened = trials
    log(f"Автоподбор · сайтов {len(sites.addresses)} · одновременно {sites.workers}")
    separate = (
        p.youtube
        and p.discord
        and {YOUTUBE, DISCORD} <= sites.addresses.keys() - sites.unavailable.keys()
    )
    if separate and previous and sites.affected == {YOUTUBE} and DISCORD in sites.working:
        return _youtube_trials(
            bench,
            cfg,
            sites,
            stop,
            log,
            previous,
            [
                t.method
                for t in sorted(trials, key=lambda t: priorities.get(t.method, 0), reverse=True)
            ],
            {YOUTUBE, *sites.working},
            monotonic() + SEARCH_SECONDS,
            attempt,
        )
    # Do not spend the comparison budget waiting for the first UAC prompt.
    deadline: float | None = None
    compared = False
    for phase in (1, 2):
        for trial in trials:
            cancelled(stop)
            if not sites.addresses.keys() - sites.unavailable.keys():
                break
            with ExitStack() as lease:
                with timed(recorder, "Запуск метода", trial.method):
                    alive = lease.enter_context(
                        bench.running(replace(cfg, strategy=p.code(trial.method)), stop)
                    )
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
                    label = "Первая проба" if phase == 1 else "Повторная проба"
                    trial.rounds.append(_round(sites, stop, recorder, label, trial.method))
                    youtube = trial.rounds[-1].get(YOUTUBE)
                    if (
                        not previous
                        and not compared
                        and youtube
                        and youtube.retryable
                        and sites.alternate
                    ):
                        compared = True
                        log(f"YouTube · первый адрес · {youtube.description}")
                        difference = sites.compare_address(
                            stop, log, recorder=recorder, method=trial.method
                        )
                        if difference:
                            log(difference)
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
        trials.sort(key=rank, reverse=True)
        if sites.affected:
            if phase == 1:
                trials.sort(key=lambda item: sites.improves(item.confirmed()), reverse=True)
            else:
                trials = [trial for trial in trials if sites.improves(trial.confirmed())]
        elif phase == 1 and separate and not previous and not sites.unavailable:
            # Do not discard the only working Discord method just because two
            # YouTube-only methods have lower latency. Keep the fastest other trial.
            discord = next((t for t in trials if DISCORD in t.confirmed()), None)
            if discord and discord not in trials[:2]:
                trials[1] = discord
            if (
                discord
                and sites.addresses.keys() == {YOUTUBE, DISCORD}
                and all(t.rounds[0][YOUTUBE].retryable for t in screened)
            ):
                # Three full timeouts plus a second address leave little of the
                # 36 s budget. Confirm Discord once, then test only YouTube changes.
                trials = [discord]
        trials = trials[:2]
        if not trials:
            break
        if phase == 1 and trials[0] is first:
            trials.reverse()  # Change the opener while keeping each pair of probes on one lease.
    if trials and separate and not previous and deadline is not None:
        best = trials[0]
        # A good YouTube candidate may have dropped out of the shortlist because
        # Discord failed under that same method. Retest it with Discord held fixed.
        baseline = next((t for t in trials if DISCORD in t.confirmed()), None)
        if (
            baseline
            and not {YOUTUBE, DISCORD} <= best.confirmed()
            and YOUTUBE not in baseline.confirmed()
            and all(row[YOUTUBE].ok or row[YOUTUBE].retryable for row in baseline.rounds)
            and not {YOUTUBE, DISCORD}.intersection(sites.unavailable)
        ):
            ranked = sorted(
                screened,
                key=lambda trial: (
                    sum(row[YOUTUBE].ok for row in trial.rounds),
                    priorities.get(trial.method, 0),
                ),
                reverse=True,
            )
            paired = _youtube_trials(
                bench,
                cfg,
                sites,
                stop,
                log,
                baseline.method,
                [t.method for t in ranked],
                {YOUTUBE, DISCORD, *best.confirmed(), *baseline.confirmed()},
                deadline,
                attempt,
            )
            if paired:
                return paired
            if best.confirmed() <= baseline.confirmed() | {YOUTUBE}:
                return baseline
    if trials:
        return trials[0]
    if previous:
        log("Не удалось улучшить доступность сайтов. Возвращаем прежний метод.")
        return None
    if (
        p.youtube
        and sites.addresses.keys() == {YOUTUBE}
        and not sites.unavailable
        and all(t.rounds and all(row[YOUTUBE].retryable for row in t.rounds) for t in screened)
        and internet_hint(sites.interfaces[YOUTUBE]) is True
    ):
        raise YouTubeUnavailable(
            "YouTube не ответил ни с одним методом. Локальный подбор остановлен."
        )
    raise HttpsUnavailable(
        "Нет устойчивых ответов HTTPS 2xx. Проверьте сайт или выберите метод вручную."
    )


def _can_compare(current: Sites, answers: dict[str, Reply], repeated: set[str]) -> bool:
    """Prefer direct evidence on the same route, otherwise ask Windows without probing third parties."""
    working = {current.route(host) for host, reply in answers.items() if reply.ok}
    affected = {current.route(host) for host in repeated}
    return all(route in working or internet_hint(route[0]) is True for route in affected)


def _restart_allowed(
    current: Sites,
    control: RecoveryControl,
    stop: threading.Event,
    alive: Callable[[], None],
    check_now: threading.Event | None,
) -> str:
    """Return a reason to keep the running engine, or commit one authorized restart."""
    names = ", ".join(site_name(host) for host in sorted(current.affected))
    request = control.begin(names)
    if request is None:
        if YOUTUBE in current.affected:
            control.youtube_failed(current.youtube_still_failing)
        return f"{names} · для подбора нужен перезапуск. «Беречь Discord» сохраняет подключение."
    try:
        if request.confirm:
            while control.pending is request:
                if stop.wait(0.25):
                    raise InterruptedError("Проверка отменена.")
                alive()
                if check_now and check_now.is_set():
                    return "Запрошена новая проверка. Предыдущий запрос отменён."
                current.check_routes()
            if not control.approved(request):
                if YOUTUBE in current.affected:
                    control.youtube_failed(current.youtube_still_failing)
                return "Перезапуск не подтверждён. Текущее подключение сохранено."
            # A reply can arrive long after the last failure. Recheck under the old lease.
            answers = current.measure(stop)
            alive()
            if not all(answers[host].retryable for host in current.affected):
                return "Повторный сбой не подтвердился. Перезапуск отменён."
            healthy = frozenset(host for host, reply in answers.items() if reply.ok)
            if not current.working <= healthy or not _can_compare(
                current, answers, set(current.affected)
            ):
                return "Доступность других сайтов изменилась. Перезапуск отменён."
            current.working = healthy
        cancelled(stop)
        if control.commit(request):
            return ""
        return "Срок или режим подтверждения изменился. Перезапуск отменён."
    except RouteChanged:
        return "Сеть изменилась. Перезапуск отменён."
    finally:
        control.cancel(request)


def _watch(
    cfg: ZapretConfig,
    stop: threading.Event,
    alive: Callable[[], None],
    log: Report,
    outcome: Outcome | None,
    partial: bool,
    pace: WatchPace,
    check_now: threading.Event | None,
    recovery: RecoveryControl,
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
            recovery.youtube_recovered()
            pace.healthy = 0
            log("Сетевой интерфейс изменился во время контроля. Счётчики сбоев сброшены.")
            deadline = monotonic() + pace.delay
            continue
        alive()
        if YOUTUBE in answers and not answers[YOUTUBE].retryable:
            recovery.youtube_recovered()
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
                reason = ""
                if YOUTUBE in repeated:
                    try:
                        reason = current.compare_address(stop, log)
                    except RouteChanged:
                        reason = "При сравнении адресов изменилась сеть."
                    alive()
                if not reason:
                    reason = _restart_allowed(current, recovery, stop, alive, check_now)
                if not reason:
                    recovery.youtube_recovered()
                    return current
                failed.clear()
            elif repeated:
                reason = "Доступ в интернет не подтверждён."
            else:
                reason = f"{site_name(min(errors))} · {answers[min(errors)].description}."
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


def _lookup_history(
    cfg: ZapretConfig, sites: Sites, memory: SelectionMemory | None
) -> tuple[str, str, HistoryDecision]:
    """Explain selection without exposing the network group or authorizing a partial match."""
    p = cfg.adaptive
    assert p is not None
    if not p.remember:
        return "", "", HistoryDecision("disabled")
    if not memory:
        return "", "", HistoryDecision("unavailable")
    if not sites.addresses or sites.unavailable:
        return "", "", HistoryDecision("incomplete")
    key = sites.memory_key(cfg)
    saved, reason = memory.lookup(key, tuple(sites.networks.values()))
    if "+" in saved and not (
        p.youtube and p.discord and {YOUTUBE, DISCORD} <= sites.addresses.keys()
    ):
        return "", "", HistoryDecision("incompatible")
    return key, saved, HistoryDecision(reason)


def _verify_saved(
    sites: Sites,
    stop: threading.Event,
    alive: Callable[[], None],
    attempt: SelectionAttempt,
    saved: str,
) -> bool:
    """Keep the same engine running only after two complete, successful rounds."""
    rounds = attempt.check(saved, "Из памяти")
    for _ in range(2):
        replies = _round(sites, stop, attempt.recorder, "Из памяти", saved)
        rounds.append(replies)
        alive()
        cancelled(stop)
        if (
            replies
            and all(answer.retryable for answer in replies.values())
            and all(internet_hint(index) is False for index in sites.networks)
        ):
            if attempt.history:
                attempt.history = replace(attempt.history, check="offline")
            raise HttpsUnavailable(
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
    recovery: RecoveryControl | None = None,
    feedback: VideoFeedback | None = None,
    metrics: Callable[[EngineReading], None] | None = None,
    review: Callable[[SelectionReport], None] | None = None,
    bind_review: Callable[[tuple[bytes, ...]], None] | None = None,
) -> None:
    """Select a method, verify it after activation and watch each site independently."""
    p = cfg.adaptive
    if p is None:
        raise ValueError("Не задан профиль Zapret-FLURUX.")
    control = recovery or RecoveryControl()
    attempt = SelectionAttempt(review)

    def measure(reading: EngineReading) -> None:
        if attempt.recorder:
            attempt.recorder.measure(reading)
        if metrics:
            metrics(reading)

    with attempt.monitor(), ExitStack() as stack:
        bench = Benchmark(stack)
        bench.metrics = measure if review is not None else metrics
        method = p.initial_method
        pace = WatchPace(int(p.interval))
        offset = randbelow(len(METHODS))
        saved = ""
        saved_key = ""
        sites = None
        rollback = False
        if method == "auto":
            attempt.begin("Подключение")
            changing()
            with timed(attempt.recorder, "Поиск адресов") as probes:
                sites = resolve_sites(cfg, stop, log)
                probes.extend(
                    probe_result(host, address) for host, address in sites.addresses.items()
                )
                probes.extend(
                    probe_result(host, "", skipped=reason)
                    for host, reason in sites.unavailable.items()
                    if host not in sites.addresses
                )
            attempt.unavailable = sites.unavailable
            saved_key, saved, attempt.history = _lookup_history(cfg, sites, memory)
            log(attempt.history.summary())
            if not sites.addresses:
                error = OSError("Нет разрешённых адресов для проверки. Проверьте DNS и исключения.")
                route_trace.failure(error, "no_eligible_address")
                raise error
        while not stop.is_set():
            trial = None
            key = (
                sites.memory_key(cfg)
                if feedback and sites and p.youtube and YOUTUBE in sites.addresses and not rollback
                else ""
            )
            video, compare = feedback.priorities(key, saved) if feedback and key else ({}, False)
            if compare and sites and saved and (not p.discord or DISCORD in sites.addresses):
                # A preference is weaker than a site failure. Only try better candidates,
                # keeping the saved configuration available for verification on any miss.
                current_score = video.get(saved.split("+")[-1], 0)
                alternatives = [m for m in METHODS if video.get(m, 0) > current_score]
                alternatives.sort(key=lambda name: video.get(name, 0), reverse=True)
                attempt.history = HistoryDecision("video")
                log("По замерам плеера проверяем другие методы YouTube при подключении.")
                trial = _youtube_trials(
                    bench,
                    cfg,
                    sites,
                    stop,
                    log,
                    saved,
                    alternatives,
                    set(sites.addresses),
                    monotonic() + SEARCH_SECONDS,
                    attempt,
                )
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
                        video=video,
                        attempt=attempt,
                    )
                    offset = (offset + 1) % len(METHODS)
                except YouTubeUnavailable:
                    attempt.finish("YouTube не ответил")
                    # Never activate or remember a failed method just to keep a browser prompt alive.
                    control.youtube_failed(sites.youtube_still_failing, failed_start=True)
                    raise
                except RouteChanged:
                    attempt.finish("Сеть изменилась. Замеры недействительны")
                    if method == "auto":
                        raise
                    log("Сетевой интерфейс изменился при подборе. Возвращаем прежний метод.")
            selected = trial.method if trial else saved or method
            with ExitStack() as active:
                try:
                    returning = not trial and (
                        rollback
                        or bool(saved and attempt.trials)
                        or bool(sites and method != "auto")
                    )
                    phase = "Возврат к прежнему методу" if returning else "Запуск выбранного метода"
                    with timed(attempt.recorder, phase, selected):
                        alive = active.enter_context(
                            bench.running(replace(cfg, strategy=p.code(selected)), stop)
                        )
                except InterruptedError:
                    raise
                except OSError:
                    if not trial or not trial.fallback:
                        raise
                    log("Пара методов не запустилась. Возвращаем прежний вариант.")
                    if saved:
                        continue
                    method = trial.fallback
                    rollback = True
                    continue
                report = ""
                complete = False
                if sites and saved and not trial:
                    log("Автоподбор · проверяем сохранённый метод «" + method_label(saved) + "».")
                    if not _verify_saved(sites, stop, alive, attempt, saved):
                        removed = memory and memory.forget(saved_key)
                        if attempt.history:
                            attempt.history = replace(
                                attempt.history, check="rejected" if removed else "remove_failed"
                            )
                        log("Сохранённый метод не подтвердился. Запускаем полный подбор.")
                        saved = ""
                        continue
                    if attempt.history:
                        attempt.history = replace(attempt.history, check="verified")
                    complete = True
                    control.youtube_recovered()
                    report = f"{method_label(saved)} · сохранённый метод · все сайты ответили 2/2."
                    saved = ""
                elif sites and trial:
                    confirmed = trial.confirmed()
                    checks = attempt.check(selected, "После запуска")
                    try:
                        for _ in range(3 if trial.fallback else 1):
                            answers = _round(
                                sites, stop, attempt.recorder, "После запуска", selected
                            )
                            checks.append(answers)
                            alive()
                            cancelled(stop)
                            passed = {host for host, reply in answers.items() if reply.ok}
                            if not confirmed <= passed:
                                break
                    except InterruptedError:
                        raise
                    except OSError as exc:
                        if not trial.fallback and (
                            method == "auto" or not isinstance(exc, RouteChanged)
                        ):
                            raise
                        reason = (
                            "Сеть изменилась" if isinstance(exc, RouteChanged) else "Ошибка движка"
                        )
                        log(f"{reason} при перепроверке. Возвращаем прежний метод.")
                        if saved:
                            continue
                        method = trial.fallback or method
                        rollback = True
                        continue
                    if trial.fallback and not confirmed <= passed:
                        log("Повторная серия не подтвердила результат. Возвращаем прежний метод.")
                        if saved:
                            continue
                        method = trial.fallback
                        rollback = True
                        continue
                    if method == "auto" and confirmed.isdisjoint(passed):
                        raise HttpsUnavailable(
                            "После запуска ни один из подтверждённых сайтов не ответил. Повторите подбор."
                        )
                    if method not in ("auto", selected) and not confirmed <= passed:
                        log(
                            "Проверка после запуска не подтвердила результат. Возвращаем прежний метод."
                        )
                        rollback = True
                        continue
                    complete = passed == confirmed == answers.keys()
                    if YOUTUBE in answers:
                        if (
                            answers[YOUTUBE].retryable
                            and sum(row[YOUTUBE].retryable for row in trial.rounds) >= 2
                        ):
                            control.youtube_failed(sites.youtube_still_failing)
                        elif not answers[YOUTUBE].retryable:
                            control.youtube_recovered()
                    cancelled(stop)
                    if (
                        memory
                        and p.remember
                        and p.method == "auto"
                        and attempt.history
                        and attempt.history.can_save
                    ):
                        write = "partial"
                        if complete:
                            updated = memory.save(
                                sites.memory_key(cfg), selected, tuple(sites.networks.values())
                            )
                            write = "saved" if updated else "failed"
                        attempt.history = replace(attempt.history, write=write)
                    report = trial.summary()
                    if trial.fallback:
                        report += (
                            " · повторная проверка YouTube и Discord 3/3"
                            if DISCORD in confirmed
                            else " · повторная проверка YouTube 3/3"
                        )
                    for host in sorted(confirmed - passed):
                        report += f" · {site_name(host)} сейчас — {answers[host].description}"
                elif sites:
                    if YOUTUBE in sites.affected and YOUTUBE not in sites.unavailable:
                        control.youtube_failed(sites.youtube_still_failing)
                    report = "Сохранён прежний метод. Доступность сайтов не подтверждена."
                method = selected
                if sites:
                    result = (
                        "Сохранённый метод подтверждён"
                        if complete and not trial
                        else "Все сайты ответили"
                        if complete
                        else "Частичный результат"
                        if trial
                        else "Прежний метод без подтверждения"
                    )
                    if bind_review and attempt.pending and (complete or trial):
                        bind_review(tuple(sites.networks.values()))
                    attempt.finish(result, selected, comparable=complete and trial is not None)
                saved = ""
                rollback = False
                cancelled(stop)
                if feedback and key and sites and complete:
                    active.enter_context(feedback.active(key, method, sites.check_routes))
                control.ready()
                ready(method_label(method))
                if report and outcome:
                    outcome(report, complete)
                if pace.level:
                    log(f"Контроль HTTPS · следующая проверка через {pace.delay} с.")
                sites = _watch(
                    cfg,
                    stop,
                    alive,
                    log,
                    outcome,
                    bool(report) and not complete,
                    pace,
                    check_now,
                    control,
                )
                if sites:
                    cancelled(stop)
                    attempt.begin("Восстановление")
                    attempt.history = HistoryDecision("recovery")
                    attempt.unavailable = sites.unavailable
                    changing()
