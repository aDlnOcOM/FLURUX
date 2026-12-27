import ipaddress
import json
import os
import re
import socket
import subprocess
import threading
from collections.abc import Callable
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from queue import SimpleQueue
from time import monotonic

from route_manager import PROFILE, route_trace
from route_manager.component_status import Stage
from route_manager.config import (
    TOR_CHECK,
    TRANSPORTS,
    TorConfig,
    ZapretConfig,
    torrc,
)
from route_manager.engine_metrics import EngineReading
from route_manager.flurux_memory import SelectionMemory
from route_manager.flurux_review import SelectionReport
from route_manager.flurux_runtime import run_adaptive
from route_manager.flurux_service_report import ReviewScope
from route_manager.incident_history import IncidentHistory
from route_manager.noise import CoverTraffic, Noise
from route_manager.operation_detail import REASONS
from route_manager.private_files import private_directory, private_session
from route_manager.recovery import RecoveryControl
from route_manager.route_facts import TOR_PHASES, TOR_TLS_WAIT
from route_manager.security import GUARD_FAILURES, guard_session
from route_manager.tor_access import tor_file_access
from route_manager.tor_channels import ChannelMonitor
from route_manager.tor_exits import TorExits, control_args
from route_manager.tor_scope import TorScope
from route_manager.tor_tun import (
    AdapterError,
    AdapterIdentity,
    ReleaseError,
    RouteChange,
    adapter,
    check_adapter,
    verify_interfaces,
)
from route_manager.video_feedback import VideoFeedback
from route_manager.windows import (
    managed_process,
    process_exit_code,
    system_curl,
    wait_handle,
)
from route_manager.zapret_lists import shared_lists

BOOTSTRAP = re.compile(r"\bBootstrapped (\d{1,3})%(?:\s+\(([a-z0-9_]+)\))?")


@dataclass
class TorProgress:
    """Track forward progress separately from repeated Tor log messages."""

    changed: float
    percent: int = -1
    phase: str = "Запуск"
    reported: int = 0
    tag: str = ""

    def advance(self, line: str, now: float) -> bool:
        """Return True only when a valid new milestone is reached."""
        match = BOOTSTRAP.search(line)
        if not match or not self.percent < int(match[1]) <= 100:
            return False
        self.percent = int(match[1])
        self.tag = match[2] if match[2] in TOR_PHASES else ""
        self.phase = TOR_PHASES.get(self.tag, "Подключение")
        self.changed, self.reported = now, 0
        return True

    def label(self) -> str:
        """Show a percentage without assuming a fixed mapping of phases."""
        return f"{max(0, self.percent)} % · {self.phase}"

    def delay(self, now: float, transport: str) -> str:
        """Warn after 30 seconds and end an unresponsive attempt after 90."""
        age = int(now - self.changed)
        if self.percent == 100 or age < 30:
            return ""
        if age >= 90:
            hint = TOR_TLS_WAIT.get(self.tag, "")
            raise TimeoutError(
                f"Tor · {TRANSPORTS[transport]} · {self.label()}. Нет изменений 90 с. "
                + (hint + " " if hint else "")
                + "Проверьте сеть и выбранный транспорт в настройках Tor."
            )
        if age // 5 == self.reported:
            return ""
        self.reported = age // 5
        return f"{self.label()} · ожидание {age} с"


URL_LOG = re.compile(r"https?://[^\s\]<>]+", re.IGNORECASE)


@dataclass(frozen=True, slots=True)
class Update:
    """A status, log message or check result sent to the GUI thread."""

    engine: str
    kind: str
    message: str
    ready: bool = False
    measurement: EngineReading | None = None
    operation: str = ""
    review: SelectionReport | None = None
    scope: ReviewScope | None = None
    tor_step: tuple[int, str] | None = None
    reselecting: bool = False

    @classmethod
    def performance(cls, reading: EngineReading) -> "Update":
        """Share the same process sample with the journal and the load panel."""
        return cls("zapret", "performance", reading.summary(), measurement=reading)


class LogTail:
    """Read complete lines from a child process log without blocking."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.offset = 0
        self.partial = b""

    def read(self, *, final: bool = False) -> list[str]:
        """Return newly written lines, preserving a trailing partial line."""
        if not self.path.exists():
            return []
        with self.path.open("rb") as handle:
            handle.seek(self.offset)
            chunk = handle.read(65_536)
            self.offset = handle.tell()
        lines = (self.partial + chunk).split(b"\n")
        self.partial = b"" if final else lines.pop()[-8192:]
        return [
            line[:8192].decode("utf-8", errors="replace").strip() for line in lines if line.strip()
        ]


class Session:
    """Run independent routes in background threads and coordinate a cascade."""

    def __init__(self, data: Path, entry: Path, events: SimpleQueue[Update]) -> None:
        self.data = data
        self.entry = entry
        self.events = events
        self.stop = route_trace.StopSignal()
        self.zapret_ready = threading.Event()
        self.review_scope: ReviewScope | None = None
        self.check_now = threading.Event()
        self.recovery = RecoveryControl()
        self.video_feedback: VideoFeedback | None = None
        self.zapret_finished = threading.Event()
        self.helper_error: OSError | ValueError | None = None
        self.cascade = False
        self.cover = CoverTraffic(Noise(), lambda msg: self.emit("app", "log", msg))
        self.cover_engine = ""
        self.exits: TorExits | None = None
        self.channels: ChannelMonitor | None = None
        self.monitor_tor = False
        self.scope = TorScope()
        self.tor_recheck = True
        self.tun_identity: AdapterIdentity | None = None
        self.history: IncidentHistory | None = None
        self.simple = False
        self.traces: dict[str, route_trace.Attempt] = {}

    def start(self, zapret: ZapretConfig | None, tor: TorConfig | None, cascade: bool) -> None:
        """Start the configured engines and choose whether Tor waits for zapret2."""
        if cascade and (tor is None or zapret is None):
            raise ValueError("Для каскада нужны Tor и Zapret.")
        self.cascade = cascade
        if zapret:
            self.traces["zapret"] = route_trace.Attempt(
                self.history,
                "flurux" if zapret.adaptive else "zapret",
                "live",
                simple=self.simple,
                family=zapret.ip_family,
            )
            threading.Thread(
                target=self._run, args=("zapret", lambda: self._zapret(zapret)), daemon=True
            ).start()
        if tor:
            self.traces["tor"] = route_trace.Attempt(
                self.history,
                "cascade" if cascade else "tor",
                "live",
                simple=self.simple,
                transport=tor.transport,
                operation=self.stop.operation,
                timeout=90,
            )
            threading.Thread(
                target=self._run, args=("tor", lambda: self._tor(tor, cascade)), daemon=True
            ).start()

    def emit(
        self,
        engine: str,
        kind: str,
        message: str,
        *,
        ready: bool = False,
        tor_step: tuple[int, str] | None = None,
        reselecting: bool = False,
    ) -> None:
        """Queue an update for the window."""
        if ready and kind == "status":
            route_trace.step(Stage.READY, ready=True)
        if kind == "selection":
            route_trace.step(Stage.CHECK)
        attempt = self.traces.get(engine)
        operation = (
            attempt.item.operation
            if attempt and attempt.item and attempt.item.result == "failed"
            else ""
        )
        if tor_step is not None:
            route_trace.tor_progress(*tor_step)
        self.events.put(
            Update(
                engine,
                kind,
                message,
                ready,
                operation=operation,
                tor_step=tor_step,
                reselecting=reselecting,
            )
        )

    def _run(self, engine: str, action: Callable[[], None]) -> None:
        try:
            if attempt := self.traces.get(engine):
                with attempt.watch(self.stop):
                    action()
            else:
                action()
            self.emit(engine, "status", "Остановлен")
        except (OSError, ValueError, subprocess.SubprocessError) as exc:
            if engine == "zapret" and isinstance(exc, GUARD_FAILURES):
                # Temporary tests need the typed cause across the worker boundary.
                self.helper_error = exc
            message = str(exc)
            status = "Ошибка запуска или работы"
            if self.stop.is_set() and not isinstance(exc, ReleaseError):
                self.emit(engine, "status", "Остановлен")
                return
            if getattr(exc, "winerror", None) == 1223:
                message = (
                    "Запуск zapret2 отменён при подтверждении прав."
                    if engine == "zapret"
                    else "Запуск Tor отменён."
                )
                status = "Запуск отменён"
            self.emit(engine, "status", status)
            self.emit(engine, "log", message)
        finally:
            if self.cascade:
                # In WebTunnel mode neither half is a usable independent route.
                self.stop.dependency_lost()
            if engine == "zapret":
                self.review_scope = None
                self.zapret_ready.clear()
                self.zapret_finished.set()
            try:
                if engine == self.cover_engine:
                    self.cover.close()
            finally:
                self.emit(engine, "done", "")

    def _zapret(self, config: ZapretConfig) -> None:
        route_trace.mark("files")
        self.emit("zapret", "status", "Ожидание подтверждения прав")
        if config.adaptive:
            started = False

            def changing() -> None:
                self.review_scope = None
                self.zapret_ready.clear()
                self.emit("zapret", "status", "Подбор TLS", reselecting=started)

            def bind_review(networks: tuple[bytes, ...]) -> None:
                self.review_scope = ReviewScope.for_networks(networks)

            def ready(label: str) -> None:
                nonlocal started
                if not started and self.cover_engine == "zapret":
                    self.cover.start(None)
                started = True
                self.zapret_ready.set()
                self.emit("zapret", "status", "Работает", ready=True)
                self.emit(
                    "zapret",
                    "log",
                    "Zapret-FLURUX · "
                    + label
                    + (
                        " · контроль HTTPS включён"
                        if config.adaptive and config.adaptive.watch
                        else ""
                    ),
                )

            def outcome(message: str, complete: bool) -> None:
                self.emit("zapret", "selection", message, ready=complete)

            def report(message: str) -> None:
                self.emit("zapret", "log", message)

            def metrics(reading: EngineReading) -> None:
                self.events.put(Update.performance(reading))

            run_adaptive(
                config,
                self.stop,
                report,
                changing,
                ready,
                outcome,
                memory=SelectionMemory(self.data, report),
                check_now=self.check_now,
                recovery=self.recovery,
                feedback=self.video_feedback,
                metrics=metrics,
                review=lambda item: self.events.put(
                    Update("zapret", "review", "", review=item, scope=self.review_scope)
                ),
                bind_review=bind_review,
            )
            return
        with (
            shared_lists(config.lists) as lists_id,
            guard_session(
                "zapret",
                [
                    config.strategy,
                    lists_id,
                    config.tcp_ports,
                    config.udp_ports,
                    config.ip_family,
                    *([config.ipset] if config.repeats or config.ipset != "package" else []),
                    *([str(config.repeats)] if config.repeats else []),
                ],
                self.stop,
            ) as worker,
        ):
            self.zapret_ready.set()
            if self.cover_engine == "zapret":
                self.cover.start(None)
            self.emit("zapret", "status", "Работает", ready=True)
            while not self.stop.wait(0.15):
                if wait_handle(worker):
                    code = process_exit_code(worker)
                    route_trace.process_exit(code)
                    raise OSError(f"Помощник zapret2 завершился с кодом {code}.")

    def _tor(self, config: TorConfig, cascade: bool) -> None:
        if cascade:
            self.emit("tor", "status", "Ожидание zapret2")
            while not self.zapret_ready.wait(0.15):
                if self.stop.is_set():
                    if self.stop.origin == "owner_lost":
                        self.emit("tor", "log", "Для каскада сначала должен запуститься zapret2.")
                    return
                if self.zapret_finished.is_set():
                    raise OSError("Для каскада сначала должен запуститься zapret2.")
        if self.stop.is_set():
            return
        with socket.socket() as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            try:
                sock.bind(("127.0.0.1", config.port))
            except OSError as exc:
                raise OSError(
                    f"Порт SOCKS5 {config.port} занят или недоступен. Выберите другой порт."
                ) from exc
        with tor_file_access("tor_state"):
            root = private_directory(Path(os.environ["LOCALAPPDATA"]) / PROFILE)
            cache = private_directory(root / "tor-state")
        with ExitStack() as session:
            with tor_file_access("tor_session"):
                folder = session.enter_context(private_session(root / "sessions-v3"))
                config_file = folder / "torrc"
                config_file.write_text(torrc(config), encoding="ascii")
            log_file = folder / "tor.log"
            tail = LogTail(log_file)
            cwd = config.plugin.parent if config.plugin else config.exe.parent
            args = [str(config.exe), "-f", str(config_file), "--DataDirectory", str(cache)]
            for option, file in (("--GeoIPFile", "geoip"), ("--GeoIPv6File", "geoip6")):
                path = config.exe.parent.parent / "data" / file
                if path.is_file():
                    args.extend((option, str(path)))
            exits = self.exits
            if exits:
                args.extend(control_args(folder))
            elif self.monitor_tor:
                args.extend(control_args(folder)[2:])

            def cancelled() -> bool:
                return self.stop.is_set() or (cascade and self.zapret_finished.is_set())

            def report(message: str) -> None:
                self.emit("tor", "status", message)

            tun = 0
            next_route_check = 0.0

            def choose(region: str) -> None:
                if exits:
                    report("Подбор выходного IP…")
                    try:
                        message = exits.select(
                            folder,
                            config.port,
                            region,
                            cancelled,
                            report,
                            video_stop=self.stop if config.video.profile == "video" else None,
                        )
                    except (OSError, ValueError) as err:
                        self.emit("tor", "exit", str(err))
                        raise
                    self.emit("tor", "exit", message)
                    if self.scope.mode == "local" or tun:
                        self.emit("tor", "status", "Подключён · 100%", ready=True)

            self.emit("tor", "status", "0 % · Запуск")
            self.emit("tor", "log", f"Транспорт · {TRANSPORTS[config.transport]}")
            with ExitStack() as active:
                with tor_file_access("tor_process"):
                    process = active.enter_context(managed_process(args, cwd, log_file))
                route_trace.step(Stage.BOOTSTRAP)
                progress = TorProgress(monotonic())
                while not self.stop.wait(0.15):
                    if cascade and self.zapret_finished.is_set():
                        raise OSError("zapret2 завершился. Каскад Tor остановлен.")
                    if tun:
                        check_adapter(tun)
                        if monotonic() >= next_route_check:
                            try:
                                if verify_interfaces() != self.tun_identity:
                                    raise RouteChange("tun_replaced")
                            except RouteChange as change:
                                self.tun_identity = None
                                report("Маршрут Windows изменился · проверяю TOR…")
                                self.emit("tor", "log", str(change))
                                self.tun_identity = verify_tun(
                                    tun,
                                    self.stop,
                                    retry=self.tor_recheck,
                                    report=report,
                                    change=change,
                                )
                                self.emit(
                                    "tor", "log", "Маршрут Windows и выход Tor проверены повторно."
                                )
                                self.emit("tor", "status", "Подключён · 100%", ready=True)
                            next_route_check = monotonic() + 2
                    if exits and exits.current:
                        requested = exits.pending()
                        if requested is not None:
                            choose(requested)
                    code = process.poll()
                    for line in tail.read(final=code is not None):
                        advanced = code is None and progress.advance(line, monotonic())
                        self.emit(
                            "tor",
                            "log",
                            URL_LOG.sub("[URL скрыт]", line),
                            tor_step=(progress.percent, progress.tag) if advanced else None,
                        )
                        if advanced:
                            if progress.percent == 100:
                                if exits or self.monitor_tor:
                                    self.channels = ChannelMonitor(folder)
                                    active.callback(self.channels.close)
                                if exits and not exits.current:
                                    choose(exits.region)
                                if self.scope.mode != "local":
                                    route_trace.mark("tun_helper")
                                    report("Ожидаю подтверждения TUN в Windows…")
                                    tun = active.enter_context(
                                        adapter(
                                            self.entry,
                                            self.scope,
                                            process.pid,
                                            config.port,
                                            config.plugin.name.lower() if config.plugin else "",
                                            cancelled,
                                            user_stop=lambda: self.stop.origin == "user_stop",
                                        )
                                    )
                                    report("Проверяю маршрут Windows через Tor Project…")
                                    self.tun_identity = verify_tun(
                                        tun, self.stop, retry=self.tor_recheck, report=report
                                    )
                                    self.emit("tor", "log", self.scope.summary())
                                    self.emit(
                                        "tor",
                                        "log",
                                        "Windows · выход контрольного приложения через Tor подтверждён. Другие программы отдельно не проверялись.",
                                    )
                                if self.cover_engine == "tor":
                                    self.cover.start(config.port)
                                self.emit("tor", "status", "Подключён · 100%", ready=True)
                            else:
                                self.emit("tor", "status", progress.label())
                    if code is not None:
                        route_trace.process_exit(code)
                        raise OSError(f"Tor завершился с кодом {code}. Подробности в журнале.")
                    if warning := progress.delay(monotonic(), config.transport):
                        self.emit("tor", "status", warning)


class TorProofError(ValueError):
    """Reject a negative Tor result separately from a malformed response."""

    def __init__(self, reason: str) -> None:
        super().__init__(REASONS[reason])
        self.incident_reason = reason


def verify_tun(
    tun: int,
    stop: threading.Event,
    *,
    retry: bool = True,
    report: Callable[[str], None] | None = None,
    change: RouteChange | None = None,
) -> AdapterIdentity:
    """Confirm a guarded route with one retry budget across both sides of the probe."""
    route_trace.step(Stage.CHECK, ready=False, web=-1)
    route_trace.mark("tun_routes")
    if stop.is_set():
        raise InterruptedError("Проверка остановлена.")
    check_adapter(tun)
    first: RouteChange | None = None
    delays = (0.5, 1.5) if retry else ()
    attempts = 0
    try:
        while True:
            if change is not None:
                route_trace.tun_event(change.incident_reason)
                if change.incident_reason == "tun_missing":
                    raise change
                if first is None:
                    first = change
                if attempts >= len(delays):
                    raise first
                route_trace.mark("tun_recheck")
                delay = delays[attempts]
                attempts += 1
                route_trace.tun_event(f"retry_{attempts}")
                if report:
                    report(f"Проверка маршрутов Windows · {attempts} из 2")
                if stop.wait(delay):
                    raise InterruptedError("Проверка остановлена.")
                check_adapter(tun)
            if stop.is_set():
                raise InterruptedError("Проверка остановлена.")
            try:
                identity = verify_interfaces()
            except RouteChange as exc:
                change = exc
                continue
            if stop.is_set():
                raise InterruptedError("Проверка остановлена.")
            route_trace.mark("tun_exit")
            route_trace.tun_event("probe")
            if report:
                report("Проверяю выход через Tor Project…")
            try:
                check_route(TOR_CHECK, None, tor_check=True, stop=stop)
            except InterruptedError:
                raise
            except (OSError, ValueError, subprocess.SubprocessError):
                # A dead helper can cause a secondary curl error during the probe.
                check_adapter(tun)
                raise
            check_adapter(tun)
            route_trace.mark("tun_routes")
            try:
                if verify_interfaces() != identity:
                    raise RouteChange("tun_replaced")
            except RouteChange as exc:
                # A valid reply cannot prove the new route. Discard it before retrying.
                route_trace.tun_event("discard")
                change = exc
                continue
            if stop.is_set():
                raise InterruptedError("Проверка остановлена.")
            route_trace.mark("tun_active")
            route_trace.tun_event("recovered" if attempts else "confirmed")
            return identity
    except (InterruptedError, AdapterError):
        raise
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        reason = getattr(exc, "incident_reason", "tun_probe_failed")
        route_trace.failure(exc, reason)
        raise OSError(
            f"Маршрут TOR не подтверждён. {REASONS[reason]} Для прямого доступа откройте «Маршрутизация TOR» → «Снять блокировку TOR»."
        ) from exc


def probe_args(url: str, port: int | None, *, tor_check: bool = False) -> list[str]:
    """Construct a bounded curl request with explicit direct or SOCKS routing."""
    proxy = "" if port is None else f"socks5h://127.0.0.1:{port}"
    args = [
        str(system_curl()),
        "--disable",
        "--silent",
        "--show-error",
        "--noproxy",
        "",
        "--proxy",
        proxy,
        "--proto",
        "=http,https",
        "--proto-redir",
        "=http,https",
        "--location",
        "--max-redirs",
        "4",
        "--connect-timeout",
        "22" if port is not None else "8",
        "--max-time",
        "38" if port is not None else "18",
    ]
    if tor_check:
        args.extend(
            (
                "--no-location",
                "--proto",
                "=https",
                "--fail",
                "--max-filesize",
                "8192",
                "--write-out",
                "\\n%{http_code}",
            )
        )
    else:
        args.extend(("--output", "NUL", "--write-out", "%{http_code}\n%{time_total}"))
    return [*args, "--", url]


def check_route(
    url: str, port: int | None, *, tor_check: bool = False, stop: threading.Event | None = None
) -> str:
    """Return a route test result without changing system proxy settings."""
    with subprocess.Popen(
        probe_args(url, port, tor_check=tor_check),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        creationflags=subprocess.CREATE_NO_WINDOW,
    ) as process:
        deadline = monotonic() + (43 if port is not None else 22)
        try:
            while True:
                if stop is not None and stop.is_set():
                    raise InterruptedError("Проверка остановлена.")
                if monotonic() >= deadline:
                    raise TimeoutError("Истекло время проверки соединения.")
                try:
                    stdout, stderr = process.communicate(timeout=0.15)
                    break
                except subprocess.TimeoutExpired:
                    continue
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()
        if process.returncode:
            if tor_check and port is None:
                # Let verify_tun capture helper failure first if curl failed as a result.
                error = OSError(REASONS["tun_probe_failed"])
                setattr(error, "raw_exit", process.returncode)
                raise error
            route_trace.process_exit(process.returncode)
            raise OSError(stderr.strip() or str(process.returncode))
    if tor_check:
        body, _, code = stdout.rpartition("\n")
        try:
            status = json.loads(body)
            if (
                code != "200"
                or not isinstance(status, dict)
                or type(status.get("IsTor")) is not bool
            ):
                raise ValueError
            ip = status.get("IP")
            if not isinstance(ip, str) or "%" in ip:
                raise ValueError
            address = ipaddress.ip_address(ip)
            if not address.is_global or address.is_multicast:
                raise ValueError
        except (ValueError, RecursionError):
            raise TorProofError("tor_exit_invalid") from None
        if not status["IsTor"]:
            raise TorProofError("tor_exit_direct")
        # A system probe is committed only after the second Windows route check.
        if port is not None:
            route_trace.checked(200)
        return f"Tor подтверждён · IP {ip}"
    code, duration = stdout.strip().splitlines()
    route_trace.checked(int(code))
    return f"HTTP {code} · {float(duration):.2f} с"
