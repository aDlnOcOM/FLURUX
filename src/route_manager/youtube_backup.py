"""A separate, user-scoped browser route with no changes to the system proxy."""

import os
import socket
import subprocess
import threading
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field, replace
from pathlib import Path
from queue import Empty, SimpleQueue
from time import monotonic

from route_manager.browser_bridge import ISSUES, BrowserError, BrowserLink, BrowserStatus, listen
from route_manager.component_status import Stage
from route_manager.config import Settings, prepare_tor
from route_manager.diagnostics import cancelled, http_sample, site_types
from route_manager.noise import https_path
from route_manager.playback import QUALITY, Playback
from route_manager.private_files import private_session
from route_manager.profiles import STRATEGIES, Obj, load_profiles, port, validate
from route_manager.route_trace import Attempt, StopSignal
from route_manager.routes import profile_session
from route_manager.runtime import Session, Update
from route_manager.tor_exits import TorExits
from route_manager.tor_video import TorVideo
from route_manager.video_feedback import VideoFeedback
from route_manager.windows import managed_process

MODES = {"off": "Выключено", "confirm": "С подтверждением", "auto": "Автоматически"}
TOR = "tor"
PAGE = "https://www.youtube.com/"
type Recheck = Callable[[threading.Event], bool]


class BackupError(Exception):
    """A display-safe reason that never includes private profile data."""

    def __init__(self, message: str, reason: str = "") -> None:
        super().__init__(message)
        self.incident_reason = reason


def eligible(profile: Obj) -> bool:
    """Accept explicit user-mode SOCKS routes, never DNS, Mesh, relays or system VPNs."""
    kind = profile.get("kind")
    return (
        kind in STRATEGIES
        and not profile.get("system_tun")
        and not profile.get("network_lock")
        and https_path(kind) == "socks"
    )


def selected_profile(path: Path, identifier: str) -> Obj:
    """Resolve exactly one saved ID and reject removed, ambiguous and incompatible routes."""
    matches = [p for p in load_profiles(path) if p["id"] == identifier]
    if len(matches) != 1 or not eligible(matches[0]):
        raise BackupError("Профиль недоступен. Выберите сохранённый профиль SOCKS5.")
    validate(matches[0])
    return matches[0]


def edge_path() -> Path:
    """Locate the installed Edge executable without consulting PATH."""
    for key in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        if root := os.environ.get(key):
            path = Path(root) / "Microsoft/Edge/Application/msedge.exe"
            if path.is_file():
                return path
    raise BackupError("Microsoft Edge не найден. Проверьте установку браузера.", "edge_missing")


def edge_args(exe: Path, folder: Path, local: int, url: str) -> list[str]:
    """Route the entire dedicated browser profile through one local SOCKS listener."""
    return [
        str(exe),
        f"--user-data-dir={folder}",
        f"--proxy-server=socks5://127.0.0.1:{port(local)}",
        "--proxy-bypass-list=<-loopback>",
        "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
        "--force-webrtc-ip-handling-policy=disable_non_proxied_udp",
        "--disable-quic",
        "--disable-background-networking",
        "--disable-background-mode",
        "--no-first-run",
        "--new-window",
        url,
    ]


@dataclass(frozen=True, slots=True)
class Borrowed:
    """An already running listener. Only the original session may stop it."""

    owner: object = field(repr=False)
    local: int
    stopped: threading.Event = field(repr=False)

    @property
    def operation(self) -> str:
        """Refer only to the owner operation, never the profile identifier."""
        return self.stopped.operation if isinstance(self.stopped, StopSignal) else ""


def _available(local: int) -> None:
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind(("127.0.0.1", local))
        except OSError as error:
            raise BackupError(
                "Порт резерва занят. Проверьте порт SOCKS5 выбранного маршрута.", "port_busy"
            ) from error


@contextmanager
def _tor(
    settings: Settings,
    data: Path,
    stop: threading.Event,
    trace: Attempt | None = None,
    owner: "BackupRun | None" = None,
) -> Iterator[tuple[int, Callable[[], None]]]:
    if trace:
        trace.mark("tor")
    try:
        config = prepare_tor(replace(settings, mode="tor"))
    except (OSError, ValueError) as error:
        if not settings.tor or not Path(settings.tor).is_file():
            raise BackupError(
                "Файл Tor не найден. Восстановите Tor в настройках.", "tor_missing"
            ) from error
        raise BackupError(
            "Проверьте подключение Tor в FLURUX или выберите сохранённый каскад SOCKS5.",
            "tor_config",
        ) from error
    if trace:
        trace.mark("port")
    _available(config.port)
    if trace:
        trace.mark("start")
    events: SimpleQueue[Update] = SimpleQueue()
    session = Session(data, Path(__file__), events)
    if owner is not None:
        session.monitor_tor = True
        owner.tor_session = session
    if settings.exit_country or TorVideo.read(settings.tor_video).profile == "video":
        session.exits = TorExits(settings.exit_country)
    cancelled(stop)
    session.start(None, config, False)
    done = False

    def poll() -> bool:
        nonlocal done
        ready = False
        while True:
            try:
                event = events.get_nowait()
            except Empty:
                return ready
            if event.kind == "done":
                done = True
                raise BackupError("Резервный Tor остановлен. Проверьте мосты и порт.")
            if event.kind == "status" and event.ready:
                ready = True

    def alive() -> None:
        poll()

    try:
        deadline = monotonic() + 90
        while not poll():
            if monotonic() >= deadline:
                raise BackupError("Резервный Tor не подключился за 90 секунд.")
            if stop.wait(0.1):
                raise InterruptedError
        yield config.port, alive
    finally:
        session.stop.set()
        while not done:
            if events.get().kind == "done":
                break


class BackupRun:
    """Hold one independent or borrowed tunnel until its last dedicated browser exits."""

    def __init__(
        self,
        data: Path,
        settings: Settings,
        *,
        borrowed: Borrowed | None = None,
        recheck: Recheck | None = None,
        expected: Obj | None = None,
        check_only: bool = False,
        player_only: bool = False,
        feedback: VideoFeedback | None = None,
    ) -> None:
        self.data = data
        self.settings = settings
        self.borrowed = borrowed
        self.recheck = recheck
        self.expected = expected
        self.check_only = check_only
        self.player_only = player_only
        self.feedback = feedback
        self.video_note = ""
        self.last_player: BrowserStatus | None = None
        self.video = TorVideo.read(settings.tor_video)
        self.tor_session: Session | None = None
        self.stop = StopSignal()
        self.lost = StopSignal()
        self.more = threading.Event()
        self.messages: SimpleQueue[str] = SimpleQueue()
        self.quality = int(settings.youtube_quality) if settings.youtube_quality in QUALITY else 0
        self._measured = (self.quality, Playback())
        self._unconfirmed = False
        self.trace = Attempt(None, "browser", "edge")
        self.windows = 0
        self.thread = threading.Thread(target=self._run, name="youtube-backup", daemon=True)

    def _origin(self) -> str:
        events: list[tuple[int, str]] = []
        if self.stop.is_set():
            events.append((self.stop.sequence, "user_stop"))
        if self.lost.is_set():
            events.append((self.lost.sequence, "owner_lost"))
        if self.borrowed and self.borrowed.stopped.is_set():
            owner = self.borrowed.stopped
            events.append((owner.sequence if isinstance(owner, StopSignal) else 0, "owner_stop"))
        if not events:
            return ""
        sequence, origin = min(events)
        self.trace.stopping(origin, sequence)
        return origin

    def _alive(self) -> None:
        origin = self._origin()
        if origin == "owner_lost":
            raise BackupError("Связь с основным маршрутом потеряна.", "owner_lost")
        if origin:
            raise InterruptedError

    @contextmanager
    def _resources(self) -> Iterator[ExitStack]:
        """Record the primary error before releasing browser and tunnel resources."""
        with ExitStack() as stack:
            try:
                yield stack
            except InterruptedError:
                try:
                    self._alive()
                except BackupError as error:
                    self.trace.fail(error)
                    raise
                raise
            except Exception as error:
                self.trace.fail(error)
                raise

    def _profile(self) -> Obj:
        profile = selected_profile(self.data / "profiles.dpapi", self.settings.youtube_route)
        if profile != self.expected:
            raise BackupError("Профиль изменился. Снова выберите маршрут для YouTube.")
        return profile

    def _connect(self, stack: ExitStack) -> tuple[int, Callable[[], None]]:
        profile = None if self.settings.youtube_route == TOR else self._profile()
        if self.borrowed:
            if profile and (
                self.borrowed.owner != profile or port(profile["local_port"]) != self.borrowed.local
            ):
                raise BackupError("Активный каскад отличается от сохранённого профиля.")
            return port(self.borrowed.local), self._alive
        if profile is None:
            return stack.enter_context(_tor(self.settings, self.data, self.stop, self.trace, self))
        local = port(profile["local_port"])
        self.trace.mark("port")
        _available(local)
        self.trace.mark("start")
        # No provisioning, group rotation or system changes on an automatic launch.
        alive = stack.enter_context(profile_session(profile, self.data, self.stop))
        return local, alive

    def _check_local(self) -> None:
        self._alive()
        if self.recheck and not self.recheck(self.stop):
            raise BackupError("Локальный сбой YouTube не подтвердился. Резерв не используется.")
        self._alive()

    def _verify(self, local: int, alive: Callable[[], None]) -> None:
        self.trace.mark("page")
        self.trace.update(Stage.CHECK)
        self._alive()
        alive()
        if self.settings.youtube_route != TOR:
            self._profile()
        status, _, _, _ = http_sample(
            PAGE,
            local,
            self.stop,
            follow=False,
            require_body=True,
            content_types=site_types("www.youtube.com"),
            timeout=20,
        )
        if not 200 <= status < 300:
            self.trace.update(web=0)
            raise BackupError(
                "YouTube не ответил через выбранный резерв. Окно не открыто.", "https_no_success"
            )
        self.trace.update(Stage.BROWSER, web=1)
        if not self.windows:
            self._check_local()
        if self.settings.youtube_route != TOR:
            self._profile()
        self._alive()
        alive()

    def _browser(
        self, stack: ExitStack, edge: Path, local: int, alive: Callable[[], None]
    ) -> subprocess.Popen[bytes]:
        self._verify(local, alive)
        folder = stack.enter_context(private_session(self.data / "youtube-sessions"))
        args = edge_args(edge, folder / "profile", local, PAGE)
        self._alive()
        return stack.enter_context(managed_process(args, edge.parent, folder / "browser.log"))

    @property
    def playback(self) -> Playback:
        """Hide stale readings while the player receives a new goal."""
        target, reading = self._measured
        return reading if target == self.quality else Playback()

    def _release_browser(self, link: BrowserLink) -> None:
        try:
            self._unconfirmed = not link.revoke()
        except Exception as error:
            self._unconfirmed = True
            self.trace.cleanup_error(error)
        if self._unconfirmed:
            self.trace.cleanup_error()
        else:
            self.trace.update(Stage.CLEANUP, cleanup="confirmed")

    def _observe_player(self) -> None:
        """Measure an existing tab without connecting or publishing a proxy port."""
        link = BrowserLink(self.settings.youtube_pair, player_only=True)
        link.set_quality(self.quality, adaptive=self.video.adaptive, maximum=self.video.maximum)
        self.messages.put("Ждём расширение FLURUX. Откройте видео в связанном профиле.")
        with listen(link):
            connected = False
            last = 0.0
            while not self.stop.wait(0.2):
                target = self.quality
                link.set_quality(target, adaptive=self.video.adaptive, maximum=self.video.maximum)
                current = link.status()
                if current.state == "watch":
                    if not connected:
                        self.messages.put(
                            "Плеер на основном подключении. Для замера откройте вкладку с видео."
                        )
                        connected = True
                    if self.feedback and current.seen > last:
                        self.video_note = self.feedback.observe(
                            target, current.playback, current.seen
                        )
                        last = current.seen
                self._measured = (target, current.playback)
                self.last_player = current
        self.messages.put("Проверка плеера остановлена.")

    def _regular(self) -> None:
        """Wait for the chosen extension before using a tunnel or applying any rule."""
        self.trace.mark("extension")
        link = BrowserLink(self.settings.youtube_pair)
        with self._resources() as stack:
            self.messages.put("Ждём расширение FLURUX. Откройте связанный профиль браузера.")
            stack.enter_context(listen(link))
            while True:
                self._alive()
                if link.status().state == "ready":
                    break
                self.stop.wait(0.15)
            if self.check_only:
                self.trace.update(Stage.READY, ready=True)
                platform = "Firefox" if link.status().platform == "firefox" else "Chromium"
                self.messages.put(
                    f"Связь с {platform} подтверждена. Туннель и проверка YouTube не запускались."
                )
                return
            self._check_local()
            self.messages.put("Проверяем доступ к YouTube через резерв…")
            local, alive = self._connect(stack)
            self._verify(local, alive)
            link.set_quality(self.quality, adaptive=self.video.adaptive, maximum=self.video.maximum)
            self.trace.mark("rule")
            link.activate(local)
            stack.callback(self._release_browser, link)
            deadline = monotonic() + 45
            previous = ""
            while True:
                self._alive()
                alive()
                target = self.quality
                link.set_quality(target, adaptive=self.video.adaptive, maximum=self.video.maximum)
                status = link.status()
                if status.state == "closed":
                    break
                if status.state == "active":
                    if not self.windows:
                        self.trace.update(Stage.READY, ready=True)
                        self.trace.mark("monitor")
                    self.windows = 1
                    self._measured = (target, status.playback)
                    self.last_player = status
                    platform = "Firefox" if status.platform == "firefox" else "Chromium"
                    label = f"YouTube через резерв · {platform}. Если вкладка была открыта, обновите её."
                    if label != previous:
                        self.messages.put(label)
                        previous = label
                elif self.windows or monotonic() > deadline:
                    raise BrowserError(ISSUES["failed"], "rule_rejected")
                self.stop.wait(0.2)
        if not self._unconfirmed:
            self.messages.put("Резерв YouTube отключён.")

    def _run(self) -> None:
        self.trace.update(Stage.START_ROUTE)
        try:
            if self.player_only:
                self._observe_player()
                return
            if self.check_only:
                self._regular()
                return
            if self.settings.youtube_backup not in ("auto", "confirm"):
                raise BackupError("Резерв YouTube выключен.")
            if self.settings.youtube_opening == "profile":
                self._regular()
                return
            if self.settings.youtube_opening != "edge":
                raise BackupError("Выберите способ открытия YouTube.")
            self.trace.mark("edge")
            edge = edge_path()
            self._check_local()
            with self._resources() as stack:
                local, alive = self._connect(stack)
                browsers: list[tuple[subprocess.Popen[bytes], ExitStack]] = []
                self.more.set()
                while True:
                    self._alive()
                    alive()
                    if self.more.is_set():
                        self.more.clear()
                        with ExitStack() as window:
                            try:
                                process = self._browser(window, edge, local, alive)
                            except (OSError, ValueError, BackupError):
                                if not browsers or self.stop.is_set():
                                    raise
                                self.messages.put("Дополнительное окно открыть не удалось.")
                            else:
                                lease = window.pop_all()
                                stack.callback(lease.close)
                                browsers.append((process, lease))
                    for process, lease in browsers.copy():
                        if process.poll() is not None:
                            lease.close()
                            browsers.remove((process, lease))
                    if not browsers:
                        if not self.windows:
                            raise BackupError("Не удалось открыть отдельное окно Edge.")
                        break
                    if self.windows != len(browsers):
                        self.trace.update(Stage.READY, ready=True)
                        self.windows = len(browsers)
                        self.messages.put(f"YouTube через резерв · окон Edge {self.windows}")
                    if self.stop.wait(0.2):
                        self._alive()
            self.messages.put("Резерв YouTube отключён.")
        except InterruptedError:
            origin = self._origin()
            if not self.windows and not self._unconfirmed:
                self.trace.outcome = "cancelled"
            if not self._unconfirmed:
                self.messages.put(
                    "Основное подключение остановлено. Резерв отключён."
                    if origin == "owner_stop"
                    else "Резерв YouTube отключён."
                    if self.windows
                    else "Подключение резерва отменено."
                )
        except (BackupError, BrowserError) as error:
            self.trace.fail(error)
            self.messages.put(str(error))
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
            self.trace.fail(error)
            self.messages.put("Резерв недоступен. Проверьте профиль, клиент туннеля и порт.")
        except Exception as error:
            self.trace.fail(error)
            raise
        finally:
            if self._unconfirmed:
                self.trace.update(Stage.CLEANUP, cleanup="pending")
                if not self.trace.outcome:
                    self.trace.outcome = "partial"
            self.trace.finish(self._origin() in ("owner_stop", "user_stop"))
            if self.player_only and self.feedback:
                self.feedback.end_sample()
            self.windows = 0
            if self._unconfirmed:
                self.messages.put(
                    "Браузер не подтвердил снятие прокси. Проверьте расширение FLURUX в этом профиле."
                )
