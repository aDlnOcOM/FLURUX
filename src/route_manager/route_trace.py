"""Observe the lifecycle of one route on its worker thread without parsing its output."""

import threading
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import replace
from itertools import count
from typing import TYPE_CHECKING, Any

from route_manager import VERSION
from route_manager.component_incident import MAX_STEPS, Environment, Incident, _error
from route_manager.component_status import Stage
from route_manager.operation_detail import Detail, Finding, classify, transfers
from route_manager.route_facts import (
    FAMILY,
    MAX_TUN_EVENTS,
    TOR_PHASES,
    TRANSPORT,
    TUN_EVENTS,
    RouteFacts,
)
from route_manager.security import GUARD_FAILURES, GuardRightsError
from route_manager.tor_access import TorAccessError, TorPackageError

if TYPE_CHECKING:
    from route_manager.diagnostics import Result
    from route_manager.incident_history import IncidentHistory

_active: ContextVar["Attempt | None"] = ContextVar("route_attempt", default=None)
_sequence = count(1)
_signal_lock = threading.Lock()


class StopSignal(threading.Event):
    """Stamp an idempotent request before waking a worker or a dependent browser."""

    def __init__(self) -> None:
        super().__init__()
        self.sequence = 0
        self.origin = ""
        self.operation = uuid.uuid4().hex[:16]

    def set(self) -> None:
        """Keep the first signal even if the user repeats the command."""
        self._signal("user_stop")

    def dependency_lost(self) -> None:
        """Stop dependent work without attributing an engine failure to the user."""
        self._signal("owner_lost")

    def _signal(self, origin: str) -> None:
        with _signal_lock:
            if not self.sequence:
                self.origin = origin
                self.sequence = next(_sequence)
            super().set()


def profile_action(profile: Mapping[str, object]) -> str:
    """Classify a profile without storing its name, peer, address or identifier."""
    kind = str(profile.get("kind", ""))
    if kind.startswith("mesh_"):
        return "mesh"
    if kind.startswith("dns_") or kind in ("doh", "dot"):
        return "dns"
    if kind.startswith("tor_"):
        return "tor"
    if kind == "awg" or profile.get("system_tun"):
        return "vpn"
    return "cascade"


class Attempt:
    """Keep one operation independent of concurrent sessions and follow-up tests."""

    def __init__(
        self,
        history: "IncidentHistory | None",
        action: str,
        purpose: str,
        *,
        simple: bool = False,
        transport: str = "none",
        family: str = "none",
        timeout: int = 0,
        operation: str = "",
        owner: str = "",
    ) -> None:
        self.history = history
        self.start = time.monotonic_ns()
        self.item: Incident | None = None
        self.outcome = ""
        if history is None:
            return
        try:
            info = RouteFacts(
                purpose,
                transport if transport in TRANSPORT else "none",
                family if family in FAMILY else "none",
                timeout=timeout,
            )
            self.item = Incident(
                operation or uuid.uuid4().hex[:16],
                history.session,
                VERSION,
                action,
                simple,
                int(time.time()),
                Environment.current(),
                ((40, 0),),
                route=info,
                detail=Detail(owner_operation_id=owner),
            )
            history.publish(self.item)
        except (OSError, ValueError, RuntimeError, OverflowError):
            self.item = None

    def update(
        self,
        stage: Stage | None = None,
        *,
        result: str = "running",
        detail: Detail | None = None,
        **facts: Any,
    ) -> None:
        """Publish bounded relative timing and categorical facts only."""
        item = self.item
        if item is None or self.history is None or not item.route or item.result != "running":
            return
        try:
            info = replace(item.route, **facts)
            elapsed = min(
                0xFFFFFFFF, max(item.elapsed, (time.monotonic_ns() - self.start) // 1_000_000)
            )
            steps = item.steps
            skipped = item.skipped
            detail = detail or item.detail
            if detail and info.ready and detail.ready_ms is None:
                detail = replace(detail, ready_ms=elapsed)
            if stage is not None and stage != item.stage:
                if len(steps) >= MAX_STEPS:
                    steps = steps[:1] + steps[2:]
                    skipped += 1
                steps = (*steps, (int(stage), elapsed))
            elif info == item.route and result == item.result and detail == item.detail:
                return
            self.item = replace(
                item,
                steps=steps,
                elapsed=elapsed,
                route=info,
                result=result,
                skipped=skipped,
                detail=detail,
            )
            self.history.publish(self.item)
        except (ValueError, TypeError, OSError, RuntimeError, OverflowError):
            self.item = None

    def mark(self, name: str) -> None:
        """Publish the next operation before it starts."""
        if self.item and (d := self.item.detail) and not d.first:
            self.update(detail=replace(d, substage=name))

    def _transfer(self, step: str, result: Finding | None) -> None:
        if self.item and (d := self.item.detail) and not d.first:
            sources = (*d.sources, result) if result and len(d.sources) < 8 else d.sources
            self.update(detail=replace(d, substage=step, sources=sources))

    def stopping(self, origin: str, sequence: int) -> None:
        """Record which request won the race with owner loss."""
        if self.item and (d := self.item.detail) and not d.stop_origin:
            self.update(detail=replace(d, stop_origin=origin, stop_seq=sequence))

    def cleanup_error(self, error: BaseException | None = None) -> None:
        """Keep browser teardown independent from the first exception."""
        if self.item and (d := self.item.detail) and not d.cleanup:
            problem = (
                classify(error, "release", _error(error)[0], "release_unconfirmed")
                if error
                else Finding("release_unconfirmed")
            )
            self.update(Stage.CLEANUP, detail=replace(d, cleanup=problem), cleanup="pending")
            if self.outcome != "failed":
                self.outcome = "partial"

    def fail(self, error: BaseException, reason: str = "") -> None:
        """Retain the first failure even when a later cleanup step also fails."""
        if self.item is None or not self.item.route or self.item.route.failure:
            return
        if self.item.stage == Stage.READY:
            self.update(Stage.WORK)
            if not self.item:
                return
        domain, code, raw = _error(error)
        if isinstance(error, GUARD_FAILURES):
            self.mark("guard_rights" if isinstance(error, GuardRightsError) else "install_check")
            if not self.item:
                return
        elif isinstance(error, (TorAccessError, TorPackageError)):
            self.mark(error.stage)
            if not self.item:
                return
        if self.item.action in ("flurux", "zapret") and domain == "win32" and code == 1275:
            # ERROR_DRIVER_BLOCKED is specific. Never infer this from an exit code or timeout.
            self.mark("driver")
            if not self.item:
                return
            reason = "driver_load_failed"
        detail = self.item.detail
        if detail:
            finding = classify(error, detail.substage, domain, reason)
            detail = detail.failed(
                finding, min(0xFFFFFFFF, (time.monotonic_ns() - self.start) // 1_000_000)
            )
        self.outcome = (
            "cancelled"
            if isinstance(error, InterruptedError) or (domain == "win32" and code == 1223)
            else "failed"
        )
        self.item = replace(self.item, domain=domain, code=code, raw_exit=raw)
        self.update(failure=int(self.item.stage), detail=detail)

    def service(self, name: str, status: str) -> None:
        """Reduce built-in service checks to typed results without retaining the label."""
        if not self.item or not self.item.route:
            return
        score = {"Успешно": 1, "Сбой": 0, "Частично": 2}.get(status)
        if score is None:
            return
        field = {
            "Сайт · YouTube": "youtube",
            "Сайт · Discord": "discord",
            "Голос · STUN": "voice",
        }.get(name)
        if name.startswith("HTTP/3 · "):
            field = "http3"
        if name.startswith("Видео · "):
            field = "video"
        if name.startswith("Сайт · "):
            self.update(web=score if self.item.route.web in (-1, score) else 2)
        if field and self.item and self.item.route:
            old = getattr(self.item.route, field)
            update: dict[str, Any] = {field: score if old in (-1, score) else 2}
            self.update(**update)

    def measured(self, rows: Sequence["Result"]) -> None:
        """Distinguish missing measurements from observed failures."""

        def classify(values: list[bool]) -> int:
            if not values:
                return -1
            return 1 if all(values) else 2 if any(values) else 0

        web = classify([200 <= r.http < 300 for r in rows if r.http is not None])
        video = classify([r.mbps >= 5 for r in rows if r.mbps is not None])
        game = classify([r.cells()[5] == "Да*" for r in rows if r.loss is not None])
        self.update(Stage.CHECK, web=web, video=video, game=game)
        scores = {n for n in (web, video, game) if n != -1}
        if scores:
            self.outcome = "success" if scores == {1} else "failed" if scores == {0} else "partial"
        elif any(r.status in ("Успешно", "Ответ STUN", "Узел доступен", "Доступен") for r in rows):
            self.outcome = "success"
        elif any(
            r.status in ("Ошибка", "Движок не запущен", "Сайт недоступен", "Сбой") for r in rows
        ):
            self.outcome = "failed"
        else:
            self.outcome = "skipped"

    def finish(self, requested: bool = False) -> None:
        """Record the observed worker return, keeping partial cleanup explicit."""
        item = self.item
        if not item or not item.route or item.result != "running":
            return
        route = item.route
        if requested and item.detail and not item.detail.stop_origin:
            self.stopping("user_stop", next(_sequence))
        result = self.outcome or ("cancelled" if requested and not route.ready else "success")
        if result in ("failed", "partial") and not route.failure:
            self.update(failure=int(item.stage))
        self.update(
            None if item.stage == Stage.CLEANUP else Stage.STOP,
            stop="request" if requested else "error" if result == "failed" else "end",
        )
        self.update(
            Stage.CLEANUP, cleanup="returned" if route.cleanup == "unknown" else route.cleanup
        )
        self.update(Stage.FINISHED, result=result)

    @contextmanager
    def watch(self, stop: threading.Event | None = None) -> Iterator[None]:
        """Attach markers to this worker only and propagate all exceptions."""
        token = _active.set(self)
        try:
            self.update(Stage.START_ROUTE)
            with transfers(self._transfer):
                yield
        except Exception as exc:
            if (
                isinstance(exc, InterruptedError)
                and isinstance(stop, StopSignal)
                and stop.origin == "owner_lost"
            ):
                self.fail(exc, "owner_lost")
            else:
                self.fail(exc)
            raise
        finally:
            _active.reset(token)
            if isinstance(stop, StopSignal) and stop.sequence:
                self.stopping(stop.origin, stop.sequence)
                if stop.origin == "owner_lost" and not self.outcome:
                    self.outcome = "cancelled"
            self.finish(stop is not None and stop.is_set())


def step(stage: Stage, **facts: Any) -> None:
    """Record a stage only when an operation is active on this thread."""
    if attempt := _active.get():
        attempt.update(stage, **facts)


def tor_progress(percent: int, tag: str) -> None:
    """Retain only increasing bootstrap milestones and elapsed time for this attempt."""
    attempt = _active.get()
    if not attempt or not attempt.item or not (route := attempt.item.route):
        return
    if not route.bootstrap < percent <= 100:
        return
    ms = min(
        0xFFFFFFFF, max(attempt.item.elapsed, (time.monotonic_ns() - attempt.start) // 1_000_000)
    )
    point = (percent, tag if tag in TOR_PHASES else "", ms)
    attempt.update(Stage.BOOTSTRAP, bootstrap=percent, tor_steps=(*route.tor_steps, point))


def tun_event(key: str) -> None:
    """Keep a bounded sequence of non-identifying TUN observations."""
    attempt = _active.get()
    if (
        key not in TUN_EVENTS
        or not attempt
        or not attempt.item
        or not (route := attempt.item.route)
    ):
        return
    ms = min(
        0xFFFFFFFF, max(attempt.item.elapsed, (time.monotonic_ns() - attempt.start) // 1_000_000)
    )
    events = (*route.tun_events, (key, ms))[-MAX_TUN_EVENTS:]
    if key in ("confirmed", "recovered"):
        attempt.update(tun_events=events, web=1)
    else:
        attempt.update(tun_events=events, ready=False, web=-1)


def mark(name: str) -> None:
    """Describe the current substage only inside a traced worker."""
    if attempt := _active.get():
        attempt.mark(name)


def failure(error: BaseException, reason: str = "") -> None:
    """Retain a failure before cleanup can replace the exception."""
    if attempt := _active.get():
        attempt.fail(error, reason)


def checked(status: int | None) -> None:
    """Retain the HTTP success class without endpoints or response contents."""
    if attempt := _active.get():
        passed = status is not None and 200 <= status < 300
        attempt.update(Stage.CHECK, web=-1 if status is None else int(passed))
        attempt.outcome = "skipped" if status is None else "success" if passed else "failed"


def process_exit(code: int) -> None:
    """Record an unexpected process exit without retaining its command line."""
    if (attempt := _active.get()) and attempt.item:
        if attempt.item.stage == Stage.READY:
            attempt.update(Stage.WORK)
        if not attempt.item or not attempt.item.route or attempt.item.route.failure:
            return
        attempt.item = replace(
            attempt.item, domain="exit", code=code & 0xFFFFFFFF, raw_exit=code & 0xFFFFFFFF
        )
        attempt.outcome = "failed"
        detail = attempt.item.detail
        if detail:
            detail = detail.failed(
                Finding("process_exit", "process_exit", code & 0xFFFFFFFF),
                min(0xFFFFFFFF, (time.monotonic_ns() - attempt.start) // 1_000_000),
            )
        attempt.update(failure=int(attempt.item.stage), detail=detail)
