"""Observe the lifecycle of one route on its worker thread without parsing its output."""

import threading
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from route_manager import VERSION
from route_manager.component_incident import MAX_STEPS, Environment, Incident, _error
from route_manager.component_status import Stage
from route_manager.route_facts import FAMILY, TRANSPORT, RouteFacts

if TYPE_CHECKING:
    from route_manager.diagnostics import Result
    from route_manager.incident_history import IncidentHistory

_active: ContextVar["Attempt | None"] = ContextVar("route_attempt", default=None)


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
                uuid.uuid4().hex[:16],
                history.session,
                VERSION,
                action,
                simple,
                int(time.time()),
                Environment.current(),
                ((40, 0),),
                route=info,
            )
            history.publish(self.item)
        except (OSError, ValueError, RuntimeError, OverflowError):
            self.item = None

    def update(self, stage: Stage | None = None, *, result: str = "running", **facts: Any) -> None:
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
            if stage is not None and stage != item.stage:
                if len(steps) >= MAX_STEPS:
                    steps = steps[:1] + steps[2:]
                    skipped += 1
                steps = (*steps, (int(stage), elapsed))
            elif info == item.route and result == item.result:
                return
            self.item = replace(
                item, steps=steps, elapsed=elapsed, route=info, result=result, skipped=skipped
            )
            self.history.publish(self.item)
        except (ValueError, TypeError, OSError, RuntimeError, OverflowError):
            self.item = None

    def fail(self, error: BaseException) -> None:
        """Retain the first failure even when a later cleanup step also fails."""
        if self.item is None or not self.item.route or self.item.route.failure:
            return
        if self.item.stage == Stage.READY:
            self.update(Stage.WORK)
            if not self.item:
                return
        domain, code, raw = _error(error)
        self.outcome = (
            "cancelled"
            if isinstance(error, InterruptedError) or (domain == "win32" and code == 1223)
            else "failed"
        )
        self.item = replace(self.item, domain=domain, code=code, raw_exit=raw)
        self.update(failure=int(self.item.stage))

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
            yield
        except Exception as exc:
            self.fail(exc)
            raise
        finally:
            _active.reset(token)
            self.finish(stop is not None and stop.is_set())


def step(stage: Stage, **facts: Any) -> None:
    """Record a stage only when an operation is active on this thread."""
    if attempt := _active.get():
        attempt.update(stage, **facts)


def failure(error: BaseException) -> None:
    """Retain a failure before cleanup can replace the exception."""
    if attempt := _active.get():
        attempt.fail(error)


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
        attempt.update(failure=int(attempt.item.stage))
