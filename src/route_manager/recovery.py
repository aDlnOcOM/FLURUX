"""One-shot permissions for restarts of a running Zapret-FLURUX session."""

import threading
from collections.abc import Callable
from dataclasses import dataclass
from time import monotonic

MODES = {
    "confirm": "С подтверждением",
    "protect": "Беречь Discord",
    "auto": "Автоматически",
}
RESPONSE_SECONDS = 30


@dataclass(frozen=True, slots=True, eq=False)
class RestartRequest:
    """An identity token valid only for one failure in one session."""

    services: str
    confirm: bool
    deadline: float


class RecoveryControl:
    """Serialize changes from Tk and the monitor at the restart decision."""

    def __init__(self, mode: str = "confirm") -> None:
        self._lock = threading.Lock()
        self._mode = mode if mode in MODES else "confirm"
        self._request: RestartRequest | None = None
        self._approved = False
        self._switching = False
        self._outage: Callable[[threading.Event], bool] | None = None
        self._failed_start = False

    def youtube_outage(
        self, *, failed_start: bool = False
    ) -> Callable[[threading.Event], bool] | None:
        """Never reuse a running engine's evidence once that engine has stopped."""
        with self._lock:
            return self._outage if self._failed_start == failed_start else None

    def youtube_failed(
        self, recheck: Callable[[threading.Event], bool], *, failed_start: bool = False
    ) -> None:
        """Keep a declined or failed backup from being retried on every watch tick."""
        with self._lock:
            if self._outage is None:
                self._outage = recheck
                self._failed_start = failed_start

    def youtube_recovered(self) -> None:
        """Invalidate outstanding backup prompts when their local evidence is obsolete."""
        with self._lock:
            self._outage = None

    def configure(self, mode: str) -> bool:
        """Invalidate any previous decision. Return whether a restart has already begun."""
        if mode not in MODES:
            raise ValueError("Выберите режим восстановления.")
        with self._lock:
            if self._mode != mode:
                self._mode = mode
                self._request = None
            return self._switching

    def begin(self, services: str) -> RestartRequest | None:
        """Request permission only for a transition that would stop the shared engine."""
        with self._lock:
            if self._mode == "protect" or self._switching:
                return None
            self._approved = self._mode == "auto"
            self._request = RestartRequest(
                services, not self._approved, monotonic() + RESPONSE_SECONDS
            )
            return self._request

    def _expire(self) -> None:
        if self._request and monotonic() >= self._request.deadline:
            self._request = None

    @property
    def pending(self) -> RestartRequest | None:
        """Return only the live, unanswered request for the window."""
        with self._lock:
            self._expire()
            return None if self._approved else self._request

    def answer(self, request: RestartRequest, accept: bool) -> bool:
        """Ignore a stale click, a second answer or a response from a different session."""
        with self._lock:
            self._expire()
            if self._request is not request or self._approved:
                return False
            if accept:
                self._approved = True
            else:
                self._request = None
            return True

    def approved(self, request: RestartRequest) -> bool:
        """Check permission before revalidating the network."""
        with self._lock:
            self._expire()
            return self._request is request and self._approved

    def commit(self, request: RestartRequest) -> bool:
        """Consume permission once, immediately before releasing the active engine."""
        with self._lock:
            self._expire()
            if self._request is not request or not self._approved:
                return False
            self._request = None
            self._switching = True
            return True

    def cancel(self, request: RestartRequest) -> None:
        """Discard a request after a route change, cancellation or recovery."""
        with self._lock:
            if self._request is request:
                self._request = None

    def ready(self) -> None:
        """End the restart interval once the new or restored method is running."""
        with self._lock:
            self._switching = False
