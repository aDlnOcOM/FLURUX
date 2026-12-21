"""Score HTTPS evidence independently of the Windows engine lifecycle."""

import math
import os
from dataclasses import dataclass, field
from statistics import median

from route_manager.flurux_policy import method_label


def worker_limit(setting: str, sites: int) -> int:
    """Limit concurrent curl processes to the number of independent targets and CPUs."""
    limit = 4 if setting == "auto" else int(setting)
    return min(limit, sites, os.cpu_count() or 1)


def site_name(host: str) -> str:
    """Use service names in summaries without exposing a custom domain in the journal."""
    return {"www.youtube.com": "YouTube", "discord.com": "Discord"}.get(host, "Свой сайт")


@dataclass(frozen=True, slots=True)
class Reply:
    """One bounded HTTPS result, with redirects kept separate from successful pages."""

    status: int
    ms: float | None
    detail: str = ""
    observation: str = ""
    timeout_stage: str = ""

    @property
    def ok(self) -> bool:
        """Require a valid first-byte time and a successful non-redirect response."""
        return (
            200 <= self.status < 300
            and self.ms is not None
            and math.isfinite(self.ms)
            and self.ms >= 0
        )

    @property
    def retryable(self) -> bool:
        """Restrict automatic method changes to transport failures."""
        return self.status == 0 and self.detail in {
            "",
            "curl 7",
            "curl 18",
            "curl 28",
            "curl 35",
            "curl 52",
            "curl 55",
            "curl 56",
        }

    @property
    def redirect(self) -> bool:
        """Return whether the destination asks the client to navigate elsewhere."""
        return self.status in (301, 302, 303, 307, 308)

    @property
    def description(self) -> str:
        """Explain the outcome without guessing why a connection failed."""
        if self.redirect:
            return f"HTTP {self.status} · перенаправление"
        if self.ok:
            return f"HTTP {self.status} · {self.ms:.0f} мс"
        if self.status:
            return f"HTTP {self.status}"
        return self.observation or self.detail or "нет ответа HTTPS"


@dataclass(slots=True)
class WatchPace:
    """Slow repeated background requests until two consecutive healthy rounds."""

    base: int
    level: int = 0
    healthy: int = 0

    @property
    def delay(self) -> int:
        """Return a bounded delay between checks with no effect on manual requests."""
        return min(900, self.base << self.level)

    def pause(self) -> None:
        """Back off after a failed check or a method search, including rollback."""
        self.healthy = 0
        self.level = min(5, self.level + 1)

    def success(self) -> None:
        """Return to the configured interval after sustained recovery."""
        self.healthy = min(2, self.healthy + 1)
        if self.healthy == 2:
            self.level = 0


@dataclass(slots=True)
class Trial:
    """Accumulate one vote per site per round for a single TLS method."""

    method: str
    rounds: list[dict[str, Reply]] = field(default_factory=list)
    fallback: str = ""

    def confirmed(self) -> set[str]:
        """Count a site as stable only when a majority of its requests succeeded."""
        if not self.rounds:
            return set()
        return {
            host
            for host in self.rounds[0]
            if sum(row[host].ok for row in self.rounds) * 2 > len(self.rounds)
        }

    def _timings(self) -> list[float]:
        return [
            reply.ms
            for row in self.rounds
            for reply in row.values()
            if reply.ok and reply.ms is not None
        ]

    def rank(self, previous: str) -> tuple[int, float, float, bool]:
        """Prefer stable coverage, then success rate, lower median TTFB and the incumbent."""
        timings = self._timings()
        attempts = sum(len(row) for row in self.rounds)
        return (
            len(self.confirmed()),
            len(timings) / attempts if attempts else 0.0,
            -median(timings) if timings else -math.inf,
            self.method == previous,
        )

    def summary(self) -> str:
        """Describe how often each site responded and what failed most recently."""
        parts = [method_label(self.method)]
        for host in self.rounds[0] if self.rounds else ():
            replies = [row[host] for row in self.rounds]
            passed = sum(reply.ok for reply in replies)
            failed = next((reply for reply in reversed(replies) if not reply.ok), None)
            part = f"{site_name(host)} {passed}/{len(replies)}"
            if failed:
                part += f" ({failed.description})"
            parts.append(part)
        timings = self._timings()
        if timings:
            parts.append(f"медиана {median(timings):.0f} мс")
        return " · ".join(parts)
