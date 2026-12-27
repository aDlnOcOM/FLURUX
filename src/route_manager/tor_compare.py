"""In-memory comparison of TOR session, saved preferences and the current editor draft."""

from dataclasses import dataclass

from route_manager.tor_scope import Targets, TorScope
from route_manager.tor_video import PRIORITIES, TorVideo


@dataclass(frozen=True, slots=True)
class RoutePlan:
    """A snapshot of the choices used for one TOR connection."""

    scope: TorScope
    video: TorVideo
    recheck: bool

    @property
    def targets(self) -> Targets:
        """Return only the list that takes part in routing for this mode."""
        if self.scope.mode == "include":
            return self.scope.include
        if self.scope.mode == "exclude":
            return self.scope.exclude
        return Targets()

    def settings(self) -> dict[str, str]:
        """Ignore inactive switches and settings outside the routing editor."""
        values = {
            "Область": self.scope.mode,
            "Пути": self.video.conflux,
            "Приоритет": self.video.priority,
        }
        if self.scope.mode != "local":
            values["Повторная проверка"] = "вкл." if self.recheck else "выкл."
        if self.scope.mode == "exclude":
            values["Домены РФ"] = "вкл." if self.scope.ru_domains else "выкл."
            values["Сети РФ"] = "вкл." if self.scope.ru_ips else "выкл."
        return values

    def description(self) -> str:
        """Explain the requested Conflux mode separately from observations."""
        parts = [self.video.paths_label, PRIORITIES[self.video.priority]]
        switches = [
            f"{k} {v}"
            for k, v in self.settings().items()
            if k not in ("Область", "Пути", "Приоритет")
        ]
        if switches:
            parts.append("   ·   ".join(switches))
        return "\n".join(parts)

    def lists(self) -> str:
        """Keep the text as entered for a local, read-only comparison."""
        if self.scope.mode not in ("include", "exclude"):
            return "В этом режиме списки не используются."
        target = self.targets
        return f"Программы\n{target.programs or '—'}\n\nСайты и сети\n{target.sites or '—'}"

    def differences(self, other: "RoutePlan") -> tuple[str, ...]:
        """Compare list contents even when old and new lists have identical lengths."""
        left, right = self.settings(), other.settings()
        changed = [k for k in left | right if left.get(k) != right.get(k)]
        if self.targets.programs != other.targets.programs:
            changed.append("Программы")
        if self.targets.sites != other.targets.sites:
            changed.append("Сайты и сети")
        return tuple(changed)
