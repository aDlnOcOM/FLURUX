"""Validated preferences and anonymous video performance observations."""

import json
import math
from dataclasses import asdict, dataclass, replace

PROFILES = {"normal": "Быстрый отклик", "video": "Плавное видео"}
CONFLUX = {"auto": "Автоматически", "1": "Запросить", "0": "Выключить"}
PRIORITIES = {"throughput": "Пропускная способность", "latency": "Низкая задержка"}


@dataclass(frozen=True, slots=True)
class TorVideo:
    """Keep defaults compatible with the previous Tor and YouTube settings."""

    profile: str = "normal"
    conflux: str = "auto"
    priority: str = "throughput"
    adaptive: bool = False
    maximum: bool = False
    stable: bool = True
    allow_change: bool = False

    def __post_init__(self) -> None:
        if (
            self.profile not in PROFILES
            or self.conflux not in CONFLUX
            or self.priority not in PRIORITIES
            or any(
                type(v) is not bool
                for v in (self.adaptive, self.maximum, self.stable, self.allow_change)
            )
        ):
            raise ValueError("Проверьте параметры производительности Tor.")

    @classmethod
    def read(cls, encoded: str) -> "TorVideo":
        """Ignore a malformed preference without enabling any extra requests."""
        if not encoded or len(encoded) > 512:
            return cls()
        try:
            return cls(**json.loads(encoded))
        except (ValueError, TypeError):
            return cls()

    @classmethod
    def validate_saved(cls, encoded: str) -> None:
        """Require a complete video profile when importing or restoring settings."""
        if encoded == "":
            return
        try:
            if len(encoded) > 512:
                raise ValueError
            obj = json.loads(encoded)
            if not isinstance(obj, dict) or obj.keys() != cls.__dataclass_fields__.keys():
                raise ValueError
            cls(**obj)
        except (ValueError, TypeError, RecursionError) as exc:
            raise ValueError("Проверьте сохранённые параметры производительности Tor.") from exc

    def encode(self) -> str:
        """Return a string for the encrypted settings store."""
        return json.dumps(asdict(self), separators=(",", ":"))

    def with_paths(self, multiple: bool) -> "TorVideo":
        """Use one circuit per stream or let Tor distribute cells with Conflux."""
        return replace(
            self,
            conflux="1" if multiple else "0",
        )

    @property
    def paths_label(self) -> str:
        """Describe the requested configuration separately from measurements."""
        if self.conflux == "auto":
            return "Пути · авто"
        if self.conflux == "0":
            return "Один путь"
        return "Несколько путей" if self.priority == "throughput" else "Conflux · задержка"

    def directives(self) -> list[str]:
        """Leave the ordinary Tor defaults implicit for older external bundles."""
        if self.conflux == "auto" and self.priority == "throughput" and self.profile == "normal":
            return []
        return [f"ConfluxEnabled {self.conflux}", f"ConfluxClientUX {self.priority}"]


def recommended(mbps: float | None) -> str:
    """Estimate a conservative ceiling with 30 percent headroom for a file probe."""
    if mbps is None or not math.isfinite(mbps) or mbps <= 0:
        return "Нет замера"
    for level, threshold in ((2160, 26), (1080, 6.5), (720, 3.25), (480, 1.43)):
        if mbps >= threshold:
            return f"{level}p"
    return "Ниже 480p"
