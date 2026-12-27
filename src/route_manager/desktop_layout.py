"""Validated, per-profile appearance preferences shared by both desktop modes."""

import json
from dataclasses import asdict, dataclass, replace

PINNABLE = (
    "incidents",
    "tests",
    "log",
    "connection",
    "tor-scope",
    "zapret",
    "flurux",
    "cascade",
    "mesh",
    "dns",
)


@dataclass(frozen=True, slots=True)
class DesktopLayout:
    """Store only appearance choices and stable page identifiers."""

    density: str = "normal"
    menu: str = "auto"
    pins: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            self.density not in ("normal", "compact")
            or self.menu not in ("auto", "icons", "labels")
            or len(self.pins) > 3
            or any(page not in PINNABLE for page in self.pins)
            or len(set(self.pins)) != len(self.pins)
        ):
            raise ValueError("Проверьте параметры интерфейса.")

    @classmethod
    def read(cls, raw: str) -> "DesktopLayout":
        """Load an older default or a validated layout from the encrypted profile."""
        if len(raw) > 512:
            raise ValueError("Недопустимый размер настроек интерфейса.")
        data = json.loads(raw)
        if (
            not isinstance(data, dict)
            or data.keys() - {"density", "menu", "pins"}
            or not isinstance(data.get("pins", []), list)
        ):
            raise ValueError("Проверьте сохранённые параметры интерфейса.")
        return cls(
            data.get("density", "normal"), data.get("menu", "auto"), tuple(data.get("pins", []))
        )

    def encode(self) -> str:
        """Return a compact value for the existing settings store."""
        return json.dumps(asdict(self), separators=(",", ":"))

    def edit(self, action: str, value: str) -> "DesktopLayout":
        """Apply one dashboard preference without changing connection settings."""
        if action == "layout-menu":
            return replace(self, menu=value)
        if action == "layout-density":
            return replace(self, density=value)
        if action == "layout-pin" and value in PINNABLE:
            if value in self.pins:
                return replace(self, pins=tuple(page for page in self.pins if page != value))
            return replace(self, pins=(*self.pins, value))
        if action == "layout-reset" and not value:
            return DesktopLayout()
        raise ValueError("Проверьте действие с параметрами интерфейса.")
