"""Small, self-contained profiles used by the two-screen Windows interface."""

import json
from dataclasses import asdict, dataclass, replace

from route_manager.config import Settings
from route_manager.flurux_policy import MODE, PRESETS, Policy

ROUTES = {
    "tor": "Браузер со сменой IP",
    "zapret": "YouTube и Discord",
    "both": "Браузер + YouTube и Discord",
}
BRIDGES = {
    "saved": "Как в полном режиме",
    "direct": "Обычное подключение",
    "snowflake": "Встроенный мост Snowflake",
}
PROFILES = ("Автоподбор", *PRESETS)


@dataclass(frozen=True, slots=True)
class SimpleOptions:
    """Preferences specific to Dumb-mode, independent of advanced profile drafts."""

    route: str = "tor"
    bridge: str = "saved"
    profile: str = "Автоподбор"
    voice: bool = True
    quic: bool = True
    watch: bool = False

    @classmethod
    def read(cls, raw: str) -> "SimpleOptions":
        """Read the optional preferences, including settings from earlier releases."""
        try:
            options = cls(**json.loads(raw))
            if (
                options.route in ROUTES
                and options.bridge in BRIDGES
                and options.profile in PROFILES
                and all(isinstance(v, bool) for v in (options.voice, options.quic, options.watch))
            ):
                return options
        except (TypeError, ValueError):
            pass
        return cls()

    def encode(self) -> str:
        """Return a compact value for the application's encrypted settings."""
        return json.dumps(asdict(self), ensure_ascii=False, separators=(",", ":"))

    def template(self, saved: Settings, region: str, tor: str) -> Settings:
        """Compile an ephemeral profile while preserving saved exclusions and Tor bridges."""
        method, tcp, udp = PRESETS.get(self.profile, ("auto", "10", "4"))
        policy = Policy(
            method=method,
            tcp_limit=tcp,
            udp_limit=udp,
            voice=self.voice,
            quic=self.quic,
            watch=self.watch,
        )
        return replace(
            saved,
            mode=self.route,
            exit_country=region,
            tor=tor,
            transport=saved.transport if self.bridge == "saved" else self.bridge,
            snowflake_bridges=saved.snowflake_bridges if self.bridge == "saved" else "",
            flow_profile=MODE,
            flurux_options=policy.encode(),
            ip_family="both",
            strategy="split",
            noise_profiles="{}",
            target="",
        )
