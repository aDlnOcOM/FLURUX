"""Reproduce the cost of preparing profile checks without accessing a network."""

import json
import sys
import threading
from pathlib import Path
from statistics import median
from time import perf_counter
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.config import Settings, ZapretConfig  # noqa: E402
from route_manager.flurux_checks import Checks, service_checks  # noqa: E402
from route_manager.flurux_policy import MODE, Policy  # noqa: E402
from route_manager.flurux_runtime import resolve_sites  # noqa: E402


def scope_timings(size: int, rounds: int = 9) -> dict[str, float]:
    """Measure three monitored sites and a two-family manual run on fixed DNS fixtures."""
    policy = Policy(method="auto", custom=True, target="test.example", include_services=True)
    hosts = tuple(f"s{index}.example" for index in range(size)) + (policy.target,)
    exclusions = tuple(f"10.{index // 256}.{index % 256}.0/24" for index in range(size))
    cfg = ZapretConfig(
        Path("unused"), policy.code(), hosts, excluded_ips=exclusions, adaptive=policy
    )
    settings = Settings(
        mode="zapret",
        flow_profile=MODE,
        flurux_options=policy.encode(),
        domains="\n".join(hosts),
        exclude_ips="\n".join(exclusions),
    )
    checks = Checks(quic=True, family="split")
    stop = threading.Event()
    auto: list[float] = []
    manual: list[float] = []
    with (
        patch("route_manager.probe_scope._lookup", return_value=("192.0.2.4", "2001:db8::4")),
        patch("route_manager.flurux_runtime.route_interface", return_value=1),
        patch("route_manager.flurux_runtime.route_network", return_value=b"test"),
        patch("route_manager.flurux_checks.http3_available", return_value=True),
        patch("route_manager.flurux_checks.http_sample", return_value=(200, 25, None, "HTTP/3")),
    ):
        for _ in range(rounds + 1):
            begin = perf_counter()
            sites = resolve_sites(cfg, stop, lambda _: None)
            middle = perf_counter()
            rows = list(service_checks(settings, checks, stop))
            end = perf_counter()
            if (
                len(sites.addresses) != 3
                or len(rows) != 12
                or any(r.status != "Успешно" for r in rows)
            ):
                raise RuntimeError("Unexpected scope or result in the offline fixture")
            auto.append((middle - begin) * 1000)
            manual.append((end - middle) * 1000)
    return {"auto_ms": round(median(auto[1:]), 3), "manual_ms": round(median(manual[1:]), 3)}


if __name__ == "__main__":
    json.dump({n: scope_timings(n) for n in (0, 100, 2000)}, sys.stdout, indent=2)
