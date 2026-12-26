"""Build the offline RU network set from a reviewed RIPEstat country-resource-list export."""

import hashlib
import ipaddress
import json
import sys
from datetime import date
from pathlib import Path

SOURCE = "https://stat.ripe.net/data/country-resource-list/data.json?resource=RU&v4_format=prefix"


# This reviewed RIPEstat export does not repeat the requested country in the response.
REVIEWED_RU = "ed51d2c07db1b65088794eb17ff669081544f76ab526bb00c339aa4c55a8271c"


def snapshot(path: Path) -> str:
    """Validate a downloaded export and aggregate adjacent networks without enlarging them."""
    raw = path.read_bytes()
    result = json.loads(raw)
    if result["status"] != "ok" or result["data_call_name"] != "country-resource-list":
        raise ValueError("Expected a RIPEstat country resource list")
    data = result["data"]
    countries = [
        part[key]
        for part in (data, result, result.get("parameters") or {})
        for key in ("resource", "country", "country_code")
        if key in part
    ]
    if any(c != "RU" for c in countries) or (
        not countries and hashlib.sha256(raw).hexdigest() != REVIEWED_RU
    ):
        raise ValueError("Expected an RU export or the exact reviewed RU snapshot")
    stamp = date.fromisoformat(data["query_time"][:10])
    lines = [f"# RIPE NCC / RIPEstat RU {stamp}", f"# {SOURCE}"]
    for version, minimum in ((4, 8), (6, 19)):
        nets = [ipaddress.ip_network(v) for v in data["resources"][f"ipv{version}"]]
        if not 500 < len(nets) < 50000 or any(
            n.version != version or n.prefixlen < minimum or not n.is_global or n.is_multicast
            for n in nets
        ):
            raise ValueError(f"Unexpected IPv{version} export")
        lines.extend(str(n) for n in ipaddress.collapse_addresses(nets))
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    target = Path(__file__).resolve().parents[1] / "src/route_manager/assets/tor-ru.txt"
    target.write_text(snapshot(Path(sys.argv[1])), encoding="ascii", newline="\n")
