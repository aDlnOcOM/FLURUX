"""Compare a local RIPEstat export to the reviewed snapshot. Never rewrite installed assets."""

import argparse
import hashlib
import ipaddress
import json
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from route_manager.tor_ru import (  # noqa: E402
    SOURCE,
    Manifest,
    Snapshot,
    bundled,
    network,
    read_snapshot,
    snapshot_date,
    strict_object,
)

# This reviewed RIPEstat export does not repeat the requested country in the response.
REVIEWED_RU = "ed51d2c07db1b65088794eb17ff669081544f76ab526bb00c339aa4c55a8271c"


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("Ожидается объект RIPEstat.")
    return value


def _compile(raw: bytes) -> tuple[Manifest, bytes]:
    response = _object(json.loads(raw, object_pairs_hook=strict_object))
    if response.get("status") != "ok" or response.get("data_call_name") != "country-resource-list":
        raise ValueError("Expected a RIPEstat country resource list")
    data = _object(response.get("data"))
    countries = [
        obj[key]
        for obj in (
            data,
            response,
            _object(response.get("parameters", {})),
            _object(data.get("parameters", {})),
        )
        for key in ("resource", "country", "country_code")
        if key in obj
    ]
    digest = hashlib.sha256(raw).hexdigest()
    if any(c != "RU" for c in countries) or (not countries and digest != REVIEWED_RU):
        raise ValueError("Expected an RU export or the exact reviewed RU snapshot")
    stamp = data.get("query_time", "")
    lines = [f"# RIPE NCC / RIPEstat RU {snapshot_date(stamp)}", f"# {SOURCE}"]
    resources = _object(data.get("resources"))
    counts = []
    for version in (4, 6):
        values = resources.get(f"ipv{version}")
        if not isinstance(values, list) or not 500 < len(values) < 50000:
            raise ValueError(f"Нет полного списка IPv{version}.")
        nets = [network(value, version) for value in values]
        collapsed = list(ipaddress.collapse_addresses(nets))
        if not 500 < len(collapsed) < 50000:
            raise ValueError(f"Недостаточно уникальных сетей IPv{version}.")
        # Aggregation can turn two individually valid prefixes into an overly broad range.
        for net in collapsed:
            network(str(net), version)
            lines.append(str(net))
        counts.append(len(collapsed))
    content = ("\n".join(lines) + "\n").encode("ascii")
    return Manifest(
        stamp, digest, hashlib.sha256(content).hexdigest(), counts[0], counts[1]
    ), content


def compile_export(path: Path) -> tuple[Manifest, bytes]:
    """Validate the exact input bytes and return deterministic metadata and list."""
    limit = 16 * 1024 * 1024
    with path.open("rb") as source:
        raw = source.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("Выгрузка превышает 16 МиБ.")
    try:
        return _compile(raw)
    except RecursionError as exc:
        raise ValueError("Слишком глубокая вложенность JSON.") from exc


def snapshot(path: Path) -> str:
    """Return just the prefix file for callers that do not need the review report."""
    return compile_export(path)[1].decode("ascii")


def compare(previous: Snapshot, candidate: Snapshot) -> dict[str, Any]:
    """Show prefix additions and removals per family, including broad new prefixes."""
    report: dict[str, Any] = {
        "previous_date": previous.manifest.query_time,
        "candidate_date": candidate.manifest.query_time,
        "manifest_sha256": hashlib.sha256(candidate.manifest.encode()).hexdigest(),
    }
    for version, limit in ((4, 16), (6, 48)):

        def rows(value: Snapshot) -> tuple[str, ...]:
            pivot = value.manifest.ipv4
            return value.networks[:pivot] if version == 4 else value.networks[pivot:]

        old, new = rows(previous), rows(candidate)
        before, after = set(old), set(new)
        added = [row for row in new if row not in before]
        removed = [row for row in old if row not in after]
        report[f"ipv{version}"] = {
            "before": len(old),
            "after": len(new),
            "added": added,
            "removed": removed,
            "new_broad": [row for row in added if ipaddress.ip_network(row).prefixlen <= limit],
        }
    return report


def review(path: Path, stage: Path | None = None) -> dict[str, Any]:
    """Stage a fully verified pair under a new name, or leave the destination untouched."""
    previous = bundled()
    manifest, content = compile_export(path)
    if snapshot_date(manifest.query_time) < snapshot_date(previous.manifest.query_time):
        raise ValueError("Выгрузка старше базы текущей версии.")
    candidate = Snapshot(manifest, tuple(content.decode("ascii").splitlines()[2:]))
    report = compare(previous, candidate)
    if stage is not None:
        if stage.exists() or stage.is_symlink():
            raise FileExistsError("Выберите новую папку для проверки.")
        with TemporaryDirectory(dir=stage.parent) as work:
            pair = Path(work) / "candidate"
            pair.mkdir()
            (pair / "tor-ru.txt").write_bytes(content)
            (pair / "tor-ru.json").write_bytes(manifest.encode())
            if read_snapshot(pair, report["manifest_sha256"]) != candidate:
                raise ValueError("Результат контрольного чтения не совпал.")
            (pair / "changes.json").write_text(
                json.dumps(report, indent=2) + "\n", encoding="ascii", newline="\n"
            )
            pair.rename(stage)
    return report


def main() -> None:
    """Print the review report without accepting a country override."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument(
        "--stage", type=Path, help="New directory for the candidate and changes.json"
    )
    args = parser.parse_args()
    try:
        report = review(args.export, args.stage)
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    sys.stdout.write(json.dumps(report, indent=2) + "\n")


if __name__ == "__main__":
    main()
