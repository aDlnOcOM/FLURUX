"""Offline parser benchmark for the pinned Windows base. Run in x64 Native Tools."""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from statistics import median
from time import perf_counter

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager import flowseal, flowseal_install  # noqa: E402


def extract_base(archive: Path, root: Path) -> None:
    """Extract only the verified allowlist from the pinned base into a fresh folder."""
    if archive.stat().st_size > flowseal.MAX_ARCHIVE:
        raise ValueError("Unexpected archive size")
    raw = archive.read_bytes()
    if hashlib.sha256(raw).hexdigest() != flowseal.BASE_HASH:
        raise ValueError("Unexpected Flowseal archive")
    tag, files = flowseal_install.contents(raw)
    if tag != flowseal.BASELINE:
        raise ValueError("Unexpected Flowseal version")
    root.mkdir()
    for name, data in files.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
    if not flowseal_install.chat_ready(root):
        raise ValueError("Incomplete base")


def configurations(root: Path) -> list[str]:
    """Compile the production argument builder for the nine fixed offline cases."""
    target = root.parent / "profiles.exe"
    subprocess.run(
        [
            "cl.exe",
            "/nologo",
            "/std:c++17",
            "/O2",
            "/EHsc",
            "/W4",
            "/MT",
            "/DUNICODE",
            "/D_UNICODE",
            f"/Fe:{target}",
            str(ROOT / "tools/profile_engine.cpp"),
            "/link",
            "advapi32.lib",
            "ole32.lib",
            "shell32.lib",
            "bcrypt.lib",
            "fwpuclnt.lib",
            "iphlpapi.lib",
            "ws2_32.lib",
            "uuid.lib",
        ],
        cwd=root.parent,
        stdout=sys.stderr,
        check=True,
        timeout=90,
    )
    text = subprocess.check_output([target, root], cwd=root.parent, timeout=20).decode("utf-16-le")
    return text.splitlines()


def filter_queues(lines: list[str]) -> list[list[str]]:
    """Collapse duplicates and partition the fixed fixture by its complete driver filter."""
    groups: dict[str, list[str]] = {}
    for line in dict.fromkeys(lines):
        prefix, marker, _ = line.partition(" --lua-init=")
        if not marker or not prefix.startswith("--wf-tcp-out="):
            raise ValueError("Missing filter prefix")
        groups.setdefault(prefix, []).append(line)
    return list(groups.values())


@dataclass(frozen=True)
class Batch:
    """One measurement, including all retries and queue overhead."""

    duration_ms: float
    retries: int


def run_batch(root: Path, groups: list[list[str]], workers: int, stop: threading.Event) -> Batch:
    """Validate syntax only. Finish each command before using its filter again."""
    exe = root / "bin/winws2.exe"
    env = {
        key: os.environ[key] for key in ("SystemRoot", "WINDIR", "TEMP", "TMP") if key in os.environ
    }
    env["PATH"] = str(Path(env["SystemRoot"]) / "System32")
    env["__COMPAT_LAYER"] = "RunAsInvoker"

    def run_group(group: list[str]) -> int:
        retries = 0
        try:
            for line in group:
                for attempt in range(3):
                    if stop.is_set():
                        raise InterruptedError
                    with subprocess.Popen(
                        f'"{exe}" --dry-run {line}',
                        executable=exe,
                        cwd=exe.parent,
                        env=env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.STDOUT,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                    ) as child:
                        limit = perf_counter() + 15
                        try:
                            while not stop.is_set():
                                try:
                                    data, _ = child.communicate(timeout=0.1)
                                    break
                                except subprocess.TimeoutExpired:
                                    if perf_counter() >= limit:
                                        raise TimeoutError("Parser did not finish") from None
                            else:
                                raise InterruptedError
                        finally:
                            if child.poll() is None:
                                child.kill()
                                child.communicate()
                    if child.returncode == 0xC0000142 and attempt < 2:
                        retries += 1
                        stop.wait(0.1)
                        continue
                    if child.returncode or b"command line parameters verified" not in data:
                        raise RuntimeError(f"Parser failure {child.returncode}: {data[-360:]!r}")
                    break
        except BaseException:
            stop.set()
            raise
        return retries

    start = perf_counter()
    with ThreadPoolExecutor(max_workers=min(workers, len(groups), os.cpu_count() or 1)) as pool:
        try:
            count = sum(pool.map(run_group, groups))
        except BaseException:
            stop.set()
            raise
    return Batch(round((perf_counter() - start) * 1000, 2), count)


def main() -> None:
    """Run interleaved cold-process parser batches and emit raw timings as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "flowseal-2.0.0"
        extract_base(args.archive, root)
        groups = filter_queues(configurations(root))
        if [len(group) for group in groups] != [3, 3, 3]:
            raise ValueError("Unexpected test matrix")
        stop = threading.Event()
        workers = min(3, os.cpu_count() or 1)
        if workers == 1:
            raise RuntimeError("A parallel comparison needs at least two logical processors")
        results: dict[int, list[Batch]] = {1: [], workers: []}
        run_batch(root, groups, 1, stop)
        for i in range(7):
            for jobs in (1, workers) if i % 2 == 0 else (workers, 1):
                results[jobs].append(run_batch(root, groups, jobs, stop))
        json.dump(
            {
                jobs: {
                    "batch_ms": [r.duration_ms for r in rows],
                    "median_ms": median(r.duration_ms for r in rows),
                    "retries": sum(r.retries for r in rows),
                }
                for jobs, rows in results.items()
            },
            sys.stdout,
            indent=2,
        )


if __name__ == "__main__":
    main()
