"""Check Dev build inputs before Cargo runs. No extra Python packages required."""

import argparse
import ast
import json
import os
import re
import tomllib
from collections.abc import Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TARGET = "x86_64-pc-windows-msvc"
CPU = "x86-64"
FLAGS = re.compile(r"(?:CARGO_(?:TARGET_.+|BUILD|ENCODED)_)?RUSTFLAGS|CL|_CL_", re.I)
UNSAFE = re.compile(r"""(?:^|[\s"'])(?:@|[-/]arch:|[-/]clang:)|target-(?:cpu|feature)\s*=""", re.I)


def check_settings(data: object) -> None:
    """Disallow inherited compilation flags and environment overrides in Cargo files."""
    if isinstance(data, dict):
        for key, value in data.items():
            if key.lower() in {
                "rustflags",
                "rustc",
                "rustc-wrapper",
                "rustc-workspace-wrapper",
                "include",
            } or FLAGS.fullmatch(key):
                raise ValueError(f"Cargo overrides compilation via {key}")
            check_settings(value)
    elif isinstance(data, list):
        for item in data:
            check_settings(item)
    elif isinstance(data, str) and UNSAFE.search(data):
        raise ValueError("Unexpected compilation directive in Cargo configuration")


def preflight(root: Path, env: Mapping[str, str]) -> None:
    """Reject hidden compiler options and response files before tests or packaging."""
    for key, value in env.items():
        if value and (
            FLAGS.fullmatch(key)
            or key.upper() in {"RUSTC", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"}
        ):
            raise ValueError(f"Remove {key} before building")
    core = root / "core"
    folders = {folder / ".cargo" for folder in (core, *core.parents)}
    folders.add(Path(env.get("CARGO_HOME") or Path.home() / ".cargo").resolve())
    for folder in folders:
        for name in ("config", "config.toml"):
            path = folder / name
            if path.is_file():
                with path.open("rb") as stream:
                    check_settings(tomllib.load(stream))
    for script in ("packaging/build_setup.py", "packaging/build_motion.py"):
        nodes = ast.walk(ast.parse((root / script).read_text(encoding="utf-8-sig")))
        if any(
            isinstance(node, ast.Constant)
            and isinstance(node.value, str)
            and UNSAFE.search(node.value)
            for node in nodes
        ):
            raise ValueError(f"Unexpected compiler flags in {script}")
    cmd = (root / "security/Build-Guard.cmd").read_text(encoding="utf-8-sig")
    for line in cmd.splitlines():
        if line.lstrip().lower().startswith(("cl ", "cl.exe ")) and UNSAFE.search(line):
            raise ValueError("Unexpected flags in guard compiler command")


def runtime_versions(root: Path) -> dict[str, str]:
    """Read the resolved self-contained runtime packs, independent of the host runtime."""
    path = (
        root
        / "desktop/src/Flurux.Desktop/bin/Release/net10.0-windows/win-x64/FLURUX.Desktop.deps.json"
    )
    libs = json.loads(path.read_bytes())["libraries"]
    result = {
        name: version
        for key in libs
        for name, version in [key.split("/", 1)]
        if name.startswith("runtimepack.")
    }
    for framework in ("NETCore", "WindowsDesktop"):
        if result.get(f"runtimepack.Microsoft.{framework}.App.Runtime.win-x64") != "10.0.8":
            raise ValueError("Unverified .NET runtime pack")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "runtime"))
    if parser.parse_args().action == "check":
        preflight(ROOT, os.environ)
    else:
        (ROOT / "artifacts/dev/dotnet-runtime.json").write_text(
            json.dumps(runtime_versions(ROOT)), encoding="ascii"
        )
