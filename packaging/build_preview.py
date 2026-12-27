"""Assemble a versioned, non-installing desktop for local Windows development."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory

from build_setup import ROOT, VERSION, icon, runtime_files


def build_preview(runtime: Path) -> Path:
    """Stage a complete user-mode desktop without copying profiles or privileged helpers."""
    marker = os.environ.get("FLURUX_BUILD_ID", "")
    if not re.fullmatch(rf"dev-{re.escape(VERSION)}-[a-f0-9]{{40}}-[0-9]{{1,20}}", marker):
        raise ValueError("Run tools/Build-Dev.ps1 without -Stable.")
    root = ROOT / "artifacts/dev"
    desktop = root / "bin/FLURUX.Desktop.exe"
    core = root / "bin/FLURUX.Core.exe"
    revision = subprocess.check_output(
        [core, "--build-id"], text=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW
    ).strip()
    if revision != marker:
        raise ValueError("Core and desktop build IDs differ.")
    destination = root / marker
    if destination.exists():
        raise FileExistsError(destination)
    with TemporaryDirectory(dir=root) as tmp:
        staging = Path(tmp)
        app = staging / "app"
        files = runtime_files(staging, runtime)
        package = Path("src/route_manager")
        for pattern in (
            "*.py",
            "assets/*.png",
            "assets/tor-ru.txt",
            "assets/tor-ru.json",
            "extension/*.js",
            "extension/*.html",
        ):
            for source in (ROOT / package).glob(pattern):
                files[source.relative_to(ROOT)] = source
        for item in (desktop, core, ROOT / "run.pyw"):
            files[Path(item.name)] = item
        for relative, source in files.items():
            target = app / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        icon(app / "FLURUX.ico")
        (app / package / "build-id.txt").write_text(marker, encoding="ascii")
        subprocess.run(
            [
                app / "runtime/python.exe",
                "-I",
                "-B",
                "-c",
                "import sys\n"
                "sys.path.insert(0, 'src')\n"
                "from route_manager import BUILD_ID, PROFILE, FOLDER, gui, workspace\n"
                "from route_manager.tor_scope import ru_networks\n"
                "if BUILD_ID != sys.argv[1] or PROFILE == FOLDER or not ru_networks():\n"
                "    raise SystemExit(12)",
                marker,
            ],
            cwd=app,
            check=True,
            timeout=45,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        app.rename(destination)
    return destination / desktop.name


if __name__ == "__main__":
    sys.stdout.write(str(build_preview(Path(sys.argv[1]))) + "\n")
