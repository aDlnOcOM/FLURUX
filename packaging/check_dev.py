"""Verify the final release executable and its extracted runtime without installing it."""

import ctypes as ct
import hashlib
import json
import logging
import msilib
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import replace
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packaging/m1"))
sys.path.insert(0, str(ROOT / "src"))

from check_setup import check_launcher  # noqa: E402

from route_manager import FOLDER, PRODUCT, VERSION, readiness  # noqa: E402
from route_manager.config import load_settings, save_settings  # noqa: E402
from route_manager.tor_ru import MANIFEST_SHA256, read_snapshot  # noqa: E402
from route_manager.tor_scope import TorScope  # noqa: E402
from route_manager.tor_video import TorVideo  # noqa: E402


def extract(setup: Path, root: Path) -> Path:
    """Read the MSI and its cabinet directly without executing installer actions."""
    msi = root / "preview.msi"
    subprocess.run([setup, "/extract", msi], check=True, timeout=40)
    db = msilib.OpenDatabase(str(msi), msilib.MSIDBOPEN_READONLY)

    def rows(sql: str, size: int) -> list[tuple[str, ...]]:
        view = db.OpenView(sql)
        view.Execute(None)
        result = []
        while row := view.Fetch():
            result.append(tuple(row.GetString(i + 1) for i in range(size)))
        view.Close()
        return result

    props = {key: value for key, value in rows("SELECT Property,Value FROM Property", 2)}
    if (
        props["ProductCode"] != PRODUCT
        or props["ProductVersion"] != VERSION
        or props["ProductName"] != FOLDER
    ):
        raise ValueError("Wrong release package")
    if set(rows("SELECT Name,Directory_ FROM Shortcut", 2)) != {
        (FOLDER, "DesktopFolder"),
        (FOLDER, "ProgramMenuFolder"),
    }:
        raise ValueError("Wrong shortcut targets")
    dirs = {
        key: (parent, name.split("|")[-1].split(":")[0])
        for key, parent, name in rows("SELECT * FROM Directory", 3)
    }
    components = {
        key: value for key, value in rows("SELECT Component,Directory_ FROM Component", 2)
    }

    def relative(key: str) -> Path:
        if key in ("INSTALLDIR", "flurux_system"):
            if dirs[key][1] != FOLDER:
                raise ValueError("Bad destination")
            return Path()
        parent, name = dirs[key]
        return relative(parent) / name

    api = ct.WinDLL("msi")

    def call(name: str, *args: object) -> None:
        result = getattr(api, name)(*args)
        if result:
            raise OSError(result, name)

    handle, view, record = (ct.c_uint() for _ in range(3))
    cab = root / "payload.cab"
    try:
        call("MsiOpenDatabaseW", str(msi), None, ct.byref(handle))
        call(
            "MsiDatabaseOpenViewW",
            handle,
            "SELECT \x60Data\x60 FROM \x60_Streams\x60 WHERE \x60Name\x60='files.cab'",
            ct.byref(view),
        )
        call("MsiViewExecute", view, 0)
        call("MsiViewFetch", view, ct.byref(record))
        buf = ct.create_string_buffer(65536)
        with cab.open("xb") as out:
            while True:
                size = ct.c_uint(len(buf))
                call("MsiRecordReadStream", record, 1, buf, ct.byref(size))
                if not size.value:
                    break
                out.write(buf.raw[: size.value])
    finally:
        for item in (record, view, handle):
            if item.value:
                api.MsiCloseHandle(item)

    raw = root / "raw"
    raw.mkdir()
    subprocess.run(
        [Path(os.environ["SystemRoot"]) / "System32/expand.exe", "-F:*", cab, raw],
        check=True,
        capture_output=True,
        timeout=90,
    )
    app = root / "FLURUX стенд"
    app.mkdir()
    files = rows("SELECT File,Component_,FileName FROM File", 3)
    for key, component, filename in files:
        target = app / relative(components[component]) / filename.split("|")[-1]
        if not target.resolve().is_relative_to(app) or not (raw / key).resolve().is_relative_to(
            raw
        ):
            raise ValueError("Invalid path")
        target.parent.mkdir(parents=True, exist_ok=True)
        (raw / key).rename(target)
    if any(raw.iterdir()):
        raise ValueError("Extra payload")
    for entry in (
        "FLURUX.exe",
        "FLURUX.Desktop.exe",
        "FLURUX.Core.exe",
        "run.pyw",
        "runtime/tcl/tk8.6/focus.tcl",
        "Security/FluruxGuard.exe",
        "src/route_manager/workspace.py",
    ):
        if not (app / entry).is_file():
            raise ValueError(entry)
    snapshot = read_snapshot(app / "src/route_manager/assets", MANIFEST_SHA256)
    logging.info("Verified installed network data: %s prefixes", len(snapshot.networks))
    logging.info("Extracted and checked %d MSI files", len(files))
    return app


def check_components(app: Path, root: Path) -> None:
    """Run both read-only checks in the extracted app and a deliberately incomplete copy."""
    partial = root / "Проверка компонентов"
    partial.mkdir()
    shutil.copyfile(app / "FLURUX.Core.exe", partial / "FLURUX.Core.exe")
    (partial / "run.pyw").touch()
    (partial / "FLURUX.exe").mkdir()
    for folder in (app, partial):
        expected = {name: readiness._file_state(folder / name) for name in readiness._STARTUP_FILES}
        proc = subprocess.run(
            [folder / "FLURUX.Core.exe", "--component-status"],
            cwd=root,
            check=True,
            timeout=5,
            capture_output=True,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        if json.loads(proc.stdout) != {"version": VERSION, "files": expected}:
            raise ValueError("Rust/Python startup file mismatch")
        if folder == app and set(expected.values()) != {"ready"}:
            raise ValueError("Missing component in preview")
    logging.info("PASS Rust/Python startup status for installed layout and incomplete copy")


def check(setup: Path, root: Path) -> None:
    """Cancel the wizard, then test only an offline user profile."""
    check_launcher(
        setup,
        tuple(f"{label} FLURUX {VERSION} (x64)" for label in ("Установка", "Обслуживание")),
    )
    app = extract(setup, root)
    expected = (app / "src/route_manager/build-id.txt").read_text("ascii")
    if expected != os.environ.get("FLURUX_BUILD_ID", expected) or not expected:
        raise ValueError("Python build ID mismatch")
    metadata = json.loads((app / "build-components.json").read_bytes())
    if metadata["build_id"] != expected or expected.encode("utf-16le") not in setup.read_bytes():
        raise ValueError("Setup build ID mismatch")
    core = subprocess.check_output([app / "FLURUX.Core.exe", "--build-id"], timeout=15, text=True)
    if core.strip() != expected:
        raise ValueError("Core build ID mismatch")
    for path, digest in metadata["sha256"].items():
        binary = (app / path).resolve(strict=True)
        if not binary.is_relative_to(app.resolve()):
            raise ValueError("Unexpected component path")
        with binary.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError(f"Component mismatch: {path}")
    logging.info("Verified build ID %s", expected)
    check_components(app, root)
    full = (app / "src/route_manager/standalone.txt").is_file()
    if ("Full-STANDALONE" in setup.name) != full:
        raise ValueError("Wrong package edition")
    if full:
        subprocess.run(
            [
                app / "runtime/python.exe",
                "-I",
                "-B",
                Path(__file__).with_name("check_offline.py"),
                app,
            ],
            check=True,
            timeout=120,
        )
    local = root / "profile"
    settings = local / FOLDER / "settings.json"
    save_settings(
        settings,
        replace(
            load_settings(settings),
            auto_flow="off",
            setup_history=json.dumps({"app": VERSION, "answers": {}}),
        ),
    )
    env = dict(
        os.environ,
        LOCALAPPDATA=str(local),
        DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(root / "extract"),
        FLURUX_BUILD_ID=expected,
    )
    subprocess.run(
        [app / "FLURUX.Desktop.exe", "--self-test"],
        env=env,
        creationflags=subprocess.CREATE_NO_WINDOW,
        check=True,
        timeout=40,
    )
    integration = (
        ROOT / "desktop/tests/Flurux.Integration/bin/Release/net10.0-windows/Flurux.Integration.dll"
    )
    subprocess.run(
        ["dotnet", integration, app / "FLURUX.Core.exe", setup.parent / "screens", app],
        env=env,
        check=True,
        timeout=150,
    )
    saved = load_settings(settings)
    if saved.dumb_mode != "off" or saved.motion != "reduced" or saved.exit_country != "DE":
        raise ValueError("Dashboard choices were not saved")
    if json.loads(saved.desktop_layout) != {
        "density": "compact",
        "menu": "icons",
        "pins": ["tests"],
    }:
        raise ValueError("Desktop layout was not preserved")
    scope = TorScope.read(saved.tor_scope)
    if (
        scope.mode != "exclude"
        or scope.ru_ips
        or not scope.ru_domains
        or scope.exclude.sites != "saved.example.test"
        or TorVideo.read(saved.tor_video).conflux != "auto"
    ):
        raise ValueError("Saved TOR selection differs from the tested editor state")
    logging.info("Verified stored TOR exclusions and automatic Conflux mode")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    package = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory(dir=package.parent) as folder:
        check(package, Path(folder).resolve())
