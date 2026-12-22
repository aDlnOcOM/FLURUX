"""Build the x64 offline installer with stock CPython 3.12, MSVC and Windows SDK."""

import argparse
import hashlib
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import uuid
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
with (ROOT / "pyproject.toml").open("rb") as project:
    VERSION = tomllib.load(project)["project"]["version"]
RUNTIME_SHA256 = "93584a7bee14bf6b91a03efdbb128419147279a64934fbc95934c9f53e1191e5"
SOURCE = ROOT / "packaging"
# Published Full-STANDALONE 0.9.6-dev (0f2b776). A failed MSI rollback can
# restore these exact files but lose the registration and the cached package.
PREVIOUS_STANDALONE = {
    "oldLauncher": (195584, "43ef53b7910ccb916c5d8c34a564e28cc52ed289b18a3b1d21aeb72ef8219014"),
    "oldDesktop": (64792612, "93a83405674c934dc30c92cb6dd4c087f44914596f2154d278f8ed5aa75f4397"),
    "oldInventory": (94334, "596f0c2a3ac9cad23b082983cfcdb38f0d5c45e528a604931d184d2accb5cdea"),
    "oldArchive": (23767908, "9eed3c3ff1fe43df034ce360196c9ec95472560d77ff55614d0cd5120edea27b"),
    "oldNotes": (8549, "ef95fe658fbe82ec2031454f250b65d443de704caa1348e5b09a3a2d8163b0ff"),
}


def identity() -> str:
    """Accept only the channel, project version, full revision and serial."""
    marker = os.environ.get("FLURUX_BUILD_ID", "")
    if not re.fullmatch(rf"dev-{re.escape(VERSION)}-[0-9a-f]{{40}}-[0-9]{{1,20}}", marker):
        raise ValueError("Use tools/Build-Dev.ps1 to set the build ID")
    return marker


def check_x64(binary: Path) -> None:
    """Verify the PE machine type of every Windows executable before bundling."""
    from route_manager.pe_image import check_x64 as inspect

    inspect(binary)


def icon(target: Path) -> None:
    """Write the same multi-size FLURUX mark for Explorer, Setup and Tk."""

    def chunk(name: bytes, data: bytes) -> bytes:
        return (
            struct.pack(">I", len(data)) + name + data + struct.pack(">I", zlib.crc32(name + data))
        )

    imgs = []
    for size in (16, 32, 48, 64, 128, 256):
        pixels = bytearray()
        for y in range(size):
            pixels.append(0)
            for x in range(size):
                a, b = (x + 0.5) / size, (y + 0.5) / size
                dx = max(0.19 - a, 0, a - 0.81)
                dy = max(0.19 - b, 0, b - 0.81)
                mark = (
                    (0.25 <= a <= 0.39 and 0.23 <= b <= 0.77)
                    or (0.25 <= a <= 0.77 and 0.23 <= b <= 0.36)
                    or (0.25 <= a <= 0.65 and 0.47 <= b <= 0.59)
                )
                pixels.extend(
                    (
                        *((238, 208, 139) if mark else (22, 23, 24)),
                        255 if dx * dx + dy * dy <= 0.185**2 else 0,
                    )
                )
        imgs.append(
            chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(pixels, 9))
            + chunk(b"IEND", b"")
        )
    blobs = [b"\x89PNG\r\n\x1a\n" + png for png in imgs]
    header = bytearray(struct.pack("<HHH", 0, 1, len(blobs)))
    offset = 6 + 16 * len(blobs)
    for size, blob in zip((16, 32, 48, 64, 128, 256), blobs, strict=True):
        header.extend(
            struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(blob), offset)
        )
        offset += len(blob)
    target.write_bytes(header + b"".join(blobs))


def runtime_files(temp: Path, archive: Path) -> dict[Path, Path]:
    """Gather the redistributable runtime without site packages, build tools or user code."""
    if sys.version_info[:2] != (3, 12) or struct.calcsize("P") != 8:
        raise RuntimeError("Build using Windows CPython 3.12 x64.")
    with archive.open("rb") as src:
        if hashlib.file_digest(src, "sha256").hexdigest() != RUNTIME_SHA256:
            raise ValueError("Use the pinned CPython 3.12.16 x64 runtime from the README.")
    with tarfile.open(archive, "r:gz") as bundle:
        for member in bundle:
            rel = Path(member.name)
            if (
                member.isreg()
                and rel.parts[0] == "python"
                and not (
                    {"site-packages", "__pycache__", "test", "tests", "demos"} & set(rel.parts)
                )
                and rel.suffix.lower() not in (".pdb", ".pyc")
            ):
                bundle.extract(member, temp, filter="data")
    base = temp / "python"
    files = {}
    for name in (
        "python.exe",
        "pythonw.exe",
        "python3.dll",
        "python312.dll",
        "vcruntime140.dll",
        "vcruntime140_1.dll",
        "LICENSE.txt",
    ):
        files[Path("runtime") / name] = base / name
    for path in (base / "DLLs").iterdir():
        if path.suffix.lower() in (".dll", ".pyd") and not path.name.startswith(
            ("_test", "_ctypes_test")
        ):
            files[Path("runtime/DLLs") / path.name] = path
    library = temp / "python312.zip"
    skip = {
        "__pycache__",
        "test",
        "tests",
        "site-packages",
        "idlelib",
        "turtledemo",
        "ensurepip",
        "venv",
        "lib2to3",
        "msilib",
        "__phello__",
    }
    with zipfile.ZipFile(library, "w", zipfile.ZIP_DEFLATED) as bundle:
        for folder, dirs, names in os.walk(base / "Lib"):
            dirs[:] = sorted(d for d in dirs if d not in skip)
            for name in sorted(names):
                path = Path(folder) / name
                if path.suffix == ".py" and name not in ("sitecustomize.py", "usercustomize.py"):
                    bundle.write(path, path.relative_to(base / "Lib").as_posix())
    files[Path("runtime/python312.zip")] = library
    paths = temp / "python312._pth"
    paths.write_text("python312.zip\nDLLs\n.\n", encoding="ascii")
    files[Path("runtime/python312._pth")] = paths
    for tree in ("tcl8.6", "tk8.6", "tcl8"):
        for path in sorted((base / "tcl" / tree).rglob("*")):
            rel = path.relative_to(base)
            if path.is_file() and not {"demos", "tests"} & set(rel.parts):
                files[Path("runtime") / rel] = path
    # Isolated CPython looks for DLLs of the interpreter next to pythonw.exe.
    return files


def compile_gui(
    source: Path,
    target: Path,
    ico: Path,
    package: Path | None = None,
    *,
    max_folder: int | None = None,
    inventory: Path | None = None,
    components: bool = False,
) -> None:
    """Compile a statically linked native Windows GUI binary with release resources."""

    def rc_path(p: Path) -> str:
        return p.as_posix().replace('"', '""')

    if (package is None) != (inventory is None):
        raise ValueError("The desktop package and its file inventory must be supplied together.")
    rc = target.with_suffix(".rc")
    description = "Components" if components else "Setup" if package else "Desktop"
    rc.write_text(
        '#include <windows.h>\n1 ICON "'
        + rc_path(ico)
        + '"\n'
        + ('201 RCDATA "' + rc_path(package) + '"\n' if package else "")
        + ('202 RCDATA "' + rc_path(inventory) + '"\n' if inventory else "")
        + (
            f'#define FLURUX_INSTALL_TITLE "Установка FLURUX {VERSION}-dev (x64)"\n'
            f'#define FLURUX_MAINTAIN_TITLE "Обслуживание FLURUX {VERSION}-dev (x64)"\n'
            + '#include "'
            + rc_path(SOURCE / "setup_dialog.rc")
            + '"\n'
            if package
            else ""
        )
        + f'1 VERSIONINFO\n FILEVERSION {VERSION.replace(".", ",")},0\n PRODUCTVERSION {VERSION.replace(".", ",")},0\n FILEOS VOS_NT_WINDOWS32\n FILETYPE VFT_APP\n BEGIN\n BLOCK "StringFileInfo" BEGIN BLOCK "040904B0" BEGIN\n'
        + f'VALUE "FileDescription", "FLURUX {description}\\0"\nVALUE "ProductName", "FLURUX\\0"\nVALUE "FileVersion", "{VERSION}\\0"\nVALUE "ProductVersion", "{VERSION}\\0"\n'
        + f'VALUE "Comments", "{identity()}\\0"\n'
        + 'END END\nBLOCK "VarFileInfo" BEGIN VALUE "Translation", 0x0409, 1200 END\nEND\n',
        encoding="utf-8",
    )
    res = rc.with_suffix(".res")
    subprocess.run(["rc.exe", "/nologo", "/c65001", "/fo", res, rc], check=True)
    subprocess.run(
        [
            "cl.exe",
            "/nologo",
            "/utf-8",
            "/std:c++17",
            "/O2",
            "/W4",
            "/MT",
            "/EHsc",
            "/guard:cf",
            "/DUNICODE",
            "/D_UNICODE",
            "/I" + str(target.parent),
            *(["/DFLURUX_COMPONENTS"] if components else []),
            *(["/FI" + str(target.parent / "dev_pair.h")] if package else []),
            f"/DFLURUX_VERSION_PARTS={VERSION.replace('.', ',')}",
            *([f"/DFLURUX_MAX_FOLDER={max_folder}"] if max_folder is not None else []),
            str(source),
            str(res),
            "/Fo" + str(target.with_suffix(".obj")),
            "/Fe" + str(target),
            "/link",
            "/SUBSYSTEM:WINDOWS",
            "/MANIFEST:EMBED",
            *(["/MANIFESTUAC:level='requireAdministrator' uiAccess='false'"] if components else []),
            "/DYNAMICBASE",
            "/HIGHENTROPYVA",
            "/NXCOMPAT",
            "/DEPENDENTLOADFLAG:0x800",
            "/Brepro",
            "user32.lib",
            "shell32.lib",
            "msi.lib",
            "ole32.lib",
            "oleaut32.lib",
            "advapi32.lib",
            "bcrypt.lib",
            "uuid.lib",
        ],
        check=True,
    )

    manifest = target.with_suffix(".manifest.xml")
    subprocess.run(
        ["mt.exe", "-nologo", f"-inputresource:{target};#1", f"-out:{manifest}"], check=True
    )
    embedded = ET.parse(manifest)
    levels = embedded.findall(".//{*}requestedExecutionLevel")
    if package is None and not any(
        item.get("name") == "Microsoft.Windows.Common-Controls"
        and item.get("version") == "6.0.0.0"
        and item.get("publicKeyToken") == "6595b64144ccf1df"
        and item.get("processorArchitecture") in ("*", "amd64")
        for item in embedded.findall(".//{*}dependentAssembly/{*}assemblyIdentity")
    ):
        raise ValueError("The confirmation dialog requires Common Controls 6")
    expected = "requireAdministrator" if components else "asInvoker"
    if (
        len(levels) != 1
        or levels[0].get("level") != expected
        or levels[0].get("uiAccess") != "false"
    ):
        raise ValueError(f"{target.name} has an unexpected Windows execution level")


def _test_dialog(temp: Path, pair: Path, installer: Path, app: Path, desktop: Path) -> None:
    """Check rollback diagnostics, the consent protocol and the installer dialog."""
    compiler = [
        "cl.exe",
        "/nologo",
        "/utf-8",
        "/std:c++17",
        "/EHsc",
        "/W4",
        "/DUNICODE",
        "/D_UNICODE",
    ]
    trace = temp / "test-diagnostic-trace.exe"
    subprocess.run(
        [
            *compiler,
            str(ROOT / "tests/native/diagnostic_trace.cpp"),
            "/Fe" + str(trace),
            "msi.lib",
            "advapi32.lib",
            "user32.lib",
        ],
        cwd=temp,
        check=True,
    )
    subprocess.run([trace], cwd=temp, check=True, timeout=15)
    consent = temp / "test-session-consent.exe"
    subprocess.run(
        [
            *compiler,
            str(ROOT / "tests/native/session_consent.cpp"),
            "/Fe" + str(consent),
            "advapi32.lib",
            "bcrypt.lib",
        ],
        cwd=temp,
        check=True,
    )
    subprocess.run(
        [
            consent,
            (Path(sys.base_prefix) / "python.exe").resolve(strict=True),
            ROOT / "tests/test_session_consent.py",
        ],
        check=True,
        timeout=35,
    )
    exe = temp / "test-setup-dialog.exe"
    subprocess.run(
        [
            *compiler,
            "/FI" + str(pair),
            str(ROOT / "tests/native/setup_dialog.cpp"),
            "/Fe" + str(exe),
            "user32.lib",
            "shell32.lib",
            "msi.lib",
            "ole32.lib",
            "uuid.lib",
            "gdi32.lib",
            "bcrypt.lib",
            "advapi32.lib",
            "wevtapi.lib",
            "oleaut32.lib",
        ],
        cwd=temp,
        check=True,
    )
    fixture = temp / "folders"
    for label in ("empty", "foreign", "intact", "mixed"):
        (fixture / label).mkdir(parents=True)
    (fixture / "foreign" / "notes.txt").write_text("other", encoding="ascii")
    for label in ("intact", "mixed"):
        folder = fixture / label
        shutil.copyfile(app, folder / "FLURUX.exe")
        if label == "intact":
            shutil.copyfile(desktop, folder / "FLURUX.Desktop.exe")
        else:
            (folder / "FLURUX.Desktop.exe").write_bytes(b"wrong")
    subprocess.run([exe, installer, fixture], cwd=temp, check=True, timeout=45)


def build_setup(
    guard: Path,
    runtime: Path,
    output: Path,
    *,
    test_dialog: bool = False,
    standalone: Path | None = None,
) -> None:
    """Build launcher, runtime MSI and single-file Setup without adding Python packages."""
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        temp = Path(tmp)
        ico = temp / "FLURUX.ico"
        icon(ico)
        helper = temp / "FLURUX-Components.exe"
        compile_gui(SOURCE / "launcher.cpp", helper, ico, components=True)
        # The launcher verifies both fixed helpers independently of the ordinary client.
        pins = []
        for name, path in (("guard", guard), ("components", helper)):
            with path.open("rb") as stream:
                digest = hashlib.file_digest(stream, "sha256").digest()
            values = ",".join(str(byte) for byte in digest)
            pins.append(f"constexpr unsigned long long {name}Size = {path.stat().st_size};")
            pins.append(f"constexpr unsigned char {name}Digest[] = {{{values}}};")
        (temp / "consent_pins.h").write_text("\n".join(pins) + "\n", encoding="ascii")
        app = temp / "FLURUX.exe"
        compile_gui(SOURCE / "launcher.cpp", app, ico)
        files = runtime_files(temp, runtime)
        for filename in ("FLURUX.Desktop.exe", "FLURUX.Core.exe"):
            path = ROOT / "artifacts" / "dev" / "bin" / filename
            if not path.is_file():
                raise FileNotFoundError(f"Run tools/Build-Dev.ps1 first. Missing {filename}")
            files[Path(filename)] = path
        files[Path(helper.name)] = helper
        motion = temp / "RouteMotion.dll"
        subprocess.run([sys.executable, SOURCE / "build_motion.py", motion], check=True)
        files[Path("src/route_manager/assets/RouteMotion.dll")] = motion
        files.update({Path("FLURUX.exe"): app, Path("FLURUX.ico"): ico})
        marker = temp / "build-id.txt"
        marker.write_text(identity(), encoding="ascii")
        files[Path("src/route_manager/build-id.txt")] = marker
        if standalone is not None:
            from offline_bundle import standalone_files

            files.update(standalone_files(standalone, temp, guard))
        hashes = {}
        for rel, path in [*files.items(), (Path("Security/FluruxGuard.exe"), guard)]:
            if path.suffix.lower() in {".exe", ".dll", ".pyd", ".sys"}:
                check_x64(path)
            if path.suffix.lower() in {".exe", ".dll", ".pyd", ".sys"} or rel.parts[0] == "Offline":
                with path.open("rb") as source:
                    hashes[rel.as_posix()] = hashlib.file_digest(source, "sha256").hexdigest()
        components = temp / "build-components.json"
        components.write_text(
            json.dumps({"build_id": identity(), "sha256": hashes}, sort_keys=True), encoding="ascii"
        )
        files[Path("build-components.json")] = components
        spec = importlib.util.spec_from_file_location("build_msi", ROOT / "security/build_msi.py")
        if spec is None or spec.loader is None:
            raise RuntimeError("Missing MSI builder")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        msi = temp / "FLURUX-Desktop-x64.msi"
        paths = [*files, *(p.relative_to(ROOT) for p in (ROOT / "src").rglob("*.py"))]
        paths.extend(p.relative_to(ROOT) for p in (ROOT / "src/route_manager/assets").glob("*.png"))
        paths.extend(
            p.relative_to(ROOT)
            for p in (ROOT / "src/route_manager/extension").iterdir()
            if p.suffix in {".js", ".html"}
        )
        # Win32 MAX_PATH includes the separator, longest relative filename, and terminator.
        max_folder = 258 - max(len(str(p).encode("utf-16le")) // 2 for p in paths)
        pair = temp / "dev_pair.h"
        declarations = ["#define FLURUX_DEV_PAIR 1"]
        package_pins: dict[str, tuple[int, str]] = {}
        if standalone:
            declarations.append("#define FLURUX_PREVIOUS_STANDALONE 1")
            package_pins.update(PREVIOUS_STANDALONE)
        for key, binary in (
            ("launcher", app),
            ("desktop", files[Path("FLURUX.Desktop.exe")]),
            ("devGuard", guard),
        ):
            with binary.open("rb") as stream:
                package_pins[key] = (
                    binary.stat().st_size,
                    hashlib.file_digest(stream, "sha256").hexdigest(),
                )
        for key, (size, checksum) in package_pins.items():
            if not re.fullmatch("[0-9a-f]{64}", checksum):
                raise ValueError(f"Invalid package pin for {key}")
            values = ",".join(str(byte) for byte in bytes.fromhex(checksum))
            declarations.extend(
                (
                    f"constexpr unsigned long long {key}Size={size};",
                    f"constexpr unsigned char {key}Digest[]={{{values}}};",
                )
            )
        pair.write_text("\n".join(declarations) + "\n", encoding="ascii")
        validator = temp / "folder_check.dll"
        subprocess.run(
            [
                "cl.exe",
                "/nologo",
                "/utf-8",
                "/std:c++17",
                "/O2",
                "/W4",
                "/MT",
                "/EHsc",
                "/LD",
                "/guard:cf",
                "/DUNICODE",
                "/D_UNICODE",
                f"/DFLURUX_MAX_FOLDER={max_folder}",
                "/FI" + str(pair),
                str(SOURCE / "folder_check.cpp"),
                "/Fo" + str(temp / "folder_check.obj"),
                "/Fe" + str(validator),
                "/link",
                "/Brepro",
                "/DEPENDENTLOADFLAG:0x800",
                "/DYNAMICBASE",
                "/HIGHENTROPYVA",
                "/NXCOMPAT",
                "msi.lib",
                "bcrypt.lib",
                "shell32.lib",
                "ole32.lib",
                "uuid.lib",
            ],
            cwd=temp,
            check=True,
        )
        inventory = temp / "inventory.bin"
        module.build(guard.resolve(), msi, desktop=files, validator=validator, inventory=inventory)
        installer = temp / "FLURUX-Setup.exe"
        compile_gui(
            SOURCE / "setup.cpp", installer, ico, msi, max_folder=max_folder, inventory=inventory
        )
        # Copy out of the private build directory so a shared release inherits its destination ACL.
        check_x64(installer)
        if test_dialog:
            _test_dialog(temp, pair, installer, app, files[Path("FLURUX.Desktop.exe")])
        shutil.copyfile(components, output.parent / components.name)
        staged = output.with_name("." + uuid.uuid4().hex + ".tmp")
        try:
            shutil.copyfile(installer, staged)
            staged.replace(output)
        finally:
            staged.unlink(missing_ok=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("guard", type=Path)
    parser.add_argument("runtime", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--test-dialog", action="store_true")
    parser.add_argument("--standalone", type=Path)
    opts = parser.parse_args()
    build_setup(
        opts.guard,
        opts.runtime,
        opts.output,
        test_dialog=opts.test_dialog,
        standalone=opts.standalone,
    )
