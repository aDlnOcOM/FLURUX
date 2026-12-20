"""Build the isolated FLURUX M1 per-user Windows Installer preview."""

import argparse
import hashlib
import logging
import msilib
import shutil
import subprocess
import tempfile
import uuid
import xml.etree.ElementTree as ET
import zipfile
from msilib import schema, sequence
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
ROOT = SOURCE.parents[1]
OUTPUT = ROOT / "artifacts/m1"
PRODUCT = uuid.UUID("2db50bce-bff1-41a4-b3ee-2104fcc0ab00")
TITLE = "FLURUX 0.9.0-dev"
NAMES = ("FLURUX.Desktop.exe", "FLURUX.Core.exe")
BASE = "FLURUX-0.9.0-dev"


def guid(value: uuid.UUID) -> str:
    """Format an MSI identifier."""
    return "{" + str(value).upper() + "}"


def check_paths(path: Path) -> None:
    """Reject build machine profile and checkout paths in release executables."""
    data = path.read_bytes().lower()
    for folder in (Path.home(), ROOT):
        for value in (str(folder), folder.as_posix()):
            for codec in ("utf-8", "utf-16-le"):
                if value.encode(codec).lower() in data:
                    raise ValueError(f"Local build path found in {path.name}")


def package(target: Path, fixture: Path | None = None) -> uuid.UUID:
    """Create per-user MSI, redirecting both folders for isolated test builds."""
    if not msilib.AMD64:
        raise ValueError("64-bit Python 3.12 is required")
    product = uuid.uuid4() if fixture else PRODUCT
    title = f"{TITLE} QA {product}" if fixture else TITLE
    db = msilib.init_database(str(target), schema, title, guid(product), "0.9.0", "FLURUX")
    msilib.add_tables(db, sequence)
    msilib.add_data(
        db,
        "Property",
        [
            ("INSTALLLEVEL", "1"),
            ("ARPNOMODIFY", "1"),
            ("UpgradeCode", guid(uuid.uuid5(product, "preview-line"))),
        ],
    )
    info = db.GetSummaryInformation(1)
    info.SetProperty(msilib.PID_WORDCOUNT, 10)
    info.Persist()
    feature = msilib.Feature(db, "Preview", title, "Offline test", 1)
    feature.set_current()
    cabinet = msilib.CAB("preview.cab")
    root = msilib.Directory(db, cabinet, None, str(OUTPUT), "TARGETDIR", "SourceDir", 0)
    local = msilib.Directory(db, cabinet, root, ".", "LocalAppDataFolder", ".", 0)
    app = msilib.Directory(db, cabinet, local, ".", "INSTALLDIR", "FLURUXM1|FLURUX-0.9.0-dev", 0)
    msilib.Directory(db, cabinet, root, ".", "ProgramMenuFolder", ".", 0)
    if fixture:
        for index, (key, directory) in enumerate(
            [("LocalAppDataFolder", "local"), ("ProgramMenuFolder", "menu")]
        ):
            path = fixture / directory
            path.mkdir()
            action = f"TestDir{index}"
            msilib.add_data(db, "CustomAction", [(action, 51, key, str(path))])
            for table in ("InstallUISequence", "InstallExecuteSequence"):
                msilib.add_data(db, table, [(action, None, 715 + index)])
    for index, name in enumerate(NAMES):
        component = "preview" + str(index)
        app.start_component(component, feature, 0, name, guid(uuid.uuid5(product, name)))
        file_id = app.add_file(name, str(OUTPUT / "portable" / name))
        if not index:
            msilib.add_data(
                db,
                "Shortcut",
                [
                    (
                        "MenuPreview",
                        "ProgramMenuFolder",
                        "FLURUXM1|" + TITLE,
                        component,
                        f"[#{file_id}]",
                        None,
                        title,
                        None,
                        None,
                        None,
                        1,
                        "INSTALLDIR",
                    )
                ],
            )
    cabinet.commit(db)
    db.Commit()
    return product


def check_manifest(stage: Path) -> None:
    """Require the executable itself to select Common Controls 6 before loading imports."""
    subprocess.run(
        ["mt.exe", "-nologo", "-inputresource:preview.exe;#1", "-out:embedded.xml"],
        cwd=stage,
        check=True,
    )
    manifest = ET.parse(stage / "embedded.xml")
    if not any(
        item.get("name") == "Microsoft.Windows.Common-Controls"
        and item.get("version") == "6.0.0.0"
        and item.get("publicKeyToken") == "6595b64144ccf1df"
        and item.get("processorArchitecture") in ("*", "amd64")
        for item in manifest.findall(".//{*}dependentAssembly/{*}assemblyIdentity")
    ):
        raise ValueError("Setup requires Common Controls 6 for TaskDialogIndirect")
    level = manifest.find(".//{*}requestedExecutionLevel")
    if level is None or level.get("level") != "asInvoker" or level.get("uiAccess") != "false":
        raise ValueError("Setup must run with the current user's rights")


def compile_setup(stage: Path) -> Path:
    """Wrap the prepared preview.msi and check the final executable."""
    msi = stage / "preview.msi"
    (stage / "product.h").write_text(
        f'constexpr wchar_t product[] = L"{guid(PRODUCT)}";\n', encoding="ascii"
    )
    (stage / "preview.rc").write_text('201 RCDATA "preview.msi"\n', encoding="ascii")
    subprocess.run(["rc.exe", "/nologo", "preview.rc"], cwd=stage, check=True)
    subprocess.run(
        [
            "cl.exe",
            "/nologo",
            "/std:c++20",
            "/utf-8",
            "/W4",
            "/O2",
            "/MT",
            "/EHsc",
            "/DUNICODE",
            "/D_UNICODE",
            "/guard:cf",
            "/I.",
            str(SOURCE / "setup.cpp"),
            "preview.res",
            "/Fe:preview.exe",
            "/link",
            "/Brepro",
            "/MANIFEST:EMBED,ID=1",
            "/MANIFESTUAC:level='asInvoker' uiAccess='false'",
            "/SUBSYSTEM:WINDOWS",
            "/DYNAMICBASE",
            "/NXCOMPAT",
            "/DEPENDENTLOADFLAG:0x800",
            "msi.lib",
            "ole32.lib",
            "comctl32.lib",
            "user32.lib",
        ],
        cwd=stage,
        check=True,
    )
    check_manifest(stage)
    check_paths(stage / "preview.exe")
    if msi.read_bytes() not in (stage / "preview.exe").read_bytes():
        raise ValueError("Embedded MSI differs from the verified build")
    return stage / "preview.exe"


def build() -> None:
    """Compile a self-contained bootstrapper and prepare the portable archive."""
    for name in NAMES:
        check_paths(OUTPUT / "portable" / name)
    exe = OUTPUT / f"{BASE}-Setup-x64.exe"
    archive = OUTPUT / f"{BASE}-Portable-x64.zip"
    with tempfile.TemporaryDirectory(dir=OUTPUT) as tmp:
        stage = Path(tmp)
        package(stage / "preview.msi")
        launcher = compile_setup(stage)
        # The temporary build directory has a private ACL. Inherit the destination
        # permissions before publishing so a later build can replace this file.
        staged = OUTPUT / (uuid.uuid4().hex + ".tmp")
        try:
            shutil.copyfile(launcher, staged)
            staged.replace(exe)
        finally:
            staged.unlink(missing_ok=True)
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as output:
        for name in NAMES:
            output.write(OUTPUT / "portable" / name, name)
    with zipfile.ZipFile(archive) as output:
        if output.testzip() or tuple(output.namelist()) != NAMES:
            raise ValueError("Bad portable archive")
    manifest = OUTPUT / "SHA256SUMS.txt"
    manifest.write_text(
        "".join(
            f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}\n" for p in (exe, archive)
        ),
        encoding="ascii",
        newline="\n",
    )
    logging.info("%s", manifest.read_text(encoding="ascii"))


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    build()
