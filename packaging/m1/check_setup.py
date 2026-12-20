"""Run the M1 installer cycle with a unique product and isolated per-user destinations."""

import ctypes as ct
import hashlib
import logging
import os
import subprocess
import tempfile
from pathlib import Path

from package import NAMES, OUTPUT, PRODUCT, TITLE, guid, package


def digest(path: Path) -> bytes:
    """Compute the checksum of an installed file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def verify(root: Path) -> None:
    """Install, check, damage, repair and remove only the redirected test instance."""
    api = ct.WinDLL("msi")
    target = root / "test.msi"
    product = package(target, root)
    code = guid(product)
    if product == PRODUCT or api.MsiQueryProductStateW(code) != -1:
        raise RuntimeError("Expected a unique test product")
    exe = Path(os.environ["SystemRoot"]) / "System32/msiexec.exe"
    directory = root / "local/FLURUX-0.9.0-dev"
    menu = root / "menu" / (TITLE + ".lnk")
    api.MsiSetInternalUI(2, None)
    handle = ct.c_uint()
    if api.MsiOpenPackageExW(str(target), 1, ct.byref(handle)):
        raise RuntimeError("Cannot inspect test package")
    try:
        for action in ("CostInitialize", "TestDir0", "TestDir1", "FileCost", "CostFinalize"):
            if api.MsiDoActionW(handle, action):
                raise RuntimeError(action)
        for name, expected in (("INSTALLDIR", directory), ("ProgramMenuFolder", menu.parent)):
            buffer = ct.create_unicode_buffer(32768)
            length = ct.c_uint(len(buffer))
            if api.MsiGetTargetPathW(handle, name, buffer, ct.byref(length)):
                raise RuntimeError(name)
            if Path(buffer.value) != expected or not expected.resolve().is_relative_to(root):
                raise RuntimeError("Unsafe destination")
    finally:
        api.MsiCloseHandle(handle)

    def phase(*args: str) -> None:
        subprocess.run([exe, *args, "/qn", "/norestart"], check=True, timeout=120)

    def check() -> None:
        if api.MsiQueryProductStateW(code) != 5 or not menu.is_file():
            raise RuntimeError("Missing registration or shortcut")
        for name in NAMES:
            if digest(directory / name) != digest(OUTPUT / "portable" / name):
                raise RuntimeError(name)

    try:
        phase("/i", str(target))
        check()
        logging.info("MSI registered. Both EXE files and menu shortcut present.")
        (directory / NAMES[1]).unlink()
        menu.unlink()
        phase("/i", str(target), "REINSTALL=ALL", "REINSTALLMODE=vamus")
        check()
        logging.info("Repair restored Core and the shortcut.")
        subprocess.run(
            [directory / NAMES[0], "--self-test"],
            env=dict(os.environ, DOTNET_BUNDLE_EXTRACT_BASE_DIR=str(root / "extract")),
            check=True,
            timeout=45,
            creationflags=subprocess.CREATE_NO_WINDOW,
        )
        logging.info("Installed desktop and Core completed a local test.")
        marker = directory / "external-marker.txt"
        marker.write_text("keep", encoding="ascii")
    finally:
        if api.MsiQueryProductStateW(code) == 5:
            phase("/x", code)
    if api.MsiQueryProductStateW(code) != -1 or menu.exists():
        raise RuntimeError("Incomplete unregistration")
    if set(directory.iterdir()) != {marker} or marker.read_text(encoding="ascii") != "keep":
        raise RuntimeError("Unexpected files after removal")
    logging.info("Removed test registration, both binaries and link. Marker preserved.")


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    with tempfile.TemporaryDirectory(prefix="FLURUX стенд ", dir=OUTPUT) as temp:
        verify(Path(temp).resolve())
