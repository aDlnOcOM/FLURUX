"""Run the M1 installer cycle with a unique product and isolated per-user destinations."""

import ctypes as ct
import hashlib
import logging
import os
import subprocess
import tempfile
import time
from ctypes import wintypes
from pathlib import Path

from package import BASE, NAMES, OUTPUT, PRODUCT, TITLE, guid, package


def check_launcher(exe: Path, titles: tuple[str, ...] = (TITLE,)) -> None:
    """Open the real setup dialog and cancel it before any MSI operation."""
    ui = ct.WinDLL("user32")
    kernel = ct.WinDLL("kernel32")
    callback = ct.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    ui.EnumWindows.argtypes = [callback, wintypes.LPARAM]
    ui.GetWindowThreadProcessId.argtypes = [wintypes.HWND, ct.POINTER(wintypes.DWORD)]
    ui.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ct.c_int]
    ui.EnumChildWindows.argtypes = [wintypes.HWND, callback, wintypes.LPARAM]
    ui.GetClassNameW.argtypes = [wintypes.HWND, wintypes.LPWSTR, ct.c_int]
    ui.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    settings = subprocess.STARTUPINFO()
    settings.dwFlags = subprocess.STARTF_USESHOWWINDOW
    settings.wShowWindow = subprocess.SW_HIDE
    # Make loader failures visible to the test without a blocking error box.
    mode = kernel.SetErrorMode(0x8003)
    try:
        process = subprocess.Popen(
            [exe], startupinfo=settings, creationflags=subprocess.CREATE_NO_WINDOW
        )
    finally:
        kernel.SetErrorMode(mode)
    cancelled = False
    buttons: set[str] = set()

    @callback
    def read_button(hwnd: int, _: int) -> bool:
        text = ct.create_unicode_buffer(128)
        ui.GetClassNameW(hwnd, text, len(text))
        if text.value == "Button":
            ui.GetWindowTextW(hwnd, text, len(text))
            buttons.add(text.value.replace("&", ""))
        return True

    @callback
    def close_setup(hwnd: int, _: int) -> bool:
        nonlocal cancelled
        owner = wintypes.DWORD()
        ui.GetWindowThreadProcessId(hwnd, ct.byref(owner))
        if owner.value != process.pid:
            return True
        title = ct.create_unicode_buffer(128)
        ui.GetWindowTextW(hwnd, title, len(title))
        if title.value not in titles:
            return True
        # TaskDialog can nest its buttons in DirectUI controls with no dialog IDs.
        buttons.clear()
        ui.EnumChildWindows(hwnd, read_button, 0)
        if len(buttons) >= 2 and buttons.intersection(
            {"Установить", "Восстановить", "Обновить и восстановить"}
        ):
            cancelled = bool(ui.PostMessageW(hwnd, 0x0010, 0, 0))  # WM_CLOSE
        return not cancelled

    try:
        deadline = time.monotonic() + 15
        while not cancelled and process.poll() is None and time.monotonic() < deadline:
            ui.EnumWindows(close_setup, 0)
            time.sleep(0.05)
        if not cancelled:
            status = process.poll()
            reason = "timeout" if status is None else f"exit 0x{status:08X}"
            raise RuntimeError(f"Setup dialog did not open ({reason})")
        if process.wait(timeout=5) != 1602:  # ERROR_INSTALL_USEREXIT
            raise RuntimeError(f"Unexpected setup result: {process.returncode}")
        logging.info(
            "Setup dialog opened with %d buttons and exited on cancel (1602).", len(buttons)
        )
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)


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
    check_launcher(OUTPUT / f"{BASE}-Setup-x64.exe")
    with tempfile.TemporaryDirectory(prefix="FLURUX стенд ", dir=OUTPUT) as temp:
        verify(Path(temp).resolve())
