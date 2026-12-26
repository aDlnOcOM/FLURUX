"""Trust checks and the small parameter-only UAC interface to FLURUX Guard."""

import ctypes as ct
import hashlib
import os
import re
import stat
import subprocess
import uuid
import winreg
from collections.abc import Iterator
from contextlib import contextmanager
from ctypes import wintypes as wt
from pathlib import Path
from threading import Event
from time import monotonic

from route_manager import FOLDER, PRODUCT
from route_manager.component_status import Stage, decode_status
from route_manager.operation_detail import REASONS
from route_manager.pe_image import check_x64
from route_manager.private_files import adv, kernel, ptr
from route_manager.release_pins import ENGINE_FILES, GUARD_HASH, TOR_FILES
from route_manager.session_consent import InstallCheckError
from route_manager.windows import close_handle, elevated_process, process_exit_code, wait_handle

TRUSTED_OWNERS = {
    "S-1-5-18",
    "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
}
kernel.CreateEventW.argtypes = [ptr, wt.BOOL, wt.BOOL, wt.LPCWSTR]
kernel.CreateEventW.restype = wt.HANDLE
kernel.SetEvent.argtypes = [wt.HANDLE]
adv.GetNamedSecurityInfoW.argtypes = [
    wt.LPWSTR,
    ct.c_int,
    wt.DWORD,
    ct.POINTER(ptr),
    ptr,
    ct.POINTER(ptr),
    ptr,
    ct.POINTER(ptr),
]
adv.GetAce.argtypes = [ptr, wt.DWORD, ct.POINTER(ptr)]


def program_files() -> Path:
    """Locate the system-wide 64-bit installation root from HKLM."""
    with winreg.OpenKey(
        winreg.HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion",
        0,
        winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
    ) as key:
        return Path(winreg.QueryValueEx(key, "ProgramFilesDir")[0])


def installed_desktop() -> Path:
    """Read the machine-wide MSI location, including legacy installations."""
    location = ct.create_unicode_buffer(32768)
    size = wt.DWORD(len(location))
    rc = ct.windll.msi.MsiGetProductInfoExW(
        PRODUCT,
        None,
        4,
        "InstallLocation",
        location,
        ct.byref(size),
    )
    if rc == 0 and location.value and Path(location.value).is_absolute():
        return Path(location.value)
    return program_files() / FOLDER


def sid_name(sid: ptr) -> str:
    """Convert a binary SID in a security descriptor to canonical text."""
    out = wt.LPWSTR()
    if not adv.ConvertSidToStringSidW(sid, ct.byref(out)):
        raise ct.WinError(ct.get_last_error())
    try:
        return str(out.value)
    finally:
        kernel.LocalFree(out)


def protected_path(path: Path) -> None:
    """Reject junctions and effective write grants to nonadministrative principals."""
    root = program_files()
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Укажите полный путь к установленному компоненту.")
    custom = not path.is_relative_to(root)
    if custom:
        root = installed_desktop()
        if not path.is_relative_to(root):
            raise ValueError("Требуется защищённый каталог установленного приложения.")
    ancestors = tuple(reversed(root.parents)) if custom else ()
    for part in (
        *ancestors,
        root,
        *(
            root.joinpath(*path.relative_to(root).parts[:i])
            for i in range(1, len(path.relative_to(root).parts) + 1)
        ),
    ):
        if part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ValueError("Ссылки в пути привилегированного компонента запрещены.")
        descriptor, owner, acl = ptr(), ptr(), ptr()
        rc = adv.GetNamedSecurityInfoW(
            str(part), 1, 5, ct.byref(owner), None, ct.byref(acl), None, ct.byref(descriptor)
        )
        if rc:
            raise ct.WinError(rc)
        try:
            if not acl.value or sid_name(owner) not in TRUSTED_OWNERS:
                raise ValueError("Проверьте владельца и права каталога установки.")
            count = ct.c_ushort.from_address(acl.value + 4).value
            for i in range(count):
                ace = ptr()
                if not adv.GetAce(acl, i, ct.byref(ace)) or ace.value is None:
                    raise ct.WinError(ct.get_last_error())
                tag, flags = ct.string_at(ace, 2)
                if flags & 8 or tag == 1:
                    continue
                mask = ct.c_uint32.from_address(ace.value + 4).value
                if tag != 0 or (
                    mask & (0x500D0150 if part in ancestors else 0x500D0156)
                    and sid_name(ptr(ace.value + 8)) not in TRUSTED_OWNERS
                ):
                    raise ValueError(
                        "Права записи привилегированного компонента доступны обычному пользователю."
                    )
        finally:
            kernel.LocalFree(descriptor)


def digest(path: Path) -> str:
    """Calculate the SHA-256 of a complete file."""
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_engine(path: Path, *, privileged: bool = False) -> None:
    """Check the engine and executable libraries against the release records."""
    checksum = digest(path)
    expected = ENGINE_FILES.get(checksum)
    if not expected or expected.get(path.name.lower()) != checksum:
        raise ValueError("Хеш движка отличается от проверенного релиза FLURUX.")
    if privileged:
        protected_path(path)
    for name, checksum in expected.items():
        member = path.parent / name
        if privileged:
            protected_path(member)
        if member != path and digest(member) != checksum:
            raise ValueError("Хеш компонента движка отличается от проверенного релиза.")
        check_x64(member)
    for member in path.parent.iterdir():
        if (
            member.suffix.lower() in (".dll", ".exe", ".asi", ".local")
            and member.name.lower() not in expected
        ):
            raise ValueError("Рядом с движком найден незарегистрированный исполняемый компонент.")


def verify_external(path: Path, name: str, checksum: str = "") -> None:
    """Require a pinned upstream digest, an operator's pin, or a trusted Windows signature."""
    if path.name.lower() != name.lower() + ".exe":
        raise ValueError("Имя исполняемого файла не соответствует выбранному движку.")
    if name in ("sing-box", "xray"):
        check_engine(path)
        return
    check_x64(path)
    expected = TOR_FILES.get(path.name.lower(), checksum)
    if expected:
        if not re.fullmatch(r"[a-fA-F0-9]{64}", expected) or digest(path) != expected.lower():
            raise ValueError("SHA-256 движка отличается от доверенного значения.")
        return
    directory = ct.create_unicode_buffer(32768)
    if not kernel.GetSystemDirectoryW(directory, len(directory)):
        raise ct.WinError(ct.get_last_error())
    powershell = Path(directory.value) / "WindowsPowerShell/v1.0/powershell.exe"
    # The selected path is data, passed via the environment rather than shell text.
    script = "$s=Microsoft.PowerShell.Security\\Get-AuthenticodeSignature -LiteralPath $env:FLURUX_VERIFY_PATH; if ($s.Status -ne 'Valid') { exit 1 }"
    env = dict(
        os.environ, FLURUX_VERIFY_PATH=str(path), PSModulePath=str(powershell.parent / "Modules")
    )
    result = subprocess.run(
        [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
        env=env,
        capture_output=True,
        timeout=30,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if result.returncode:
        raise ValueError(
            "Windows не подтвердила Authenticode. Для неподписанного движка введите доверенный SHA-256 в профиле."
        )


class GuardFileError(ValueError):
    """A failed local check of the shared Guard executable."""

    incident_reason = "guard_files"


def guard_path() -> Path:
    """Locate and verify the installed privileged broker immediately before UAC."""
    exe = program_files() / FOLDER / "Security" / "FluruxGuard.exe"
    if not exe.is_file():
        raise GuardFileError(
            "Установите FLURUX из Setup-x64.exe или откройте установщик и нажмите «Восстановить»."
        )
    try:
        protected_path(exe)
        checksum = digest(exe)
    except (OSError, ValueError) as exc:
        raise GuardFileError(REASONS["guard_files"]) from exc
    if checksum != GUARD_HASH:
        raise GuardFileError(
            "Версия помощника не совпадает с приложением. Обновите или восстановите FLURUX через установщик этого выпуска."
        )
    return exe


class GuardRightsError(OSError):
    """Report a native token check separately from the exit of a network engine."""

    def __init__(self, reason: str, code: int) -> None:
        super().__init__(f"Проверка прав FluruxGuard · Windows {code}. {REASONS[reason]}")
        self.incident_reason = reason
        self.winerror = code


# Only these errors prove a failure before a strategy can run. A Windows
# code returned later by a driver, DNS or an engine is not a shared refusal.
GUARD_FAILURES = (InstallCheckError, GuardFileError, GuardRightsError)


def check_guard_rights(status: int) -> None:
    """Decode only the three native helper preflight failures."""
    stage, code = decode_status(status)
    if stage == Stage.HELPER_TOKEN:
        raise GuardRightsError("guard_token", code)
    if code == 740:
        if stage == Stage.RIGHTS:
            raise GuardRightsError("guard_admin", code)
        if stage == Stage.HELPER_INTEGRITY:
            raise GuardRightsError("guard_integrity", code)


@contextmanager
def guard_session(mode: str, args: list[str], stop: Event) -> Iterator[int]:
    """Wait for verified startup and release the worker on exit or parent death."""
    exe = guard_path()
    nonce = uuid.uuid4().hex
    handles = []
    try:
        for suffix in ("stop", "ready"):
            handle = kernel.CreateEventW(None, True, False, "Local\\FLURUX-" + nonce + "-" + suffix)
            if not handle or ct.get_last_error() == 183:
                if handle:
                    close_handle(handle)
                raise OSError("Не удалось создать уникальное событие Windows.")
            handles.append(handle)
        child = elevated_process(exe, [mode, str(os.getpid()), nonce, *args], exe.parent)
        try:
            deadline = monotonic() + 25
            while not wait_handle(handles[1], 100):
                if wait_handle(child):
                    code = process_exit_code(child)
                    check_guard_rights(code)
                    if mode == "zapret" and len(args) == 7 and code == 50:
                        raise OSError(
                            "В активных правилах нет действия Fake. Выберите штатные повторы в настройках шума."
                        )
                    error = OSError(f"Помощник FLURUX завершился с кодом {code}.")
                    error.winerror = code
                    raise error
                if stop.is_set() or monotonic() > deadline:
                    raise OSError("Запуск помощника прерван.")
            yield child
        finally:
            kernel.SetEvent(handles[0])
            wait_handle(child, 5000)
            close_handle(child)
    finally:
        for handle in handles:
            close_handle(handle)


def unlock_network(*, tor_only: bool = False) -> None:
    """Explicitly remove only the persistent firewall rules owned by FLURUX."""
    exe = guard_path()
    handle = elevated_process(exe, ["tor-unlock" if tor_only else "unlock"], exe.parent)
    try:
        code = process_exit_code(handle) if wait_handle(handle, 15000) else 1460
        check_guard_rights(code)
        if code:
            raise OSError(
                "Не удалось снять сетевую блокировку. Остановите активный TUN и повторите."
            )
    finally:
        close_handle(handle)
