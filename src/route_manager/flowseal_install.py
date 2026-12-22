"""Install authenticated upstream data in the machine-owned Flowseal directory."""

import contextlib
import ctypes as ct
import hashlib
import http.client
import io
import mmap
import msvcrt
import os
import re
import shutil
import struct
import subprocess
import zipfile
from collections.abc import Iterator
from ctypes import wintypes as wt
from pathlib import Path

from route_manager import FOLDER
from route_manager import flowseal as feed
from route_manager.component_status import Stage, encode_status, mark, observe
from route_manager.private_files import Attributes, adv, kernel, ptr
from route_manager.security import guard_path, program_files, protected_path

PROFILE = re.compile(r"general(?: \(([A-Z0-9 ]{1,48})\))?\.bat", re.I)
MEMBER = re.compile(
    r"(?:bin/[a-zA-Z0-9_-]+\.(?:bin|dll|exe|sys)|lua/[\w-]+\.lua|lists/[\w-]+\.txt(?:\.backup)?)",
    re.ASCII,
)
BINARY = {"bin/winws2.exe", "bin/cygwin1.dll", "bin/WinDivert.dll", "bin/WinDivert64.sys"}
NONCE = re.compile(r"[a-f0-9]{32}")
MACROS = {"GameFilterTCP", "GameFilterUDP", "YoutubeWSProfile", "YoutubeWSOptions"}

PACKAGE_ACL = "O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)"
kernel.CreateFileW.argtypes = [
    wt.LPCWSTR,
    wt.DWORD,
    wt.DWORD,
    ct.c_void_p,
    wt.DWORD,
    wt.DWORD,
    wt.HANDLE,
]
kernel.CreateFileW.restype = wt.HANDLE


def folder() -> Path:
    """Return the protected active release directory."""
    return program_files() / FOLDER / "Security" / "flowseal"


def active(parent: Path) -> Path:
    """Prefer an explicit update, otherwise use the read-only MSI release."""
    installed = parent / "flowseal"
    inbox = parent / "flowseal-inbox"
    return inbox if not installed.exists() and inbox.is_dir() else installed


def chat_base(parent: Path) -> Path:
    """Locate the dedicated base or reuse an exact installation of the same release."""
    pinned = parent / "flowseal-2.0.0"
    if pinned.is_dir():
        return pinned
    inbox = parent / "flowseal-inbox"
    return inbox if inbox.is_dir() else parent / "flowseal"


def chat_ready(root: Path) -> bool:
    """Check the pinned release identity before offering a launch."""
    try:
        return (
            installed_version(root) == "2.0.0"
            and (root / "bin" / "winws2.exe").is_file()
            and hashlib.sha256((root / "manifest.txt").read_bytes()).hexdigest()
            == "788d52a9ef77b59dbc48404fa5c5028f2128586bf8ca21723052bd792394452e"
        )
    except OSError:
        return False


def require_pinned_base(parent: Path) -> Path:
    """Locate the exact engine used by FLURUX workload and game-chat profiles."""
    root = chat_base(parent)
    if not chat_ready(root):
        raise ValueError("Откройте меню «База 2.0.0» и выберите «Установить или восстановить».")
    return root


def profile_names(root: Path) -> list[str]:
    """List installed readable profiles in upstream menu order."""
    known = {name: i for i, name in enumerate(feed.STANDARD)}
    names = [
        p.stem for p in (root / "profiles").glob("*.txt") if re.fullmatch("[a-z0-9-]{1,48}", p.stem)
    ]
    return sorted(names, key=lambda name: (known.get(name, 1000), name))


def installed_version(root: Path) -> str:
    """Return the active release number or an empty string for a missing installation."""
    try:
        text = (root / "version.txt").read_text(encoding="ascii").strip()
        feed.version(text)
        return text
    except (OSError, ValueError):
        return ""


def _template(script: str) -> str:
    # Batch scripts are inputs only. Retain the argument section of one upstream start directive.
    pattern = r'(?im)^start\s+"[^"\n]*"\s+/min\s+"%BIN%winws2\.exe"\s+'
    starts = list(re.finditer(pattern, script))
    if len(starts) != 1:
        raise ValueError("Неизвестный формат профиля Flowseal.")
    tail = script[starts[0].end() :].strip().splitlines()
    parts = []
    for index, line in enumerate(tail):
        part = line.strip()
        if not part:
            continue
        continued = part.endswith("^")
        parts.append(part.removesuffix("^").rstrip())
        if not continued:
            if any(v.strip() for v in tail[index + 1 :]):
                raise ValueError("Неподдерживаемая команда после параметров профиля.")
            break
    arguments = " ".join(parts)
    for key, dest in (("%BIN%", "./"), ("%LUA%", "../lua/"), ("%LISTS%", "../lists/")):
        arguments = arguments.replace(key, dest)
    if (
        not arguments.startswith("--wf-")
        or len(arguments) > 24000
        or set(re.findall(r"%(\w+)%", arguments)) - MACROS
        or any(c in arguments for c in "\x00\r\n&|<>^")
        or not arguments.isascii()
    ):
        raise ValueError("Параметры профиля несовместимы с этой версией FLURUX.")
    return arguments


def _youtube(script: str) -> dict[str, bytes]:
    lines = script.splitlines()

    def setting(name: str) -> str:
        prefix = f'set "{name}='
        return next(
            (s[len(prefix) : -1] for s in lines if s.startswith(prefix + "--") and s.endswith('"')),
            "",
        )

    options = setting("YoutubeWSOptions").replace("\\", "/")
    profile = setting("YoutubeWSProfile")
    result = {}
    for name, actions, extra in re.findall(
        r'(?im)^call :youtube_ws_mode ([a-z0-9-]+)(?: "([^"\n]*)")?(?: "([^"\n]*)")?\s*$', script
    ):
        if name not in feed.YOUTUBE:
            continue
        if name != "disabled" and (
            not options or "%YoutubeWSActions%" not in profile or not actions
        ):
            raise ValueError("Неподдерживаемый формат YouTube WS.")
        for suffix, value in (
            ("options", options + " " + extra),
            ("profile", profile.replace("%YoutubeWSActions%", actions)),
        ):
            result[f"ws/{name}-{suffix}.txt"] = (
                value.strip() if name != "disabled" else ""
            ).encode("ascii")
    if len(result) != len(feed.YOUTUBE) * 2:
        raise ValueError("В комплекте отсутствуют режимы YouTube WS.")
    return result


def contents(raw: bytes) -> tuple[str, dict[str, bytes]]:
    """Verify ZIP provenance, then read only recognized data with bounded extraction."""
    mark(Stage.CONTENTS)
    with zipfile.ZipFile(io.BytesIO(raw)) as archive:
        tag = feed.zip_tag(archive)
        mark(Stage.HASH)
        if hashlib.sha256(raw).hexdigest() != feed.expected_hash(tag):
            raise ValueError("Архив не совпадает с официальной контрольной суммой.")
        mark(Stage.CONTENTS)
        result = {}
        total = 0
        for entry in archive.infolist():
            if entry.is_dir():
                continue
            name = entry.filename.partition("/")[2]
            match = PROFILE.fullmatch(name)
            if not (match or MEMBER.fullmatch(name) or name == "service.bat"):
                continue
            if name.startswith("bin/") and not (name in BINARY or name.endswith(".bin")):
                continue
            total += entry.file_size
            if total > 64 * 1024 * 1024 or entry.file_size > 16 * 1024 * 1024:
                raise ValueError("Слишком большой комплект.")
            data = archive.read(entry)
            if match:
                slug = (match[1] or "general").lower().replace(" ", "-")
                name = f"profiles/{slug}.txt"
                data = _template(data.decode("utf-8-sig").replace("\r", "")).encode("ascii")
            elif name == "service.bat":
                result.update(_youtube(data.decode("utf-8-sig").replace("\r", "")))
                continue
            if name.lower() in {s.lower() for s in result}:
                raise ValueError("Повтор имени файла в ZIP.")
            result[name] = data
    if (
        not BINARY.union(
            {
                "profiles/general.txt",
                "lua/zapret-lib.lua",
                "lua/zapret-antidpi.lua",
                "lua/blobs.lua",
                "lists/list-google.txt",
                "lists/list-general.txt",
                "lists/ipset-all.txt",
                "lists/list-exclude.txt",
                "lists/ipset-exclude.txt",
                "ws/disabled-profile.txt",
            }
        )
        <= result.keys()
    ):
        raise ValueError("Неполный комплект Flowseal.")
    result["version.txt"] = tag.encode("ascii")
    result["manifest.txt"] = "".join(
        f"{hashlib.sha256(data).hexdigest()} {name}\n" for name, data in sorted(result.items())
    ).encode("ascii")
    return tag, result


@contextlib.contextmanager
def _lease(parent: Path) -> Iterator[None]:
    handle = kernel.CreateFileW(
        str(parent / "engine.lock"), 0xC0000000, 0, None, 4, 0x04000080, None
    )
    if handle in (None, ct.c_void_p(-1).value):
        raise ct.WinError(ct.get_last_error())
    try:
        yield
    finally:
        kernel.CloseHandle(handle)


def _write_stage(stage: Path, members: dict[str, bytes]) -> None:
    # Set owner and DACL at creation even if the elevated token defaults to its user's SID.
    descriptor = ptr()
    if not adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        PACKAGE_ACL, 1, ct.byref(descriptor), None
    ):
        raise ct.WinError(ct.get_last_error())
    attrs = Attributes(ct.sizeof(Attributes), descriptor, False)
    try:
        directories = {stage, *((stage / name).parent for name in members)}
        for directory in sorted(directories, key=lambda path: len(path.parts)):
            if not kernel.CreateDirectoryW(str(directory), ct.byref(attrs)):
                raise ct.WinError(ct.get_last_error())
        for name, data in members.items():
            handle = kernel.CreateFileW(
                str(stage / name), 0x40000000, 0, ct.byref(attrs), 1, 0x80, None
            )
            if handle in (None, ct.c_void_p(-1).value):
                raise ct.WinError(ct.get_last_error())
            try:
                fd = msvcrt.open_osfhandle(handle, os.O_WRONLY | os.O_BINARY)
            except OSError:
                kernel.CloseHandle(handle)
                raise
            with os.fdopen(fd, "wb") as out:
                out.write(data)
    finally:
        kernel.LocalFree(descriptor)


def _verify_stage(stage: Path, *, pinned: bool) -> None:
    # Guard checks the actual staged images and driver trust before activation.
    check = subprocess.run(
        [guard_path(), "verify-base200" if pinned else "verify-flow", stage],
        timeout=45,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    if check.returncode:
        raise ValueError("Копия пакета не прошла проверку. Предыдущая версия сохранена.")


def activate(root: Path, members: dict[str, bytes], tag: str, *, rollback: bool = False) -> None:
    """Stage all files and restore the prior installation on a failed swap under the lease."""
    stage = root.with_name(root.name + ".stage")
    previous = root.with_name(root.name + ".previous")
    if previous.exists():
        if root.exists():
            shutil.rmtree(previous)
        else:
            previous.rename(root)
    if stage.exists():
        shutil.rmtree(stage)
    old = installed_version(root)
    if old and feed.version(tag) < feed.version(old) and not rollback:
        raise ValueError("Установлена более новая версия Flowseal.")
    try:
        mark(Stage.STAGE_FILES)
        _write_stage(stage, members)
        mark(Stage.CHECK_STAGE)
        _verify_stage(stage, pinned=root.name == "flowseal-2.0.0")
        mark(Stage.ACTIVATE)
        if root.exists():
            root.rename(previous)
        try:
            stage.rename(root)
        except OSError:
            if previous.exists():
                previous.rename(root)
            raise
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    if previous.exists():
        mark(Stage.BACKUP)
        archive = root.with_name(root.name + ".backup")
        if old and feed.version(old) < feed.version(tag):
            if archive.exists():
                shutil.rmtree(archive)
            previous.rename(archive)
        else:
            shutil.rmtree(previous)


def restore_package(root: Path) -> None:
    """Verify the protected backup and activate it while the maintenance lease is held."""
    backup = root.with_name("flowseal.backup")
    tag = installed_version(backup)
    current = installed_version(root)
    if not tag or not current or feed.version(tag) >= feed.version(current):
        raise ValueError("Предыдущая версия недоступна.")
    check = subprocess.run(
        [guard_path(), "verify-flow", backup], timeout=45, creationflags=subprocess.CREATE_NO_WINDOW
    )
    if check.returncode:
        raise ValueError("Сохранённый пакет не прошёл проверку.")
    members = {
        p.relative_to(backup).as_posix(): p.read_bytes() for p in backup.rglob("*") if p.is_file()
    }
    activate(root, members, tag, rollback=True)


def _received_archive(nonce: str) -> bytes:
    with mmap.mmap(
        -1,
        feed.MAX_ARCHIVE + 4,
        tagname="Local\\FLURUX-flow-" + nonce,
        access=mmap.ACCESS_READ,
    ) as packet:
        size = struct.unpack("<I", packet.read(4))[0]
        if not 0 < size <= feed.MAX_ARCHIVE:
            raise ValueError("Неверный размер пакета.")
        return packet.read(size)


def maintenance_result(nonce: str) -> int:
    """Return a stage in the exit status for the desktop, keeping manual repair compatible."""
    if nonce in ("chat-prepare", "flow-prepare"):
        return maintenance(nonce)
    stage = Stage.BEGIN

    def remember(value: Stage) -> None:
        nonlocal stage
        stage = value

    with observe(remember):
        code = maintenance(nonce)
    return encode_status(stage, code)


def maintenance(nonce: str) -> int:
    """Consume an untrusted bounded transfer after isolated MSI launcher validation."""
    interactive = nonce in ("chat-prepare", "flow-prepare")
    pinned = nonce.startswith("chat-")
    if pinned:
        nonce = nonce.removeprefix("chat-")
        if not interactive and nonce != "remove" and not NONCE.fullmatch(nonce):
            return 87
    try:
        mark(Stage.FOLDER)
        root = folder()
        if pinned:
            root = root.with_name("flowseal-2.0.0")
        protected_path(root.parent)
        if not interactive and nonce not in ("remove", "rollback") and not NONCE.fullmatch(nonce):
            return 87
        if nonce not in ("remove", "rollback"):
            # No archive path crosses the elevation boundary. Standalone repair
            # receives no untrusted inputs, not even a URL or a file name.
            mark(Stage.RECEIVE)
            raw = feed.pinned_archive() if interactive else _received_archive(nonce)
            mark(Stage.HASH)
            if (interactive or pinned) and hashlib.sha256(raw).hexdigest() != feed.BASE_HASH:
                return 23
            tag, members = contents(raw)
            if (interactive or pinned) and tag != feed.BASELINE:
                return 23
        mark(Stage.LEASE)
        with _lease(root.parent):
            mark(Stage.TREE)
            for path in (
                root,
                root.with_name(root.name + ".stage"),
                root.with_name(root.name + ".previous"),
                root.with_name(root.name + ".backup"),
            ):
                if path.exists():
                    protected_path(path)
                    for item in path.rglob("*"):
                        protected_path(item)
            if nonce == "remove":
                mark(Stage.REMOVE)
                for path in (
                    root,
                    root.with_name(root.name + ".previous"),
                    root.with_name(root.name + ".stage"),
                    root.with_name(root.name + ".backup"),
                ):
                    if path.exists():
                        shutil.rmtree(path)
            elif nonce == "rollback":
                mark(Stage.ROLLBACK)
                restore_package(root)
            else:
                if (
                    interactive
                    and (active := installed_version(root))
                    and feed.version(active) > feed.version(tag)
                ):
                    return 1638  # ERROR_PRODUCT_VERSION
                activate(root, members, tag)
        return 0
    except (ValueError, KeyError, UnicodeError, zipfile.BadZipFile):
        return 23
    except subprocess.TimeoutExpired:
        return 1460
    except http.client.HTTPException:
        return 31
    except OSError as exc:
        return getattr(exc, "winerror", None) or 31
