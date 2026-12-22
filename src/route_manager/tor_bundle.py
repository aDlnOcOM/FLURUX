"""Install the pinned Tor Expert Bundle in the current user's FLURUX directory."""

import hashlib
import http.client
import shutil
import stat
import tarfile
import tempfile
import threading
import urllib.error
import urllib.request
import uuid
from collections.abc import Callable
from pathlib import Path

from route_manager import offline, route_trace
from route_manager.operation_detail import source_attempt
from route_manager.private_files import private_directory
from route_manager.release_pins import TOR_FILES

VERSION = "16.0.1"
SHA256 = "9eed3c3ff1fe43df034ce360196c9ec95472560d77ff55614d0cd5120edea27b"
SIZE = 23767908
FILE = f"tor-expert-bundle-windows-x86_64-{VERSION}.tar.gz"
URLS = (
    f"https://dist.torproject.org/torbrowser/{VERSION}/{FILE}",
    f"https://archive.torproject.org/tor-package-archive/torbrowser/{VERSION}/{FILE}",
)
HASHES = {
    "tor/tor.exe": TOR_FILES["tor.exe"],
    "tor/pluggable_transports/lyrebird.exe": TOR_FILES["lyrebird.exe"],
    "tor/pluggable_transports/pt_config.json": "3f11d303c30191b3b1d382b9badd882d87fd87550d061f7d25a1b31226fc9b75",
    "data/geoip": "5f0ebc505ad5a5b219f9c053ce6228c837669364349a1a70c236192dd99a1c3d",
    "data/geoip6": "d6bc775efb8f970afacbb702ea0c80dbf9e2add32232afcfe3f376a972503b56",
}
FILES = frozenset(HASHES)


def bundle_issues(root: Path, *, strict_access: bool = False) -> list[str]:
    """Check all five managed files without following redirected directories."""
    issues = []
    for name, expected in HASHES.items():
        path = root
        try:
            for part in ("", *Path(name).parts):
                path = path / part
                info = path.lstat()
                if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                    raise ValueError("ссылка в пути")
            if not stat.S_ISREG(info.st_mode) or info.st_size > 64 * 1024 * 1024:
                raise ValueError("неверный тип или размер")
            with path.open("rb") as source:
                if hashlib.file_digest(source, "sha256").hexdigest() != expected:
                    raise ValueError("изменён")
        except FileNotFoundError:
            issues.append(f"{name} — отсутствует")
        except OSError:
            if strict_access:
                raise
            issues.append(f"{name} — нет доступа")
        except ValueError as exc:
            issues.append(f"{name} — {exc}")
    return issues


def installed_tor(data: Path) -> Path:
    """Return the executable path for the version managed by FLURUX."""
    return data / f"tor-bundle-{VERSION}" / "tor" / "tor.exe"


def install_bundle(data: Path, stop: threading.Event, progress: Callable[[int], None]) -> Path:
    """Download an authenticated archive and atomically publish its required files."""
    route_trace.mark("files")
    exe = installed_tor(data)
    target_root = exe.parents[1]
    if target_root.exists():
        if (
            target_root.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not target_root.is_dir()
        ):
            raise ValueError("Проверьте папку Tor. Выберите обычную папку без ссылок.")
        if not bundle_issues(target_root):
            return exe
    route_trace.mark("write")
    with tempfile.TemporaryDirectory(prefix="tor-download-", dir=data) as temp:
        scratch = Path(temp)
        archive = scratch / "bundle.tar.gz"
        last: Exception | None = None
        local = offline.archive(offline.TOR, SIZE, SHA256)
        if local:
            if stop.is_set():
                raise InterruptedError("Установка отменена.")
            archive = local
            progress(100)
        for url in () if local else URLS:
            route_trace.mark("source")
            if stop.is_set():
                raise InterruptedError("Загрузка отменена.")
            try:
                with (
                    source_attempt() as transfer,
                    urllib.request.urlopen(url, timeout=10) as response,
                ):
                    total = 0
                    checksum = hashlib.sha256()
                    percent = -1
                    transfer.step = "write"
                    with archive.open("wb") as out:
                        while True:
                            transfer.step = "receive"
                            chunk = response.read1(256 * 1024)
                            if not chunk:
                                transfer.step = "write"
                                break
                            if stop.is_set():
                                raise InterruptedError("Загрузка отменена.")
                            transfer.step = "size"
                            total += len(chunk)
                            if total > SIZE:
                                raise ValueError("Размер архива Tor отличается от ожидаемого.")
                            transfer.step = "write"
                            out.write(chunk)
                            checksum.update(chunk)
                            current = total * 100 // SIZE
                            if current != percent:
                                progress(current)
                                percent = current
                    transfer.step = "size"
                    if total != SIZE:
                        raise ValueError("Размер архива Tor отличается от ожидаемого.")
                    transfer.step = "digest"
                    if checksum.hexdigest() != SHA256:
                        raise ValueError("Не удалось подтвердить SHA-256 официального архива Tor.")
                break
            except (
                urllib.error.URLError,
                TimeoutError,
                ConnectionError,
                http.client.HTTPException,
            ) as error:
                if transfer.step not in ("connect", "receive"):
                    raise
                last = error
                continue
        else:
            if not local:
                if last:
                    route_trace.failure(last)
                raise OSError(
                    "Оба сервера Tor Project недоступны. Повторите загрузку или укажите tor.exe из распакованного Tor Expert Bundle 16.0.1 в настройках."
                ) from last
        route_trace.mark("unpack")
        # The bundle outlives the temporary download folder. Give new files
        # the actual user's SID, including on a restricted administrator desktop.
        stage = private_directory(scratch / "unpacked")
        found = set()
        with tarfile.open(archive, mode="r:gz") as bundle:
            for item in bundle:
                if stop.is_set():
                    raise InterruptedError("Загрузка отменена.")
                if item.name not in FILES:
                    continue
                if not item.isreg() or item.name in found:
                    raise ValueError("Некорректный состав архива Tor.")
                source = bundle.extractfile(item)
                if source is None:
                    raise ValueError("Не удалось прочитать компонент Tor.")
                target = stage / item.name
                route_trace.mark("write")
                target.parent.mkdir(exist_ok=True, parents=True)
                with source, target.open("xb") as out:
                    shutil.copyfileobj(source, out)
                found.add(item.name)
                route_trace.mark("unpack")
        if found != FILES or bundle_issues(stage, strict_access=True):
            raise ValueError("Файлы Tor не прошли проверку.")
        if stop.is_set():
            raise InterruptedError("Загрузка отменена.")
        # Only the managed folder can be exchanged. Preserve its entire prior
        # content outside the temporary download so unrelated files survive.
        route_trace.mark("replace")
        backup = data / ("tor-backup-" + uuid.uuid4().hex)
        if target_root.exists():
            if target_root.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
                raise ValueError("Обнаружена ссылка на папку Tor.")
            target_root.rename(backup)
        try:
            stage.rename(target_root)
        except OSError as error:
            route_trace.failure(error)
            if backup.exists() and not target_root.exists():
                backup.rename(target_root)
            raise
    return exe
