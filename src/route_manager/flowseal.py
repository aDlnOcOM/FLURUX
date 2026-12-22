"""Official Flowseal releases, bounded downloads and an atomic per-user ZIP cache."""

import ctypes as ct
import hashlib
import json
import os
import re
import ssl
import tempfile
import threading
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from http.client import HTTPMessage
from pathlib import Path
from typing import IO, BinaryIO, cast
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, HTTPSHandler, ProxyHandler, Request, build_opener

from route_manager.operation_detail import Transfer, source_attempt

REPO = "https://github.com/Flowseal/zapret-discord-youtube"
API = "https://api.github.com/repos/Flowseal/zapret-discord-youtube/releases/"
BASELINE = "2.0.0"
BASE_HASH = "d684dd566ff286a4c4fc5615e06455058859f01e98142e2853468a9509ac3d70"
MAX_ARCHIVE = 32 * 1024 * 1024
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,3})(?:\.(?:0|[1-9][0-9]{0,3})){2}")
GAME = {"off": "Выключен", "tcp": "Только TCP", "udp": "Только UDP", "both": "TCP и UDP"}
YOUTUBE = {
    "ws-disorder": "WS Disorder",
    "ws-disorder2": "WS Disorder 2",
    "ws-fake": "WS Fake",
    "disabled": "Выключен",
}
STANDARD = [
    "general",
    "alt",
    *(f"alt{i}" for i in range(2, 15)),
    "exp",
    "fake-tls-auto",
    "fake-tls-auto-alt",
    *(f"fake-tls-auto-alt{i}" for i in range(2, 5)),
    "simple-fake",
    "simple-fake-alt",
    "simple-fake-alt2",
]


def version(tag: str) -> tuple[int, ...]:
    """Validate an upstream stable version before using it in a path or URL."""
    if not isinstance(tag, str) or not VERSION.fullmatch(tag):
        raise ValueError("Неверный номер выпуска Flowseal.")
    return tuple(map(int, tag.split(".")))


def label(profile: str) -> str:
    """Display the upstream strategy name in the selector."""
    return "General" if profile == "general" else profile.replace("-", " ").upper()


def asset_name(tag: str) -> str:
    """Return the exact release asset name."""
    version(tag)
    return f"zapret-discord-youtube-{tag}.zip"


@dataclass(frozen=True)
class Release:
    """Verified release coordinates from the official repository."""

    tag: str
    digest: str
    size: int

    @property
    def url(self) -> str:
        """Return a fixed-origin download URL."""
        return f"{REPO}/releases/download/{self.tag}/{asset_name(self.tag)}"


PINNED = Release(BASELINE, BASE_HASH, 1795254)


class _Redirect(HTTPRedirectHandler):
    def redirect_request(
        self, req: Request, fp: IO[bytes], code: int, msg: str, headers: HTTPMessage, newurl: str
    ) -> Request | None:
        allowed = {
            "github.com",
            "release-assets.githubusercontent.com",
            "objects.githubusercontent.com",
        }
        target = urlsplit(newurl)
        if (
            urlsplit(req.full_url).hostname == "api.github.com"
            or target.scheme != "https"
            or target.hostname not in allowed
            or target.username
            or target.port not in (None, 443)
        ):
            raise ValueError("Сервер предложил неожиданный адрес загрузки.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


class _CertContext(ct.Structure):
    _fields_ = [("encoding", ct.c_uint32), ("encoded", ct.c_void_p), ("length", ct.c_uint32)]


def _machine_tls() -> ssl.SSLContext:
    # Activation trusts the machine's ROOT store, independently of user-installed CAs and proxies.
    crypt = ct.WinDLL("crypt32", use_last_error=True)
    crypt.CertOpenStore.argtypes = [
        ct.c_void_p,
        ct.c_uint32,
        ct.c_size_t,
        ct.c_uint32,
        ct.c_wchar_p,
    ]
    crypt.CertOpenStore.restype = ct.c_void_p
    crypt.CertEnumCertificatesInStore.argtypes = [ct.c_void_p, ct.c_void_p]
    crypt.CertEnumCertificatesInStore.restype = ct.c_void_p
    crypt.CertFreeCertificateContext.argtypes = [ct.c_void_p]
    crypt.CertCloseStore.argtypes = [ct.c_void_p, ct.c_uint32]
    store = crypt.CertOpenStore(10, 0, 0, 0x20000 | 0x4000 | 0x8000, "ROOT")
    if not store:
        raise ct.WinError(ct.get_last_error())
    cert = None
    roots = []
    try:
        while cert := crypt.CertEnumCertificatesInStore(store, cert):
            item = _CertContext.from_address(cert)
            if item.encoding & 1:
                roots.append(ssl.DER_cert_to_PEM_cert(ct.string_at(item.encoded, item.length)))
    finally:
        if cert:
            crypt.CertFreeCertificateContext(cert)
        crypt.CertCloseStore(store, 0)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cadata="".join(roots))
    return context


def _open(url: str, *, machine: bool = False) -> BinaryIO:
    opener = (
        build_opener(_Redirect(), ProxyHandler({}), HTTPSHandler(context=_machine_tls()))
        if machine or url.startswith(API + "tags/")
        else build_opener(_Redirect())
    )
    return cast(
        BinaryIO,
        opener.open(
            Request(
                url,
                headers={
                    "User-Agent": "FLURUX-Update",
                    "Accept": "application/vnd.github+json"
                    if url.startswith(API)
                    else "application/octet-stream",
                },
            ),
            timeout=15,
        ),
    )


def bundled() -> Path | None:
    """Resolve the authenticated 2.0.0 archive without consulting an update service."""
    from route_manager import offline

    return offline.archive(asset_name(PINNED.tag), PINNED.size, PINNED.digest)


def pinned_archive() -> bytes:
    """Fetch the built-in base in memory for an explicit administrator repair."""
    local = bundled()
    if local:
        raw = local.read_bytes()
    else:
        with _open(PINNED.url, machine=True) as stream:
            raw = stream.read(PINNED.size + 1)
    if len(raw) != PINNED.size or hashlib.sha256(raw).hexdigest() != PINNED.digest:
        raise ValueError("Архив базы 2.0.0 не прошёл проверку.")
    return raw


def release(tag: str | None = None) -> Release:
    """Resolve an immutable stable GitHub release and its exact ZIP digest."""
    if tag:
        version(tag)
    with _open(API + ("tags/" + tag if tag else "latest")) as stream:
        data = stream.read(512 * 1024 + 1)
    if len(data) > 512 * 1024:
        raise ValueError("Ответ сервера обновлений слишком большой.")
    info = json.loads(data)
    if (
        not isinstance(info, dict)
        or info.get("draft") is not False
        or info.get("prerelease") is not False
        or info.get("immutable") is not True
    ):
        raise ValueError("Ожидается неизменяемый стабильный выпуск Flowseal.")
    actual = info.get("tag_name", "")
    if version(actual) < version(BASELINE) or (tag and actual != tag):
        raise ValueError("Версия пакета не соответствует запросу.")
    name = asset_name(actual)
    items = [a for a in info.get("assets", []) if isinstance(a, dict) and a.get("name") == name]
    if len(items) != 1:
        raise ValueError("В выпуске нет подходящего ZIP для Windows.")
    a = items[0]
    digest = str(a.get("digest", "")).removeprefix("sha256:")
    item = Release(actual, digest, a.get("size", 0))
    if (
        not re.fullmatch("[a-f0-9]{64}", digest)
        or a.get("digest") != "sha256:" + digest
        or not isinstance(item.size, int)
        or not 0 < item.size <= MAX_ARCHIVE
        or a.get("browser_download_url") != item.url
        or (actual == BASELINE and digest != BASE_HASH)
    ):
        raise ValueError("Некорректная контрольная сумма или размер архива Flowseal.")
    return item


def zip_tag(data: zipfile.ZipFile) -> str:
    """Read the common versioned top-level directory of a release archive."""
    members = data.infolist()
    if not 1 <= len(members) <= 1000:
        raise ValueError("Некорректное число файлов в ZIP.")
    roots = {member.filename.split("/", 1)[0] for member in members}
    if len(roots) != 1 or not (root := roots.pop()).startswith("zapret-discord-youtube-"):
        raise ValueError("Выберите ZIP из раздела Assets релиза Flowseal.")
    tag = root.removeprefix("zapret-discord-youtube-")
    version(tag)
    return tag


def expected_hash(tag: str) -> str:
    """Authenticate the baseline offline or a newer version against its immutable release."""
    return BASE_HASH if tag == BASELINE else release(tag).digest


def cached(folder: Path) -> Path | None:
    """Find the newest complete cache entry; partial downloads use different names."""
    found = []
    for path in folder.glob("zapret-discord-youtube-*.zip"):
        tag = path.stem.removeprefix("zapret-discord-youtube-")
        if VERSION.fullmatch(tag):
            found.append((version(tag), path))
    return max(found)[1] if found else None


def download(
    folder: Path, item: Release, stop: threading.Event, progress: Callable[[str], None]
) -> Path:
    """Download and verify before atomically publishing a cache entry."""
    Transfer("write").report()
    folder.mkdir(exist_ok=True, parents=True)
    Transfer("read").report()
    dest = folder / asset_name(item.tag)
    if dest.is_file() and dest.stat().st_size == item.size:
        with dest.open("rb") as handle:
            if hashlib.file_digest(handle, "sha256").hexdigest() == item.digest:
                return dest
    temporary = None
    try:
        Transfer("write").report()
        with (
            tempfile.NamedTemporaryFile(dir=folder, suffix=".part", delete=False) as out,
            source_attempt() as transfer,
        ):
            temporary = Path(out.name)
            digest = hashlib.sha256()
            count = 0
            with _open(item.url) as stream:
                while True:
                    if stop.is_set():
                        raise InterruptedError("Загрузка отменена.")
                    transfer.step = "receive"
                    chunk = stream.read(128 * 1024)
                    if not chunk:
                        break
                    transfer.step = "size"
                    count += len(chunk)
                    if count > item.size:
                        raise ValueError("Превышен размер архива.")
                    transfer.step = "write"
                    out.write(chunk)
                    digest.update(chunk)
                    progress(f"Flowseal {item.tag} · загрузка {count * 100 // item.size}%")
            transfer.step = "write"
            out.flush()
            transfer.step = "size"
            if count != item.size:
                raise ValueError("Размер ZIP не совпал. Повторите загрузку.")
            transfer.step = "digest"
            if digest.hexdigest() != item.digest:
                raise ValueError("Контрольная сумма ZIP не совпала. Повторите загрузку.")
        if stop.is_set():
            raise InterruptedError("Загрузка отменена.")
        Transfer("replace").report()
        os.replace(temporary, dest)
        return dest
    finally:
        if temporary:
            temporary.unlink(missing_ok=True)
