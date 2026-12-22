"""Construct a fixed Full-STANDALONE payload. Never enumerate arbitrary build inputs."""

import hashlib
import subprocess
import tarfile
from pathlib import Path

from route_manager import flowseal, flowseal_install, offline, tor_bundle
from route_manager.release_pins import ENGINE_FILES
from route_manager.security import check_engine

ENGINES = {
    "sing-box-preview": "0cebf40f8cea3ca4ad3673c8bdd8c9865242415be7afa190981ae655100b1b86",
    "sing-box": "8f30682ee198855440d2a7fe070d5d3653793b2d01bb8c85eea88f93bbe7c8b9",
    "xray": "1ca7a2cf61ba2c5d20b21a80d405b57933939751081cb289f07bd8ddf7cc3185",
}
LICENSES = {
    "Flowseal.txt": "fe3983a1e91206ad1a530bcfae01fad207020cb61882edd62c1e3cb5f8d5d430",
    "WinDivert.txt": "14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628",
    "Cygnus.txt": "794433752103cf4bbb4a84a1bdb8fbc150abb1762704bb35fecc9f7f820be984",
    "GPL-3.0.txt": "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986",
    "LGPL-3.0.txt": "e3a994d82e644b03a792a930f574002658412f62407f5fee083f2555c5f23118",
    "sing-box/LICENSE": "bb3805862b583aee73ad6f7805ec634747a37257a637a3069857843f05ea589c",
    "xray/LICENSE": "1f256ecad192880510e84ad60474eab7589218784b9a50bc7ceee34c2b91f1d5",
    "xray/LICENSE-Wintun": "183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2",
}


def _tor_files(archive: Path, temp: Path) -> dict[Path, Path]:
    """Ship only the pinned runtime and upstream notices as MSI-managed files."""
    root = temp / "tor-runtime"
    notices = {
        f"docs/{name}.txt" for name in ("conjure", "libevent", "lyrebird", "openssl", "tor", "zlib")
    }
    wanted = tor_bundle.FILES | notices
    files: dict[Path, Path] = {}
    with tarfile.open(archive, mode="r:gz") as bundle:
        for member in bundle:
            if member.name not in wanted:
                continue
            if not member.isreg():
                raise ValueError("Unexpected Tor archive entry")
            source = bundle.extractfile(member)
            if source is None:
                raise ValueError("Missing Tor archive entry")
            path = root / member.name
            path.parent.mkdir(parents=True, exist_ok=True)
            with source, path.open("xb") as output:
                output.write(source.read())
            files[tor_bundle.PACKAGED / member.name] = path
    if len(files) != len(wanted) or tor_bundle.bundle_issues(root, strict_access=True):
        raise ValueError("Incomplete or untrusted Tor runtime")
    return files


def standalone_files(source: Path, temp: Path, guard: Path) -> dict[Path, Path]:
    """Check pinned archives and project the same safe file set as online installation."""
    output: dict[Path, Path] = {}
    for filename, digest in LICENSES.items():
        path = source / filename
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise ValueError(f"License mismatch: {filename}")
        output[Path("Offline/licenses") / filename] = path
    output[Path("Offline/SOURCES.md")] = Path(__file__).with_name("standalone-sources.md")
    for engine, key in ENGINES.items():
        root = source / engine
        check_engine(root / (engine.removesuffix("-preview") + ".exe"))
        for name, expected in ENGINE_FILES[key].items():
            with (root / name).open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ValueError(f"Unexpected version of {engine}")
            output[Path("Security/engines") / engine / name] = root / name
    archive = source / flowseal.asset_name(flowseal.PINNED.tag)
    for file, length, expected in (
        (source / offline.TOR, tor_bundle.SIZE, tor_bundle.SHA256),
        (archive, flowseal.PINNED.size, flowseal.PINNED.digest),
    ):
        with file.open("rb") as stream:
            if (
                file.stat().st_size != length
                or hashlib.file_digest(stream, "sha256").hexdigest() != expected
            ):
                raise ValueError(f"Archive mismatch: {file.name}")
        if file.name == offline.TOR:
            output.update(_tor_files(file, temp))
        else:
            output[Path("Offline") / file.name] = file
    _, members = flowseal_install.contents(archive.read_bytes())
    inbox = temp / "flowseal-inbox"
    for member, data in members.items():
        target = inbox / member
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        output[Path("Security/flowseal-inbox") / member] = target
    subprocess.run([guard, "verify-base200", inbox], check=True, timeout=45)
    marker = temp / "standalone.txt"
    marker.write_text("Full-STANDALONE\n", encoding="ascii")
    output[Path("src/route_manager/standalone.txt")] = marker
    return output
