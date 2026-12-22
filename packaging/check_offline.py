"""Check the extracted standalone MSI using its own isolated CPython runtime."""

import logging
import os
import subprocess
import sys
import threading
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch


def deny_network(event: str, args: tuple[object, ...]) -> None:
    """Reject even DNS resolution by the local installation path."""
    if event in {
        "socket.connect",
        "socket.getaddrinfo",
        "socket.gethostbyname",
        "urllib.Request",
        "http.client.connect",
    }:
        raise AssertionError("Standalone attempted a network operation")


def verify(root: Path) -> None:
    """Test the installed Tor runtime and both read-only guard modes."""
    sys.path.insert(0, str(root / "src"))
    from route_manager import (
        config,
        flowseal,
        flowseal_install,
        offline,
        readiness,
        routes,
        tor_bundle,
    )
    from route_manager.pe_image import check_x64

    sys.addaudithook(deny_network)
    data = root.parent / "offline-profile"
    data.mkdir()
    if not offline.enabled() or config.load_settings(data / "settings.json").auto_flow != "off":
        raise ValueError("Online default")
    # An extracted cabinet has no MSI registration or Program Files ACL.
    # Assert the exact test path, then verify every member against the shipped inventory.
    with patch.object(readiness, "protected_path") as policy:
        _, bad = readiness.desktop_issues(root, root)
        policy.assert_called_once_with(root / "FLURUX-files.bin")
    if bad:
        raise ValueError(bad[:4])
    stop = threading.Event()
    old = tor_bundle.cached_tor(data)
    old.parent.mkdir(parents=True)
    old.write_bytes(b"previous bundle")
    # Do not replace the fresh profile used to verify all default Flowseal presets below.
    path = data / "tor-migration.json"
    config.save_settings(
        path, config.Settings(tor=str(old), transport="snowflake", exit_country="NL")
    )
    exe = tor_bundle.install_bundle(data, stop, lambda _: None)
    if exe != root / "Offline/Tor/tor/tor.exe" or old.read_bytes() != b"previous bundle":
        raise ValueError("Standalone Tor changed the user cache")
    current = config.load_settings(path)
    if config.prepare_tor(current).exe != exe or current.exit_country != "NL":
        raise ValueError("Tor migration failed")
    check_x64(exe)
    check_x64(exe.parent / "pluggable_transports/lyrebird.exe")
    if not (exe.parents[1] / "docs/tor.txt").is_file():
        raise ValueError("Missing Tor notices")
    security = root / "Security"
    base = flowseal_install.active(security)
    if base != flowseal_install.require_pinned_base(security):
        raise ValueError("Base mismatch")
    from route_manager import flurux_policy, game_chat

    with (
        patch.object(config, "program_files", return_value=root.parent),
        patch.object(config, "FOLDER", root.name),
    ):
        preset = config.load_settings(data / "settings.json")
        for profile in ("general", "", config.TASK_MODE, game_chat.MODE, flurux_policy.MODE):
            config.prepare_zapret(replace(preset, flow_profile=profile, chat_voice="192.0.2.0/24"))
    _, members = flowseal_install.contents(flowseal.pinned_archive())
    if any((base / name).read_bytes() != content for name, content in members.items()):
        raise ValueError("Changed release member")
    for command in ("verify-flow", "verify-base200"):
        subprocess.run([security / "FluruxGuard.exe", command, base], check=True, timeout=30)
    with (
        patch.object(routes, "program_files", return_value=root.parent),
        patch.object(routes, "FOLDER", root.name),
    ):
        for name, masque, version_id in (
            ("sing-box", False, b"1.14.4"),
            ("sing-box", True, b"1.15.0-alpha.13"),
            ("xray", False, b"26.11.9"),
        ):
            tool = Path(routes.binary(name, masque=masque))
            if not tool.is_relative_to(security):
                raise ValueError("Unexpected engine")
            version = subprocess.check_output(
                [tool, "version"], timeout=15, env=dict(os.environ, LOCALAPPDATA=str(data))
            )
            if version_id not in version.splitlines()[0]:
                raise ValueError("Wrong cascade engine")
            logging.info("%s", version.splitlines()[0])
    logging.info(
        "PASS installed Tor, offline cache migration, Snowflake, %d profiles, driver policy and three cascade binaries",
        len(flowseal_install.profile_names(base)),
    )


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    verify(Path(sys.argv[1]))
