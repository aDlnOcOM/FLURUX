"""Local browser packages and manual launches of additional portable browsers."""

import json
import re
import subprocess
from pathlib import Path
from tempfile import NamedTemporaryFile

from route_manager.private_files import private_directory

FILES = ("adapter.js", "worker.js", "popup.html", "popup.js", "video.js")
PAGES = ("https://*.youtube.com/*", "https://*.youtu.be/*", "https://*.youtube-nocookie.com/*")
HOSTS = (
    *PAGES,
    "https://*.ytimg.com/*",
    "https://*.googlevideo.com/*",
    "https://youtubei.googleapis.com/*",
    "https://youtube.googleapis.com/*",
    "http://127.0.0.1/*",
)


def export_extension(data: Path, *, firefox: bool) -> Path:
    """Prepare an unpacked extension. No installation, policy or registry changes."""
    manifest: dict[str, object] = {
        "manifest_version": 3,
        "name": "FLURUX · YouTube",
        "description": "Резерв YouTube для одного профиля, выбор качества и измерение воспроизведения в FLURUX.",
        "version": "1.3.0",
        "incognito": "not_allowed",
        "permissions": ["proxy", "storage", "alarms"],
        "host_permissions": HOSTS,
        "action": {"default_title": "FLURUX", "default_popup": "popup.html"},
        "content_scripts": [{"matches": PAGES, "js": ["video.js"], "run_at": "document_start"}],
    }
    if firefox:
        manifest["background"] = {"scripts": ["adapter.js", "worker.js"]}
        manifest["browser_specific_settings"] = {
            "gecko": {
                "id": "youtube@flurux.local",
                "strict_min_version": "128.0",
                "data_collection_permissions": {"required": ["none"]},
            }
        }
    else:
        manifest["background"] = {"service_worker": "worker.js"}
        manifest["minimum_chrome_version"] = "120"
    folder = private_directory(data / ("FLURUX-Firefox" if firefox else "FLURUX-Chromium"))
    source = Path(__file__).with_name("extension")
    files = {name: (source / name).read_bytes() for name in FILES}
    files["manifest.json"] = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
    for name, content in files.items():
        with NamedTemporaryFile(dir=folder, delete=False) as output:
            output.write(content)
        Path(output.name).replace(folder / name)
    return folder


def local_browser(raw: str) -> Path:
    """Resolve only an existing, local EXE without command-line parameters."""
    if not re.fullmatch(r'[A-Za-z]:[\\/][^:"\r\n]+\.exe', raw, re.IGNORECASE):
        raise ValueError("Выберите локальный EXE браузера.")
    path = Path(raw).resolve(strict=True)
    if len(path.drive) != 2 or not path.is_file() or path.suffix.lower() != ".exe":
        raise ValueError("Проверьте путь к браузеру.")
    return path


def launch_browser(raw: str) -> None:
    """Launch the explicitly selected EXE alone. Never pass a proxy, code or URL."""
    exe = local_browser(raw)
    subprocess.Popen(
        [str(exe)],
        cwd=exe.parent,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
