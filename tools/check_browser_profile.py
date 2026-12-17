"""Opt-in local Chromium smoke test with an empty profile and a rejecting SOCKS fixture."""

import argparse
import json
import logging
import secrets
import socketserver
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import cast

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from route_manager.browser_bridge import HOST, BrowserLink, listen  # noqa: E402
from route_manager.browser_extension import export_extension, local_browser  # noqa: E402
from route_manager.private_files import private_session  # noqa: E402
from route_manager.video_feedback import VideoFeedback  # noqa: E402
from route_manager.windows import managed_process  # noqa: E402

LOG = logging.getLogger("flurux.check_browser")
PROBE = "youtube.flurux.test"


class Player(BaseHTTPRequestHandler):
    """Serve one offline page with a real video stream and a synthetic quality menu."""

    def handle(self) -> None:
        """Tolerate closing a speculative connection when the temporary browser exits."""
        try:
            super().handle()
        except (ConnectionResetError, BrokenPipeError):
            LOG.debug("Local player connection closed by the test browser")

    def do_GET(self) -> None:
        """Return the test page without a directory index or filesystem routing."""
        if self.path != "/play":
            self.send_error(404)
            return
        page = (ROOT / "tests/fixtures/quality_player.html").read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(page)))
        self.end_headers()
        self.wfile.write(page)

    def log_message(self, format: str, *args: object) -> None:
        pass


class Sink(socketserver.ThreadingTCPServer):
    """Record synthetic host categories without resolving or forwarding a single address."""

    def __init__(self) -> None:
        super().__init__((HOST, 0), Reject)
        self.reached = threading.Event()
        self.other = threading.Event()
        self.direct = threading.Event()


class Reject(socketserver.StreamRequestHandler):
    timeout = 2.0

    def handle(self) -> None:
        """Refuse every CONNECT after examining the requested domain."""
        server = cast(Sink, self.server)
        try:
            hello = self.rfile.read(2)
            if hello == b"\x16\x03":
                server.direct.set()
                return
            if len(hello) != 2 or hello[0] != 5:
                return
            self.rfile.read(hello[1])
            self.wfile.write(b"\x05\x00")
            if self.rfile.read(4) == b"\x05\x01\x00\x03":
                host = self.rfile.read(int.from_bytes(self.rfile.read(1), "big"))
                if host == PROBE.encode():
                    server.reached.set()
                elif host == b"control.flurux.test":
                    server.other.set()
            self.wfile.write(b"\x05\x05\x00\x01" + bytes(6))
        except OSError:
            return


def fixture(root: Path, code: str, direct: int, restored: int, player_port: int) -> Path:
    """Create a test-only extension with reserved .test origins and an ephemeral pairing."""
    bundle = export_extension(root, firefox=False)
    target = root / "fixture"
    target.mkdir()
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    manifest["host_permissions"].append("https://*.flurux.test/*")
    manifest["content_scripts"][0]["matches"].append("http://127.0.0.1/*")
    manifest["background"] = {"service_worker": "start.js"}
    for item in bundle.iterdir():
        if item.suffix in {".js", ".html"}:
            content = item.read_text(encoding="utf-8")
            if item.name == "worker.js":
                content = content.replace("https://www.youtube.com/", f"https://{PROBE}/")
            if item.name == "adapter.js":
                content += f'\nsites.push("{PROBE}"); pages.push("https://{PROBE}/*");\n'
                content += 'pages.push("http://127.0.0.1/*");\n'
            (target / item.name).write_text(content, encoding="utf-8")
    (target / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    (target / "start.js").write_text(
        "chrome.storage.local.set({code:" + json.dumps(code) + "});\n"
        "const initial = chrome.proxy.settings.get({});\n"
        'importScripts("worker.js");\n'
        "let applied = false;\n"
        "chrome.proxy.settings.onChange.addListener(async state => {\n"
        '  if (state.levelOfControl === "controlled_by_this_extension") {\n'
        "    applied = true;\n"
        f'    await chrome.tabs.create({{url:"https://control.flurux.test:{direct}/"}});\n'
        f'    setTimeout(() => chrome.tabs.create({{url:"http://127.0.0.1:{player_port}/play"}}), 3500);\n'
        "  } else if (applied && state.value.mode === (await initial).value.mode) {\n"
        f'    await chrome.tabs.create({{active:false,url:"https://control.flurux.test:{restored}/"}});\n'
        "  }\n"
        "});\n",
        encoding="utf-8",
    )
    return target


def check(exe: Path) -> None:
    """Run a disposable Chromium profile with external host resolution disabled."""
    code = "FLX1-" + secrets.token_hex(32)
    link = BrowserLink(code)
    with (
        private_session(Path(tempfile.gettempdir()) / "FLURUX-BrowserChecks") as root,
        Sink() as server,
        Sink() as restored,
        ThreadingHTTPServer((HOST, 0), Player) as player,
    ):
        bundle = fixture(
            root, code, server.server_address[1], restored.server_address[1], player.server_port
        )
        args = [
            str(exe),
            "--headless=new",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            "--disable-sync",
            "--disable-quic",
            "--disable-component-update",
            "--disable-default-apps",
            "--disable-translate",
            "--disable-gpu",
            "--host-resolver-rules=MAP control.flurux.test 127.0.0.1, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1",
            f"--user-data-dir={root / 'profile'}",
            f"--disable-extensions-except={bundle}",
            f"--load-extension={bundle}",
            "about:blank",
        ]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        second = threading.Thread(target=restored.serve_forever, daemon=True)
        second.start()
        media = threading.Thread(target=player.serve_forever, daemon=True)
        media.start()
        try:
            with managed_process(args, root, root / "browser.log") as process:
                with listen(link):
                    start = time.monotonic()
                    sent = False
                    first_ack = 0.0
                    target = 2160
                    link.set_quality(target)
                    while time.monotonic() - start < 34:
                        if process.poll() is not None:
                            raise RuntimeError("Browser exited before confirming the test profile")
                        result = link.status()
                        if result.state == "ready" and not sent:
                            LOG.info("Extension preflight accepted")
                            link.activate(server.server_address[1])
                            sent = True
                        if server.other.is_set():
                            raise RuntimeError("Control host was proxied")
                        if (
                            result.state == "active"
                            and server.reached.is_set()
                            and server.direct.is_set()
                        ):
                            if not first_ack:
                                first_ack = result.seen
                            elif (
                                first_ack > 0
                                and result.seen > first_ack
                                and not restored.direct.is_set()
                            ):
                                LOG.info(
                                    "SOCKS probe, direct control and two browser acknowledgements confirmed"
                                )
                                first_ack = -1
                            reading = result.playback
                            if target == 2160 and reading.verdict(target) == "Формат недоступен":
                                if reading.formats != (720, 360) or reading.height != 360:
                                    raise RuntimeError(f"Unexpected available formats: {reading}")
                                LOG.info(
                                    "Unavailable 4K correctly distinguished from the actual 360p stream"
                                )
                                target = 720
                                link.set_quality(target)
                            elif (
                                first_ack == -1
                                and target == 720
                                and reading.action == "request"
                                and reading.verdict(target) == "Цель достигнута"
                            ):
                                LOG.info("Player reached 720p: %s", reading)
                                if not link.revoke():
                                    raise RuntimeError("Missing proxy release acknowledgement")
                                break
                        time.sleep(0.1)
                    else:
                        raise RuntimeError(
                            f"Browser: {link.status()}, SOCKS {server.reached.is_set()}, direct {server.direct.is_set()}"
                        )
                if not restored.direct.wait(10):
                    raise RuntimeError(
                        "Browser did not confirm original proxy mode after disconnect"
                    )
                LOG.info("Original proxy mode restored after disconnect")
                monitor = BrowserLink(code, player_only=True)
                feedback = VideoFeedback(0, True)
                with listen(monitor), feedback.active("fixture", "split+overlap", lambda: None):
                    deadline = time.monotonic() + 58
                    previous = 0.0
                    status = ""
                    while time.monotonic() < deadline:
                        result = monitor.status()
                        if result.state == "watch" and result.seen != previous:
                            previous = result.seen
                            status = feedback.observe(0, result.playback, previous)
                            scores, _ = feedback.priorities("fixture")
                            if scores.get("overlap") == 720:
                                LOG.info(
                                    "Player-only Auto: 720p stable for 20s, picked up by the local ranking"
                                )
                                break
                        time.sleep(0.1)
                    else:
                        raise RuntimeError(
                            f"No sustained player-only reading: {status}, {monitor.status()}"
                        )
        finally:
            server.shutdown()
            thread.join()
            restored.shutdown()
            second.join()
            player.shutdown()
            media.join()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("chromium")
    check(local_browser(parser.parse_args().chromium))
