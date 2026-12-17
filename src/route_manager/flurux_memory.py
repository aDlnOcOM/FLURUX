"""Store just the last fully confirmed choice for a Windows user."""

import hashlib
import json
import os
from collections.abc import Callable
from pathlib import Path
from tempfile import NamedTemporaryFile
from time import time

from route_manager import flowseal
from route_manager.config import ZapretConfig
from route_manager.flurux_policy import SELECTIONS
from route_manager.profiles import protect

FILENAME = "flurux-method.dpapi"
LIFETIME = 24 * 60 * 60
_MAX_BYTES = 8192


def selection_key(cfg: ZapretConfig, routes: dict[str, tuple[int, bytes]]) -> str:
    """Bind a result to the effective rules, base, tasks and per-site network and family."""
    p = cfg.adaptive
    if not p or not p.remember or p.method != "auto" or not routes:
        return ""
    if any(not network for _, network in routes.values()):
        return ""
    inputs = (
        1,
        flowseal.BASELINE,
        flowseal.BASE_HASH,
        p.encode(),
        cfg.ip_family,
        cfg.tcp_ports,
        cfg.udp_ports,
        cfg.lists,
        cfg.repeats,
        sorted((host, family, network.hex()) for host, (family, network) in routes.items()),
    )
    return hashlib.sha256(json.dumps(inputs, separators=(",", ":")).encode()).hexdigest()


class SelectionMemory:
    """Keep an optional, single-record DPAPI cache outside the user's saved settings."""

    def __init__(self, directory: Path, log: Callable[[str], None]) -> None:
        self.path = directory / FILENAME
        self.log = log

    def read(self, key: str) -> str:
        """Treat expired, damaged, foreign and unrelated results as cache misses."""
        if not key:
            return ""
        try:
            with self.path.open("rb") as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if not raw or len(raw) > _MAX_BYTES:
                return ""
            row = json.loads(protect(raw, decrypt=True))
            if not isinstance(row, dict) or row.get("key") != key:
                return ""
            saved, method = row.get("time"), row.get("method")
            if type(saved) is int and 0 <= time() - saved < LIFETIME:
                if isinstance(method, str) and method in SELECTIONS:
                    return method
        except FileNotFoundError:
            pass
        except (OSError, ValueError, RecursionError, OverflowError):
            self.log("Сохранённый метод не удалось прочитать. Запускаем полный подбор.")
        return ""

    def save(self, key: str, method: str) -> None:
        """Replace the file atomically. A storage failure must leave the session usable."""
        if not key or method not in SELECTIONS:
            return
        tmp = None
        try:
            payload = {"key": key, "time": int(time()), "method": method}
            data = protect(json.dumps(payload).encode())
            with NamedTemporaryFile(dir=self.path.parent, delete=False) as out:
                tmp = Path(out.name)
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, self.path)
            tmp = None
        except OSError:
            self.log("Не удалось запомнить метод. Подключение продолжает работать.")
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    self.log("Не удалось убрать временный файл выбора метода.")

    def forget(self) -> bool:
        """Drop the remembered choice without touching any settings or profiles."""
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            self.log("Не удалось сбросить сохранённый метод.")
            return False
        return True
