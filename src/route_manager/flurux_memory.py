"""Bounded, per-user history of fully confirmed choices for specific network conditions."""

import hashlib
import json
import os
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass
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
MAX_ENTRIES = 8
_DIGEST = re.compile(r"[0-9a-f]{64}")


@dataclass(frozen=True, slots=True)
class SavedChoice:
    """A confirmed profile, with no addresses, network names or probe URLs."""

    key: str
    time: int
    method: str
    network: str = ""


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
    """Share a DPAPI cache between editors without touching profile settings."""

    def __init__(self, directory: Path, log: Callable[[str], None]) -> None:
        self.path = directory / FILENAME
        self.log = log

    def entries(self) -> list[SavedChoice]:
        """Read newest first, accepting the single-entry format from 0.9.2-dev."""
        try:
            with self.path.open("rb") as stream:
                raw = stream.read(_MAX_BYTES + 1)
            if not raw or len(raw) > _MAX_BYTES:
                return []
            payload = json.loads(protect(raw, decrypt=True))
            if not isinstance(payload, dict):
                return []
            rows = [payload] if "version" not in payload else payload.get("entries")
            if (
                payload.get("version", 2) != 2
                or not isinstance(rows, list)
                or len(rows) > MAX_ENTRIES
            ):
                return []
            now = time()
            result: dict[str, SavedChoice] = {}
            for row in rows:
                if not isinstance(row, dict):
                    continue
                key, saved, method = row.get("key"), row.get("time"), row.get("method")
                network = row.get("network", "")
                if (
                    isinstance(key, str)
                    and _DIGEST.fullmatch(key)
                    and key not in result
                    and isinstance(network, str)
                    and (not network or _DIGEST.fullmatch(network))
                    and type(saved) is int
                    and 0 <= now - saved < LIFETIME
                    and isinstance(method, str)
                    and method in SELECTIONS
                ):
                    result[key] = SavedChoice(key, saved, method, network)
            return sorted(result.values(), key=lambda item: item.time, reverse=True)
        except FileNotFoundError:
            return []
        except (OSError, ValueError, RecursionError, OverflowError):
            self.log("Сохранённый метод не удалось прочитать. Запускаем полный подбор.")
            return []

    def read(self, key: str) -> str:
        """Look up an exact match without extending its expiry."""
        return next((v.method for v in self.entries() if v.key == key), "") if key else ""

    def save(self, key: str, method: str, networks: tuple[bytes, ...] = ()) -> None:
        """Promote only a freshly confirmed choice and retain other network profiles."""
        if not _DIGEST.fullmatch(key) or method not in SELECTIONS:
            return
        network = ""
        if networks and all(networks):
            # Group profiles for deletion only. Never use the group to select a method.
            group = sorted({n.hex() for n in networks})
            network = hashlib.sha256(json.dumps(group).encode()).hexdigest()
        latest = SavedChoice(key, int(time()), method, network)
        others = [v for v in self.entries() if v.key != key]
        self._store([latest, *others[: MAX_ENTRIES - 1]])

    def _store(self, entries: list[SavedChoice]) -> bool:
        tmp = None
        try:
            payload = {"version": 2, "entries": [asdict(entry) for entry in entries]}
            data = protect(json.dumps(payload).encode())
            if len(data) > _MAX_BYTES:
                raise OSError("History exceeds size limit")
            with NamedTemporaryFile(dir=self.path.parent, delete=False) as out:
                tmp = Path(out.name)
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            os.replace(tmp, self.path)
            tmp = None
            return True
        except OSError:
            self.log("Не удалось обновить историю методов. Подключение продолжает работать.")
            return False
        finally:
            if tmp is not None:
                try:
                    tmp.unlink(missing_ok=True)
                except OSError:
                    self.log("Не удалось убрать временный файл выбора метода.")

    def forget(self, key: str | None = None, *, whole_network: bool = False) -> bool:
        """Remove one failed choice, one network, or all choices on explicit reset."""
        if key is not None:
            entries = self.entries()
            selected = next((v for v in entries if v.key == key), None)
            if not selected:
                return False
            keep = [
                v
                for v in entries
                if v.key != key
                and not (whole_network and selected.network and v.network == selected.network)
            ]
            if keep:
                return self._store(keep)
        try:
            self.path.unlink(missing_ok=True)
        except OSError:
            self.log("Не удалось сбросить сохранённый метод.")
            return False
        return True
