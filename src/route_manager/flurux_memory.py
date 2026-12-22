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

_REASONS = {
    "disabled": "Запоминание выключено.",
    "unavailable": "Хранилище методов недоступно.",
    "incomplete": "Не все цели доступны для проверки. История не использовалась.",
    "unknown_network": "Не удалось определить сеть. История не использовалась.",
    "unreadable": "Историю не удалось прочитать. Файл оставлен без изменений.",
    "clock": "В истории есть запись из будущего. Проверьте дату и время Windows.",
    "expired": "С последнего подтверждения прошло не менее 24 часов.",
    "empty": "В истории нет действующих записей.",
    "other_network": "Действующие записи относятся к другим сетям.",
    "conditions": "Сеть знакома, но условия проверки отличаются. Проверьте профиль, версию IP и правила.",
    "no_match": "Нет точного совпадения сети и условий проверки.",
    "incompatible": "Для сохранённой пары методов нужны оба сайта.",
    "match": "Сеть и условия проверки совпали.",
    "video": "Найден сохранённый метод. Замеры плеера указали на другой вариант.",
    "recovery": "Повторные сбои HTTPS вызвали новый подбор.",
}
_CHECKS = {
    "": "",
    "verified": "Метод из памяти прошёл обе проверки. Срок не продлён.",
    "rejected": "Метод из памяти не прошёл проверку. Запись удалена.",
    "remove_failed": "Метод не прошёл проверку. Удаление записи не подтверждено.",
    "offline": "Windows не подтверждает доступ в интернет. Запись сохранена.",
}
_WRITES = {
    "": "",
    "saved": "Новый результат записан на 24 часа.",
    "failed": "Новый результат не удалось записать.",
    "partial": "Частичный результат не записан.",
}


@dataclass(frozen=True, slots=True)
class HistoryDecision:
    """Only public reason codes from one attempt. Never retain a lookup key."""

    reason: str
    check: str = ""
    write: str = ""

    def __post_init__(self) -> None:
        for code, options in (
            (self.reason, _REASONS),
            (self.check, _CHECKS),
            (self.write, _WRITES),
        ):
            if not isinstance(code, str) or code not in options:
                raise ValueError
        if self.check and self.reason not in ("match", "video"):
            raise ValueError
        if self.write and not self.can_save:
            raise ValueError

    @property
    def can_save(self) -> bool:
        """Keep a failed read or a clock rollback from replacing a previous record."""
        return self.check not in ("verified", "offline") and self.reason not in (
            "disabled",
            "unavailable",
            "incomplete",
            "unknown_network",
            "unreadable",
            "clock",
        )

    def summary(self) -> str:
        """Explain the original decision even after the local history has changed."""
        return "История · " + " ".join(
            filter(None, (_REASONS[self.reason], _CHECKS[self.check], _WRITES[self.write]))
        )


@dataclass(frozen=True, slots=True)
class SavedChoice:
    """A confirmed profile, with no addresses, network names or probe URLs."""

    key: str
    time: int
    method: str
    network: str = ""

    def valid(self, now: int) -> bool:
        """Require a nonnegative age strictly below the confirmation lifetime."""
        return 0 <= now - self.time < LIFETIME


def _group(networks: tuple[bytes, ...]) -> str:
    """Group only for display, diagnosis and deletion, never for method reuse."""
    if not networks or not all(networks):
        return ""
    return hashlib.sha256(json.dumps(sorted({n.hex() for n in networks})).encode()).hexdigest()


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

    def _load(self) -> list[SavedChoice] | None:
        """Keep stale entries for diagnosis. A failed read must not authorize replacement."""
        try:
            try:
                stream = self.path.open("rb")
            except FileNotFoundError:
                return []
            with stream:
                raw = stream.read(_MAX_BYTES + 1)
            if not raw or len(raw) > _MAX_BYTES:
                raise ValueError
            payload = json.loads(protect(raw, decrypt=True))
            if not isinstance(payload, dict):
                raise ValueError
            rows = [payload] if "version" not in payload else payload.get("entries")
            if (
                type(payload.get("version", 2)) is not int
                or payload.get("version", 2) != 2
                or not isinstance(rows, list)
                or len(rows) > MAX_ENTRIES
            ):
                raise ValueError
            result: dict[str, SavedChoice] = {}
            for row in rows:
                if not isinstance(row, dict):
                    raise ValueError
                key, saved, method = row.get("key"), row.get("time"), row.get("method")
                network = row.get("network", "")
                if (
                    not isinstance(key, str)
                    or not _DIGEST.fullmatch(key)
                    or key in result
                    or not isinstance(network, str)
                    or (network and not _DIGEST.fullmatch(network))
                    or type(saved) is not int
                    or saved < 0
                    or not isinstance(method, str)
                    or method not in SELECTIONS
                ):
                    raise ValueError
                result[key] = SavedChoice(key, saved, method, network)
            return sorted(result.values(), key=lambda item: item.time, reverse=True)
        except (OSError, ValueError, RecursionError, OverflowError):
            self.log("Не удалось прочитать историю методов. Файл оставлен без изменений.")
            return None

    def entries(self) -> list[SavedChoice]:
        """Show only current choices without deleting or refreshing any records."""
        rows = self._load()
        now = int(time())
        return [entry for entry in rows or () if entry.valid(now)]

    def lookup(self, key: str, networks: tuple[bytes, ...]) -> tuple[str, str]:
        """Return the exact confirmed method or a public reason for starting again."""
        if not key:
            return "", "unknown_network"
        rows = self._load()
        if rows is None:
            return "", "unreadable"
        now = int(time())
        for entry in rows:
            if entry.key == key and entry.valid(now):
                return entry.method, "match"
        if any(entry.time > now for entry in rows):
            return "", "clock"
        if any(entry.key == key for entry in rows):
            return "", "expired"
        current = [entry for entry in rows if entry.valid(now)]
        if not current:
            return "", "empty"
        group = _group(networks)
        if group and any(entry.network == group for entry in current):
            return "", "conditions"
        if group and all(entry.network for entry in current):
            return "", "other_network"
        return "", "no_match"

    def read(self, key: str) -> str:
        """Look up an exact match without extending its expiry."""
        return self.lookup(key, ())[0]

    def save(self, key: str, method: str, networks: tuple[bytes, ...] = ()) -> bool:
        """Promote only a freshly confirmed choice and retain other network profiles."""
        if not _DIGEST.fullmatch(key) or method not in SELECTIONS:
            return False
        rows = self._load()
        if rows is None:
            return False
        now = int(time())
        if any(entry.time > now for entry in rows):
            self.log("В истории есть запись из будущего. Проверьте дату и время Windows.")
            return False
        latest = SavedChoice(key, now, method, _group(networks))
        others = [v for v in rows if v.key != key and v.valid(now)]
        return self._store([latest, *others[: MAX_ENTRIES - 1]])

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

    def forget(
        self,
        key: str | None = None,
        *,
        whole_network: bool = False,
        shown: list[SavedChoice] | None = None,
    ) -> bool:
        """Remove one failed choice, one network, or all choices on explicit reset."""
        if key is not None:
            entries = self._load()
            if entries is None:
                return False
            now = int(time())
            if shown is not None and shown != [v for v in entries if v.valid(now)]:
                self.log("История изменилась. Проверьте список и повторите удаление.")
                return False
            selected = next((v for v in entries if v.key == key and v.valid(now)), None)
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
