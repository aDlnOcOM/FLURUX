"""Bounded, local component diagnostics. The Tk thread never waits for file I/O."""

import os
import stat
import threading
import time
import uuid
from collections import OrderedDict
from collections.abc import Iterator
from dataclasses import replace
from pathlib import Path

from route_manager import VERSION
from route_manager.component_incident import ID, Environment, Incident
from route_manager.component_status import Stage
from route_manager.event_checks import Evidence, collect, sources
from route_manager.private_files import private_directory, safe_directory
from route_manager.system_snapshot import MAX_SNAPSHOT, Snapshot

MAX_HISTORY = 64
MAX_AGE = 7 * 86400
MAX_BYTES = 10 * 1024 * 1024
EXTENDED_SECONDS = 15 * 60
RETRY_SECONDS = 10.0
UNAVAILABLE = "История на диске недоступна. Текущие попытки доступны в памяти."


class IncidentHistory:
    """Keep one complete snapshot per operation and coalesce pending writes."""

    def __init__(self, data: Path, *, keep: bool) -> None:
        self.root = data / "diagnostics-v2"
        self.previous = data / "diagnostics-v1"
        self.snapshots = data / "system-snapshots"
        self._snapshots: dict[str, Snapshot] = {}
        self._active_snapshot = ""
        self._snapshot_request = ""
        self._number = 0
        self.session = uuid.uuid4().hex[:16]
        self.persistent = keep
        self.warning = ""
        self._items: OrderedDict[str, Incident] = OrderedDict()
        self._pending: OrderedDict[str, Incident] = OrderedDict()
        self._lock = threading.Lock()
        self._worker: threading.Thread | None = None
        self._until = 0.0
        self._cancel = threading.Event()
        self._scans = threading.BoundedSemaphore(3)
        self._recent: dict[str, tuple[int, float]] = {}
        self._private: set[str] = set()
        self._discarded: set[str] = set()
        self._loading = keep
        self._clearing = False
        if keep:
            with self._lock:
                self._schedule()

    def items(self) -> tuple[Incident, ...]:
        """Return newest attempts first, preserving order for same-second retries."""
        with self._lock:
            return tuple(reversed(self._items.values()))

    def snapshot_for(self, item: Incident) -> Snapshot | None:
        """Do not substitute today's hardware for a missing historical observation."""
        with self._lock:
            snap = self._snapshots.get(item.snapshot_id)
            return snap if snap and snap.session_id == item.session else None

    @property
    def capturing(self) -> bool:
        """Indicate that the background collector is still working."""
        with self._lock:
            return bool(self._snapshot_request)

    def request_snapshot(self, root: Path, *, hosted: bool, simple: bool = False) -> str:
        """Start a local read without elevating or waiting on the UI thread."""
        with self._lock:
            if self._snapshot_request:
                return self._snapshot_request
            key = uuid.uuid4().hex[:16]
            self._snapshot_request = key
            self._number += 1
            worker = threading.Thread(
                target=self._capture,
                args=(root, key, self._number, hosted, simple),
                daemon=True,
                name="environment-snapshot",
            )
            try:
                worker.start()
            except RuntimeError:
                self._snapshot_request = ""
                self.warning = "Не удалось запустить проверку среды."
                return ""
            return key

    def _capture(self, root: Path, key: str, number: int, hosted: bool, simple: bool) -> None:
        from route_manager.system_probes import collect as sample

        start = time.monotonic_ns()
        try:
            item = Incident(
                key,
                self.session,
                VERSION,
                "environment",
                simple,
                int(time.time()),
                Environment.current(),
                ((int(Stage.ENVIRONMENT), 0),),
            )
            snap = sample(root, self.session, key, number, hosted=hosted)
            snap.encode(local=True)
            partial = any(
                r.status not in ("ok", "not_applicable") or r.data.get("problems", 0)
                for r in snap.readings
            )
            item = replace(
                item,
                result="partial" if partial else "success",
                elapsed=(time.monotonic_ns() - start) // 1_000_000,
                snapshot_id=key,
            )
            with self._lock:
                if self._snapshot_request != key:
                    return
                self._snapshots[key] = snap
                self._active_snapshot = key
                self._store(item)
        except (OSError, ValueError, OverflowError, RuntimeError, TypeError, KeyError):
            with self._lock:
                if self._snapshot_request == key:
                    self.warning = "Снимок среды недоступен. Остальная диагностика работает."
        finally:
            with self._lock:
                if self._snapshot_request == key:
                    self._snapshot_request = ""

    def publish(self, item: Incident) -> None:
        """Publish a validated snapshot without waiting on a busy disk."""
        with self._lock:
            if item.operation in self._discarded:
                if item.result != "running":
                    self._discarded.discard(item.operation)
                return
            prior = self._items.get(item.operation)
            if item.schema == 2 and item.session == self.session and not item.snapshot_id:
                item = replace(
                    item, snapshot_id=prior.snapshot_id if prior else self._active_snapshot
                )
            self._store(item)
            if (
                item.action in ("install", "install-chat", "remove", "remove-chat", "rollback")
                and item.result != "running"
            ):
                self._active_snapshot = ""
                self._snapshot_request = ""
            if item.result == "failed" and item.session == self.session and sources(item.stage):
                delay = 0
                if item.detail and item.detail.first_error_ms is not None:
                    delay = max(0, item.elapsed - item.detail.first_error_ms)
                self._recent[item.operation] = (
                    time.time_ns() // 1_000_000 - delay,
                    time.monotonic() - delay / 1000,
                )
                if self.remaining():
                    self._start_scan(item)

    def _store(self, item: Incident) -> None:
        if not self.persistent:
            self._private.add(item.operation)
        self._items[item.operation] = item
        if len(self._items) > MAX_HISTORY:
            expired, old = self._items.popitem(last=False)
            if old.snapshot_id and not any(
                r.snapshot_id == old.snapshot_id for r in self._items.values()
            ):
                self._snapshots.pop(old.snapshot_id, None)
                if self._active_snapshot == old.snapshot_id:
                    self._active_snapshot = ""
            self._recent.pop(expired, None)
            if old.result != "running":
                self._private.discard(expired)
        if self.persistent and item.operation not in self._private:
            self._pending[item.operation] = item
            if len(self._pending) > MAX_HISTORY:
                self._pending.popitem(last=False)
                self.warning = "Очередь заполнена. Часть попыток не записана."
            self._schedule()

    def remaining(self) -> int:
        """Return remaining whole or partial seconds of explicit Windows diagnostics."""
        return max(0, int(self._until - time.monotonic() + 0.999))

    def start_extended(self, operation: str = "") -> bool:
        """Check a selected recent failure and watch future failures for one session."""
        with self._lock:
            self._stop_scans()
            self._cancel = threading.Event()
            self._until = time.monotonic() + EXTENDED_SECONDS
            if operation in self._recent and operation in self._items:
                _, finished = self._recent[operation]
                if time.monotonic() - finished <= EXTENDED_SECONDS:
                    self._start_scan(self._items[operation])
                    return True
            return False

    def stop_extended(self) -> None:
        """Discard late Windows results and stop waiting for the second pass."""
        with self._lock:
            self._stop_scans()

    def _stop_scans(self) -> None:
        self._until = 0.0
        self._cancel.set()
        for item in tuple(self._items.values()):
            if item.phase in ("reading", "waiting"):
                self._store(replace(item, phase="interrupted"))

    def _start_scan(self, item: Incident) -> None:
        if not self._scans.acquire(blocking=False):
            self._store(replace(item, phase="unavailable"))
            return
        pending = replace(item, phase="reading", evidence=())
        self._store(pending)
        worker = threading.Thread(
            target=self._scan,
            args=(pending, self._recent[item.operation], self._cancel, self._until),
            daemon=True,
            name="windows-events",
        )
        try:
            worker.start()
        except RuntimeError:
            self._scans.release()
            self._store(replace(pending, phase="unavailable"))

    def _scan(
        self, item: Incident, when: tuple[int, float], cancel: threading.Event, until: float
    ) -> None:
        end, finished = when
        evidence: tuple[Evidence, ...] = ()

        def update(phase: str) -> bool:
            with self._lock:
                if cancel.is_set() or item.operation not in self._items:
                    return False
                if time.monotonic() >= until:
                    phase = "interrupted"
                self._store(replace(item, phase=phase, evidence=evidence))
                return phase == "waiting"

        try:
            for attempt in range(2):
                if cancel.is_set() or time.monotonic() >= until:
                    update("interrupted")
                    return
                results = collect(item, self.root.parent, end, min(until, time.monotonic() + 3))
                if evidence:
                    # A late record may appear on the second pass or leave the 50-record window.
                    results = tuple(
                        replace(new, events=tuple(sorted(set(old.events + new.events))))
                        for old, new in zip(evidence, results, strict=True)
                    )
                evidence = results
                delay = finished + RETRY_SECONDS - time.monotonic()
                if (
                    attempt
                    or delay <= 0
                    or all(r.status in ("denied", "disabled", "missing") for r in evidence)
                ):
                    update("finished")
                    return
                if not update("waiting") or cancel.wait(
                    min(delay, max(0, until - time.monotonic()))
                ):
                    return
        except (OSError, ValueError, RuntimeError, OverflowError):
            update("unavailable")
        finally:
            self._scans.release()

    def set_persistent(self, keep: bool) -> None:
        """Disable writes without deleting previously saved files or backfilling private attempts."""
        with self._lock:
            self._stop_scans()
            self._recent.clear()
            self.persistent = keep
            self._snapshot_request = ""
            self._active_snapshot = ""
            if not keep:
                self._private.update(
                    key for key, item in self._items.items() if item.result == "running"
                )
            self._pending.clear()
            self._loading = keep
            self.warning = ""
            if keep:
                self._schedule()
            else:
                self._items = OrderedDict(
                    (key, item) for key, item in self._items.items() if item.session == self.session
                )
                self._snapshots = {
                    key: s for key, s in self._snapshots.items() if s.session_id == self.session
                }

    def clear(self, *, memory_only: bool = False) -> None:
        """Queue a deletion barrier before accepting subsequent writes."""
        with self._lock:
            self._stop_scans()
            self._recent.clear()
            self._discarded.update(
                key for key, item in self._items.items() if item.result == "running"
            )
            self._private.clear()
            self._items.clear()
            self._snapshots.clear()
            self._active_snapshot = ""
            self._snapshot_request = ""
            self._pending.clear()
            self._loading = False
            if memory_only:
                return
            self._clearing = True
            self.warning = ""
            self._schedule()

    def flush(self, timeout: float = 1.0) -> bool:
        """Wait a bounded time after the UI has closed or in a test."""
        with self._lock:
            worker = self._worker
        if worker:
            worker.join(timeout)
        return not worker or not worker.is_alive()

    def _schedule(self) -> None:
        if self._worker is None:
            self._worker = threading.Thread(target=self._drain, daemon=True, name="diagnostics")
            try:
                self._worker.start()
            except RuntimeError:
                self._worker = None
                self.warning = UNAVAILABLE

    def _drain(self) -> None:
        while True:
            with self._lock:
                clear, load = self._clearing, self._loading
                item = None
                if clear:
                    self._clearing = False
                elif load:
                    self._loading = False
                elif self._pending:
                    item = self._pending.popitem(last=False)[1]
                else:
                    self._worker = None
                    return
            try:
                if clear:
                    for path, _ in self._files():
                        path.unlink(missing_ok=True)
                    for path, _ in self._directory_files(self.snapshots):
                        path.unlink(missing_ok=True)
                elif load:
                    self._restore()
                elif item is not None:
                    self._write(item)
            except (OSError, ValueError, RuntimeError):
                self.warning = "Не удалось очистить всю историю на диске." if clear else UNAVAILABLE

    def _files(self) -> Iterator[tuple[Path, os.stat_result]]:
        for directory in (self.root, self.previous):
            yield from self._directory_files(directory)

    def _directory_files(self, directory: Path) -> Iterator[tuple[Path, os.stat_result]]:
        try:
            if not safe_directory(directory):
                raise ValueError
        except FileNotFoundError:
            return
        for path in directory.iterdir():
            if path.suffix not in (".json", ".part") or not ID.fullmatch(path.stem):
                continue
            info = path.lstat()
            if (
                stat.S_ISREG(info.st_mode)
                and not info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                yield path, info

    def _prune(self) -> list[Path]:
        size = 0
        kept: list[Path] = []
        limit = time.time() - MAX_AGE
        for path, info in sorted(self._files(), key=lambda pair: pair[1].st_mtime_ns, reverse=True):
            if (
                path.suffix == ".part"
                or info.st_mtime < limit
                or len(kept) >= MAX_HISTORY
                or size + info.st_size > MAX_BYTES
            ):
                if path.parent == self.root:
                    path.unlink(missing_ok=True)
            else:
                size += info.st_size
                kept.append(path)
        return kept

    def _snapshot_files(self, kept: list[Path]) -> dict[str, Path]:
        """Count each shared snapshot once. Prioritize the incident when space runs out."""
        files = list(self._directory_files(self.snapshots))
        if not files:
            return {}
        links: dict[str, float] = {}
        total = 0
        for path in kept:
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            total += info.st_size
            if path.parent == self.root:
                try:
                    item = Incident.read(path)
                    if item.snapshot_id:
                        links.setdefault(item.snapshot_id, info.st_mtime)
                except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
                    continue
        accepted = {}
        for path, info in sorted(files, key=lambda row: links.get(row[0].stem, 0), reverse=True):
            if (
                path.suffix != ".json"
                or path.stem not in links
                or info.st_size > MAX_SNAPSHOT
                or info.st_mtime < time.time() - MAX_AGE
                or total + info.st_size > MAX_BYTES
            ):
                path.unlink(missing_ok=True)
            else:
                total += info.st_size
                accepted[path.stem] = path
        return accepted

    def _restore(self) -> None:
        saved: OrderedDict[str, Incident] = OrderedDict()
        kept = self._prune()
        for path in reversed(kept):
            try:
                item = Incident.read(path)
                if (path.parent == self.previous) != (item.schema == 1):
                    raise ValueError
                if item.started < time.time() - MAX_AGE:
                    if path.parent == self.root:
                        path.unlink(missing_ok=True)
                else:
                    saved[item.operation] = item
            except (OSError, TypeError, ValueError, KeyError, RecursionError, OverflowError):
                self.warning = "Часть записей недоступна или повреждена."
        restored: dict[str, Snapshot] = {}
        try:
            files = self._snapshot_files(kept)
        except (OSError, ValueError):
            files = {}
            self.warning = "Нет доступа к снимкам среды. История операций сохранена."
        for item in saved.values():
            key = item.snapshot_id
            if key and key in files and key not in restored:
                try:
                    restored[key] = Snapshot.read(files[key], item.session)
                except (ValueError, TypeError, KeyError, OverflowError, RecursionError, OSError):
                    self.warning = (
                        "Снимок среды повреждён или недоступен. Запись операции сохранена."
                    )
        with self._lock:
            if self.persistent and not self._clearing:
                saved.update(self._items)
                while len(saved) > MAX_HISTORY:
                    saved.popitem(last=False)
                self._items = saved
                restored.update(self._snapshots)
                needed = {item.snapshot_id for item in saved.values()}
                self._snapshots = {k: v for k, v in restored.items() if k in needed}

    def _write(self, item: Incident) -> None:
        self._write_file(self.root, item.operation, item.encode(), item.operation)
        if item.snapshot_id and item.action == "environment":
            snap = self.snapshot_for(item)
            if snap:
                try:
                    self._write_file(
                        self.snapshots, item.snapshot_id, snap.encode(local=True), item.operation
                    )
                except (OSError, ValueError):
                    self.warning = "Снимок доступен только в памяти. Не удалось сохранить файл."
        if item.result != "running":
            self._snapshot_files(self._prune())

    def _write_file(self, folder: Path, key: str, data: bytes, operation: str) -> None:
        root = private_directory(folder)
        destination = root / f"{key}.json"
        temp = root / f"{uuid.uuid4().hex[:16]}.part"
        stream = temp.open("xb")
        try:
            with stream:
                stream.write(data)
            with self._lock:
                allowed = self.persistent and not self._clearing and operation not in self._private
            if allowed:
                temp.replace(destination)
        finally:
            temp.unlink(missing_ok=True)
