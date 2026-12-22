"""One explicitly approved Windows helper for sequential zapret2 comparison runs."""

import ctypes as ct
import mmap
import os
import struct
import threading
import uuid
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as wt
from time import monotonic

from route_manager import flowseal, route_trace
from route_manager.config import ZapretConfig
from route_manager.engine_metrics import EngineReading, engine_reading
from route_manager.private_files import kernel
from route_manager.security import check_guard_rights, guard_path
from route_manager.task_policy import IPSETS
from route_manager.windows import close_handle, elevated_process, process_exit_code, wait_handle
from route_manager.zapret_lists import Lists, shared_lists
from route_manager.zapret_presets import PRESETS, Preset

kernel.ResetEvent.argtypes = [wt.HANDLE]


class Benchmark:
    """Keep the fixed-profile helper available only for the lifetime of one user-initiated test."""

    def __init__(self, stack: ExitStack) -> None:
        self.stack = stack
        self.process = 0
        self.events: dict[str, int] = {}
        self.scope: Lists | None = None
        self.fixed: tuple[str, ...] = ()
        self.metrics: Callable[[EngineReading], None] | None = None

    @staticmethod
    def _fixed(cfg: ZapretConfig) -> tuple[str, ...]:
        if not cfg.adaptive:
            return ()
        return (
            cfg.adaptive.code("split"),
            cfg.tcp_ports,
            cfg.udp_ports,
            cfg.ip_family,
            str(cfg.repeats),
        )

    def _open(self, cfg: ZapretConfig) -> None:
        exe = guard_path()
        nonce = uuid.uuid4().hex
        prefix = "Local\\FLURUX-" + nonce
        with ExitStack() as stack:
            for suffix in ("stop", "ready", "done", "quit", "request"):
                handle = kernel.CreateEventW(
                    None, suffix != "request", False, prefix + "-" + suffix
                )
                if not handle:
                    raise ct.WinError(ct.get_last_error())
                stack.callback(close_handle, handle)
                if ct.get_last_error() == 183:
                    raise OSError("Канал диагностики уже существует.")
                self.events[suffix] = handle
            self.slot = stack.enter_context(mmap.mmap(-1, 64, tagname=prefix + "-slot"))
            self.fixed = self._fixed(cfg)
            route_trace.mark("start")
            self.process = elevated_process(
                exe,
                [
                    "adaptive-v2" if self.fixed else "benchmark",
                    str(os.getpid()),
                    nonce,
                    stack.enter_context(shared_lists(cfg.lists)),
                    *self.fixed,
                ],
                exe.parent,
            )
            self.scope = cfg.lists
            stack.callback(self._close)
            self.stack.enter_context(stack.pop_all())

    def _close(self) -> None:
        kernel.SetEvent(self.events["quit"])
        kernel.SetEvent(self.events["stop"])
        try:
            wait_handle(self.process, 10000)
        finally:
            close_handle(self.process)

    @contextmanager
    def running(self, cfg: ZapretConfig, stop: threading.Event) -> Iterator[Callable[[], None]]:
        """Switch profiles only after the prior engine released its job and file lock."""
        if stop.is_set():
            raise InterruptedError("Проверка отменена.")
        if cfg.adaptive:
            payload = struct.pack("<II", cfg.adaptive.selection_id(cfg.strategy), 0)
        elif cfg.strategy.startswith("fs-"):
            profile = cfg.strategy[3:].encode("ascii")
            payload = struct.pack(
                "<II49sBBBB",
                60,
                0,
                profile,
                tuple(flowseal.GAME).index(cfg.tcp_ports),
                tuple(flowseal.YOUTUBE).index(cfg.udp_ports),
                ("both", "ipv4", "ipv6").index(cfg.ip_family),
                tuple(IPSETS).index(cfg.ipset),
            )
        else:
            index = PRESETS.index(Preset(cfg.strategy, cfg.ip_family, cfg.tcp_ports))
            payload = struct.pack("<II", index, 0)
        if not self.process:
            route_trace.mark("files")
            self._open(cfg)
        route_trace.mark("start")
        if self.scope != cfg.lists or self.fixed != self._fixed(cfg):
            raise ValueError("Изменились адреса или параметры тестовой сессии.")

        def alive() -> None:
            if wait_handle(self.process):
                rc = process_exit_code(self.process)
                check_guard_rights(rc)
                route_trace.process_exit(rc)
                if cfg.adaptive and rc == 87:
                    raise OSError(
                        "Помощник не поддерживает раздельный подбор. Обновите или восстановите FLURUX."
                    )
                raise OSError(f"Помощник диагностики завершился с кодом {rc}.")
            if wait_handle(self.events["done"]):
                kind, rc = struct.unpack_from("<iI", self.slot)
                if kind == -1:
                    route_trace.process_exit(rc)
                    raise OSError(f"Движок завершился до окончания измерения. Код процесса {rc}.")
                if kind == -2 and rc:
                    raise ct.WinError(rc)
                raise OSError("Проверка завершилась без подтверждения кода процесса.")

        for key in ("stop", "ready", "done"):
            if not kernel.ResetEvent(self.events[key]):
                raise ct.WinError(ct.get_last_error())
        self.slot[:] = payload.ljust(64, b"\0")
        if not kernel.SetEvent(self.events["request"]):
            raise ct.WinError(ct.get_last_error())
        try:
            limit = monotonic() + 25
            while not wait_handle(self.events["ready"], 100):
                if stop.is_set():
                    raise InterruptedError("Проверка отменена.")
                alive()
                if monotonic() > limit:
                    raise TimeoutError("Движок не сообщил о готовности.")
            alive()
            if cfg.adaptive and self.metrics:
                startup = engine_reading(self.slot[:], payload[0], startup=True)
                if startup:
                    self.metrics(startup)
            yield alive
        finally:
            kernel.SetEvent(self.events["stop"])
            while not wait_handle(self.events["done"], 100):
                if wait_handle(self.process):
                    break
            else:
                if cfg.adaptive and self.metrics:
                    active = engine_reading(self.slot[:], payload[0], startup=False)
                    if active:
                        self.metrics(active)
