"""Bounded site sampling for long-running desktop trials."""

import threading
from queue import SimpleQueue
from time import monotonic

from route_manager.config import Settings
from route_manager.flurux_checks import service_datagrams, service_home
from route_manager.flurux_policy import Policy
from route_manager.stability import SITES, Plan, Probe, Stability


class Monitor:
    """Schedule at most one outstanding request per site and never replay missed rounds."""

    def __init__(
        self, plan: Plan, cfg: Settings, report: Stability, start: float, *, server: str = ""
    ) -> None:
        self.plan = plan
        self.cfg = cfg
        self.report = report
        self.start = start
        self.stop = threading.Event()
        self.results: SimpleQueue[Probe] = SimpleQueue()
        self.workers: dict[str, threading.Thread] = {}
        self.blocked: set[str] = set()
        self.slot = -1
        self.server = server
        if "udp" in plan.tasks and not server:
            raise ValueError("Укажите узел STUN.")
        policy = Policy.read(cfg.flurux_options)
        for key, enabled in (("youtube", policy.youtube), ("discord", policy.discord)):
            if key in plan.tasks and not enabled:
                self.blocked.add(key)
                self.report.probe(Probe(key, 0, 0, "disabled"))

    def _sample(self, task: str) -> None:
        first = monotonic() - self.start
        if self.stop.is_set() or first >= self.plan.seconds:
            return
        try:
            if task == "udp":
                samples = service_datagrams(self.cfg, self.server, self.stop)
                self.results.put(
                    Probe(task, first, monotonic() - self.start, "udp", datagrams=samples)
                )
                return
            row = service_home(self.cfg, task, self.stop)
            status = (
                "limited"
                if row.limited
                else {"Успешно": "ok", "Сбой": "failed"}.get(row.status, "missing")
            )
            ms = row.measurement.ms if row.measurement else None
            self.results.put(
                Probe(task, first, monotonic() - self.start, status, row.family, ms, row.value)
            )
        except InterruptedError:
            return
        except (OSError, ValueError):
            self.results.put(Probe(task, first, monotonic() - self.start, "missing"))

    def poll(self, at: float, *, ready: bool = True) -> bool:
        """Drain responses and return true only after all cancelled workers have exited."""
        if at >= self.plan.seconds:
            self.stop.set()
        self.workers = {task: t for task, t in self.workers.items() if t.is_alive()}
        while not self.results.empty():
            result = self.results.get_nowait()
            if self.stop.is_set() and result.end > at:
                continue
            if result.status == "limited":
                self.blocked.add(result.task)
            self.report.probe(result)
        if self.stop.is_set():
            return not self.workers
        slot = int(at // self.plan.interval)
        if ready and self.slot != slot and self.cfg.mode != "tor":
            self.slot = slot
            for task in (*SITES, "udp"):
                if (
                    task in self.plan.tasks
                    and task not in self.workers
                    and task not in self.blocked
                ):
                    worker = threading.Thread(
                        target=self._sample, args=(task,), name="stability-" + task, daemon=True
                    )
                    self.workers[task] = worker
                    worker.start()
        return False
