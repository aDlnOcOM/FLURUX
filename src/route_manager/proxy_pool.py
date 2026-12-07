"""Measure user-grouped SOCKS routes before switching the application-facing port."""

import copy
import socket
import threading
from collections.abc import Callable
from contextlib import ExitStack
from pathlib import Path
from queue import Empty, SimpleQueue

from route_manager.exits import ExitIP, country, eligible, probe
from route_manager.noise import https_path
from route_manager.profiles import Obj, port
from route_manager.routes import profile_session


def supports(profile: Obj) -> bool:
    """Return true for user-mode routes exposing a general-purpose SOCKS endpoint."""
    return (
        not profile["system_tun"]
        and not profile["kind"].startswith("tor_")
        and https_path(profile["kind"]) == "socks"
    )


class ProxyPool:
    """Supervise one opt-in pool; identify candidates by observed public IP."""

    def __init__(self, profiles: list[Obj], initial: Obj) -> None:
        group = str(initial.get("exit_group", "")).strip()
        self.profiles = [
            copy.deepcopy(p)
            for p in profiles
            if supports(p)
            and str(p.get("exit_group", "")).strip() == group
            and (group or p["id"] == initial["id"])
        ]
        self.port = port(initial["local_port"])
        self.region = country(initial.get("exit_country", ""))
        self.changes: SimpleQueue[str] = SimpleQueue()
        self.current: ExitIP | None = None

    def _rank(
        self,
        region: str,
        previous: str,
        cache: Path,
        stop: threading.Event,
        notify: Callable[[str], None],
        active_id: str = "",
    ) -> list[tuple[ExitIP, Obj]]:
        results = []
        for p in self.profiles:
            if p["id"] == active_id:
                continue
            if stop.is_set():
                raise InterruptedError("Подбор выхода остановлен.")
            notify(f"Проверка выхода · {p['name']}")
            with socket.socket() as available:
                available.bind(("127.0.0.1", 0))
                spare = available.getsockname()[1]
            test = dict(p, local_port=spare)
            try:
                with profile_session(test, cache, stop, lambda _: None):
                    observed = probe(spare, stop.is_set)
                if eligible(observed, region, previous):
                    results.append((observed, p))
            except (ValueError, OSError):
                continue
        return sorted(results, key=lambda pair: pair[0].ms)

    def run(
        self,
        cache: Path,
        stop: threading.Event,
        notify: Callable[[str], None],
        ready: Callable[[Obj], None],
    ) -> None:
        """Probe through each saved route, then verify the winner on the user's port."""
        active: Obj | None = None
        check: Callable[[], None] | None = None
        region: str | None = self.region
        with ExitStack() as live:
            while not stop.is_set():
                if region is not None:
                    current = self.current
                    ranked = self._rank(
                        region,
                        current.ip if current else "",
                        cache,
                        stop,
                        notify,
                        active["id"] if active else "",
                    )
                    if stop.is_set():
                        return
                    old = active
                    for expected, candidate in ranked:
                        live.close()
                        active = None
                        final = dict(candidate, local_port=self.port)
                        try:
                            check = live.enter_context(
                                profile_session(final, cache, stop, notify, background=True)
                            )
                            measured = probe(self.port, stop.is_set)
                            if measured.ip != expected.ip or not eligible(
                                measured, region, current.ip if current else ""
                            ):
                                raise ValueError("Выходной IP изменился во время подключения.")
                        except (ValueError, OSError):
                            live.close()
                            if stop.is_set():
                                return
                            continue
                        self.current, active = measured, final
                        self.region = region
                        ready(final)
                        notify(f"{final['name']} · {measured.label()}")
                        break
                    else:
                        if current is None or old is None:
                            raise ValueError(
                                "В группе нет доступного выхода с IP выбранной страны."
                            )
                        if active is None:
                            check = live.enter_context(
                                profile_session(old, cache, stop, notify, background=True)
                            )
                            recovered = probe(self.port, stop.is_set)
                            if recovered.ip != current.ip or recovered.country != current.country:
                                raise OSError("Не удалось восстановить прежний выход.")
                            active = old
                        ready(old)
                        notify("Новый подходящий IP не найден. Сохранён выход · " + current.label())
                    region = None
                if check:
                    check()
                if stop.wait(0.15):
                    return
                try:
                    region = country(self.changes.get_nowait())
                except Empty:
                    pass
