"""Measure packaged 0.8.2 UI initialization in isolated profiles."""

import argparse
import json
import logging
import os
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def sample() -> None:
    """Measure layout, then background animation on the final sample."""
    app = Path(sys.executable).parent.parent
    sys.path.insert(0, str(app / "src"))
    start = time.perf_counter()
    import tkinter as tk

    from route_manager.gui import App

    root = tk.Tk()
    root.withdraw()
    desktop = App(root, Path(os.environ["LOCALAPPDATA"]) / "legacy", app / "run.pyw")
    root.update_idletasks()
    data = {"init_ms": 1000 * (time.perf_counter() - start)}
    if "motion" in sys.argv:
        root.overrideredirect(True)
        root.geometry("1050x670+-15000+-15000")
        root.deiconify()
        root.update()
        for mode in ("off", "on"):
            desktop.motion.apply_preference(mode)
            frames = desktop.motion.frames
            tick = time.perf_counter()
            cpu = time.process_time()
            root.after(4000, root.quit)
            root.mainloop()
            elapsed = time.perf_counter() - tick
            data[mode + "_core_pct"] = 100 * (time.process_time() - cpu) / elapsed
            data[mode + "_fps"] = (desktop.motion.frames - frames) / elapsed
    desktop.motion.stop()
    desktop.incidents.flush()
    for task in root.tk.call("after", "info"):
        root.after_cancel(task)
    root.destroy()
    sys.stdout.write(json.dumps(data))


def benchmark(app: Path, count: int) -> None:
    """Run the unpacked, trusted version with its own interpreter and no real user data."""
    runtime = app.resolve() / "runtime"
    if not (app / "releases/v0.8.2.md").is_file() or count < 2:
        raise ValueError("Expected FLURUX 0.8.2 and at least two samples")
    values: list[float] = []
    for index in range(count):
        with tempfile.TemporaryDirectory(prefix="flurux-m0-") as profile:
            env = dict(
                os.environ,
                LOCALAPPDATA=profile,
                TCL_LIBRARY=str(runtime / "tcl/tcl8.6"),
                TK_LIBRARY=str(runtime / "tcl/tk8.6"),
            )
            data = json.loads(
                subprocess.check_output(
                    [
                        runtime / "python.exe",
                        "-I",
                        "-B",
                        Path(__file__).resolve(),
                        "sample",
                        *(["motion"] if index == count - 1 else []),
                    ],
                    env=env,
                    creationflags=subprocess.CREATE_NO_WINDOW,
                    timeout=40,
                )
            )
            values.append(data["init_ms"])
            logging.info("%s", data)
    logging.info("n=%d median=%.1f ms first=%.1f ms", count, statistics.median(values), values[0])


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO)
    if sys.argv[1:2] == ["sample"]:
        sample()
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("app", type=Path)
        parser.add_argument("--count", default=10, type=int)
        options = parser.parse_args()
        benchmark(options.app, options.count)
