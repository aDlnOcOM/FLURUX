"""One bounded animation timer and one reusable RGB surface for both workspaces."""

import ctypes as ct
import math
import tkinter as tk
from collections.abc import Callable
from pathlib import Path
from time import perf_counter
from tkinter import ttk

from route_manager.accessibility import named
from route_manager.theme import HERO

ASSETS = Path(__file__).with_name("assets")
WIDTH, HEIGHT = 480, 216
HEADER = f"P6\n{WIDTH} {HEIGHT}\n255\n".encode("ascii")
PIXELS = WIDTH * HEIGHT * 3


class _Block(ct.Structure):
    """Tk 8.6 Tk_PhotoImageBlock for a packed, opaque RGB buffer."""

    _fields_ = [
        ("pixels", ct.c_void_p),
        ("width", ct.c_int),
        ("height", ct.c_int),
        ("pitch", ct.c_int),
        ("stride", ct.c_int),
        ("offsets", ct.c_int * 4),
    ]


def _photo_writer(
    root: tk.Tk, photo: tk.PhotoImage, address: int, x: int, y: int
) -> Callable[[], bool] | None:
    """Avoid Tcl string and PPM copies on the shipped Tk 8.6 runtime."""
    if tk.TkVersion != 8.6 or not hasattr(root.tk, "interpaddr"):
        return None
    module = ct.WinDLL("kernel32").GetModuleHandleW
    module.argtypes = [ct.c_wchar_p]
    module.restype = ct.c_void_p
    handle = module("tk86t.dll")
    if not handle:
        return None
    try:
        lib = ct.CDLL("tk86t.dll", handle=handle)
        find = lib.Tk_FindPhoto
        put = lib.Tk_PhotoPutBlock
    except (OSError, AttributeError):
        return None
    find.argtypes = [ct.c_void_p, ct.c_char_p]
    find.restype = ct.c_void_p
    put.argtypes = [ct.c_void_p, ct.c_void_p, ct.POINTER(_Block), *([ct.c_int] * 5)]
    put.restype = ct.c_int
    interp = root.tk.interpaddr()
    name = str(photo).encode("ascii")
    block = _Block(address, WIDTH, HEIGHT, WIDTH * 3, 3, (ct.c_int * 4)(0, 1, 2, 0))

    def upload() -> bool:
        image = find(interp, name)
        return bool(image) and put(interp, image, ct.byref(block), x, y, WIDTH, HEIGHT, 1) == 0

    return upload


def system_motion() -> bool:
    """Honor Windows' accessibility preference for client-area animations."""
    enabled = ct.c_int()
    ok = ct.windll.user32.SystemParametersInfoW(0x1042, 0, ct.byref(enabled), 0)
    return not ok or bool(enabled.value)


class RouteMotion:
    """Present the native 3D scene only while its Tk canvas is visible."""

    def __init__(
        self, root: tk.Tk, preference: str, save: Callable[[str], None], *, admin: bool = False
    ) -> None:
        self.root = root
        self.save = save
        self.preference = preference if preference in ("on", "off", "reduced") else "system"
        self.playing = self.preference == "on" or (
            self.preference in ("system", "reduced") and system_motion()
        )
        self.timer: str | None = None
        self.view: tk.Canvas | None = None
        self.views: set[tk.Canvas] = set()
        self.buttons: list[ttk.Button] = []
        self.last = 0.0
        self.phase = 0.0
        self.energy = 0.0
        self.connected = False
        self.cost = 0.0
        self.frames = 0
        self.draw: Callable[[int, int, float, float, float], int] | None = None
        self.photo = tk.PhotoImage(master=root, file=ASSETS / "route.png")
        if admin:
            return
        try:
            native = ct.CDLL(str(ASSETS / "RouteMotion.dll"), winmode=0x800)
            draw = native.draw_route_v1
            draw.argtypes = [ct.c_void_p, ct.c_uint, ct.c_float, ct.c_float, ct.c_float]
            draw.restype = ct.c_int
            self.draw = draw
        except (OSError, AttributeError):
            return
        self.buffer = ct.create_string_buffer(HEADER, len(HEADER) + PIXELS)
        self.address = ct.addressof(self.buffer) + len(HEADER)
        self.origin = ((self.photo.width() - WIDTH) // 2, (self.photo.height() - HEIGHT) // 2)
        self.upload = _photo_writer(root, self.photo, self.address, *self.origin)
        root.bind("<Unmap>", self._unmap, add="+")
        root.bind("<Map>", self._map, add="+")

    def canvas(self, parent: ttk.Frame) -> tk.Canvas:
        """Attach a view without creating a second texture or timer."""
        view = tk.Canvas(
            parent, bg=HERO, highlightthickness=0, borderwidth=0, width=1, height=1, takefocus=False
        )
        image = view.create_image(0, 0, image=self.photo)
        view.bind("<Configure>", lambda e: view.coords(image, e.width / 2, e.height / 2))
        if self.draw:
            self.views.add(view)
            button = ttk.Button(
                view, command=self.toggle, style="Motion.TButton", width=3, takefocus=True
            )
            button.place(relx=1, rely=1, anchor="se", x=-3, y=-3)
            self.buttons.append(button)
            self._labels()
        return view

    def _labels(self) -> None:
        for button in self.buttons:
            button.configure(text="Ⅱ" if self.playing else "▶")
            named(button, "Приостановить анимацию" if self.playing else "Включить анимацию")

    def _map(self, event: "tk.Event[tk.Misc]") -> None:
        if isinstance(event.widget, tk.Canvas) and event.widget in self.views:
            self.view = event.widget
        elif event.widget is not self.root:
            return
        self._resume()

    def _unmap(self, event: "tk.Event[tk.Misc]") -> None:
        if event.widget is self.view:
            self.view = None
            self.stop()
        elif event.widget is self.root:
            self.stop()

    def _resume(self) -> None:
        if self.playing and self.draw and self.view and self.timer is None:
            self.last = perf_counter()
            self.timer = self.root.after(16, self._tick)

    def toggle(self) -> None:
        """Pause in place or continue from the same pose on either page."""
        self.apply_preference("off" if self.playing else "on")
        self.save(self.preference)

    def apply_preference(self, preference: str) -> None:
        """Reflect an already confirmed animation choice without another disk write."""
        self.preference = preference
        self.playing = preference == "on" or (
            preference in ("system", "reduced") and system_motion()
        )
        self._labels()
        if self.playing:
            self._resume()
        else:
            self.stop()

    def stop(self) -> None:
        """Retire the pending callback immediately on hide, minimize or close."""
        if self.timer is not None:
            self.root.after_cancel(self.timer)
            self.timer = None

    def _period(self, focus: str) -> float:
        # Tk also reports focus inside dialogs and drop-downs belonging to this interpreter.
        active = bool(focus) and str(self.root.tk.call("winfo", "toplevel", focus)) == str(
            self.root
        )
        return max(
            1 / (12 if self.preference == "reduced" else 30) if active else 1 / 8,
            min(0.16, self.cost * 12),
        )

    def _tick(self) -> None:
        self.timer = None
        if not self.playing or not self.draw or not self.view or not self.view.winfo_viewable():
            return
        start = perf_counter()
        dt = min(0.20, max(0.0, start - self.last))
        self.last = start
        self.energy += (float(self.connected) - self.energy) * (1.0 - math.exp(-dt * 3.0))
        self.phase = (self.phase + dt * (0.84 + 0.32 * self.energy)) % 86400
        scale = max(
            0.25, min(1.0, (self.view.winfo_height() - 6) / 208, self.view.winfo_width() / 327)
        )
        if not self.draw(self.address, PIXELS, self.phase, self.energy, scale):
            self.stop()
            return
        if not self.upload or not self.upload():
            self.root.tk.call(
                str(self.photo), "put", self.buffer.raw, "-format", "PPM", "-to", *self.origin
            )
        self.frames += 1
        elapsed = perf_counter() - start
        self.cost = 0.88 * self.cost + 0.12 * elapsed
        # Back off on slower machines. Never queue catch-up frames after a busy event loop.
        period = self._period(str(self.root.tk.call("focus", "-displayof", self.root)))
        self.timer = self.root.after(max(5, round(1000 * (period - elapsed))), self._tick)
