"""Keyboard-accessible country picker shared by Tor and saved proxy pools."""

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from route_manager.accessibility import named
from route_manager.exits import REGIONS, country


def edit_exit(
    parent: tk.Misc, region: str, *, active: bool, hint: str, apply: Callable[[str], None]
) -> None:
    """Choose a country and explicitly reconnect an active route."""
    win = tk.Toplevel(parent)
    win.title("Выходной IP · FLURUX")
    win.transient(parent.winfo_toplevel())
    body = ttk.Frame(win, padding=14)
    body.pack(fill="both", expand=True)
    ttk.Label(body, text="Страна выходного IP", style="Section.TLabel").pack(anchor="w")
    value = tk.StringVar(win, value=REGIONS.get(region, region))
    box = named(
        ttk.Combobox(body, textvariable=value, values=tuple(REGIONS.values())),
        "Страна выходного IP",
    )
    box.pack(fill="x", pady=6)
    ttk.Label(
        body,
        text=hint
        + " Можно ввести двухбуквенный код страны. В режиме «Авто» используется выход с наименьшим временем ответа HTTPS среди проверенных.",
        wraplength=400,
    ).pack(fill="x")
    message = tk.StringVar(win)
    ttk.Label(body, textvariable=message, wraplength=400).pack(fill="x")

    def submit() -> None:
        try:
            apply(country(value.get()))
        except (OSError, ValueError) as exc:
            message.set(str(exc))
            return
        win.destroy()

    bar = ttk.Frame(body)
    bar.pack(anchor="e", pady=(8, 0))
    ttk.Button(
        bar, text="Сменить IP" if active else "Применить", command=submit, style="Primary.TButton"
    ).pack(side="left")
    ttk.Button(bar, text="Отмена", command=win.destroy).pack(side="left", padx=4)
    win.bind("<Return>", lambda _: submit())
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    box.focus_set()
