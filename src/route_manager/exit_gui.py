"""Keyboard-accessible country picker shared by Tor and saved proxy pools."""

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from route_manager.accessibility import named
from route_manager.countries import REGIONS
from route_manager.editor_view import EditorDialog
from route_manager.exits import ExitIP, country


def edit_exit(
    parent: tk.Misc,
    region: str,
    *,
    current: ExitIP | None,
    hint: str,
    apply: Callable[[str, bool], None],
) -> None:
    """Choose a country and explicitly reconnect an active route."""
    win = EditorDialog(parent)
    win.title("Выходной IP · FLURUX")
    win.transient(parent.winfo_toplevel())
    body = ttk.Frame(win, padding=14)
    body.pack(fill="both", expand=True)
    if current is not None:
        location = REGIONS.get(current.country, current.country)
        ttk.Label(body, text=f"Текущий выход · {location} · {current.ip}").pack(anchor="w")
        ttk.Button(
            body, text="Другой IP в этой стране", command=lambda: submit(same_country=True)
        ).pack(anchor="w", pady=(4, 12))
    ttk.Label(body, text="Страна выходного IP", style="Section.TLabel").pack(anchor="w")
    value = tk.StringVar(win, value=REGIONS.get(region, region))
    box = named(
        ttk.Combobox(body, textvariable=value, values=tuple(REGIONS.values()), height=14),
        "Страна выходного IP",
    )

    def filter_countries() -> None:
        query = value.get().strip().casefold()
        names = tuple(REGIONS.values())
        if query and not any(query == name.casefold() for name in names):
            names = tuple(
                name
                for code, name in REGIONS.items()
                if query in name.casefold() or query == code.lower()
            )
        box.configure(values=names)

    box.configure(postcommand=filter_countries)
    box.pack(fill="x", pady=6)
    ttk.Label(
        body,
        text=hint
        + " Введите часть названия и раскройте список или укажите код страны. Доступность зависит от выходных узлов. «Авто» выбирает самый быстрый из проверенных выходов по времени ответа HTTPS.",
        wraplength=400,
    ).pack(fill="x")
    message = tk.StringVar(win)
    ttk.Label(body, textvariable=message, wraplength=400).pack(fill="x")

    def submit(*, same_country: bool = False) -> None:
        try:
            if same_country and current is not None:
                apply(current.country, False)
            else:
                apply(country(value.get()), True)
        except (OSError, ValueError) as exc:
            message.set(str(exc))
            return
        win.destroy()

    bar = ttk.Frame(body)
    bar.pack(anchor="e", pady=(8, 0))
    ttk.Button(
        bar, text="Сменить IP" if current else "Применить", command=submit, style="Primary.TButton"
    ).pack(side="left")
    ttk.Button(bar, text="Отмена", command=win.destroy).pack(side="left", padx=4)
    box.bind("<Return>", lambda _: submit())
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    box.focus_set()
    box.selection_range(0, "end")
