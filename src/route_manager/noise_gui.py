"""Edit a strategy's independent traffic options in a keyboard-accessible dialog."""

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk

from route_manager.accessibility import named
from route_manager.editor_view import EditorDialog
from route_manager.noise import TOR_PADDING, Noise


def edit_noise(
    parent: tk.Misc,
    label: str,
    value: Noise,
    path: str,
    *,
    tor: bool,
    zapret: bool,
    save: Callable[[Noise], None],
) -> None:
    """Show the options supported by the selected engines."""
    win = EditorDialog(parent)
    win.title("Настройки шума · FLURUX")
    win.transient(parent.winfo_toplevel())
    frame = ttk.Frame(win, padding=14)
    frame.pack(fill="both", expand=True)
    frame.columnconfigure(1, weight=1)
    ttk.Label(frame, text=label, wraplength=430, style="Section.TLabel").grid(
        row=0, columnspan=2, sticky="w"
    )
    active = tk.BooleanVar(win, value=value.path != "off")
    check = ttk.Checkbutton(frame, text="Фоновый HTTPS к своему серверу", variable=active)
    check.grid(row=1, columnspan=2, sticky="w", pady=(8, 0))
    hint = (
        "Через SOCKS5 этой стратегии. Имя сервера разрешает прокси."
        if path == "socks"
        else "Отдельный HTTPS-запрос по таблице маршрутов Windows. Для VPN путь зависит от его правил."
    )
    ttk.Label(frame, text=hint, wraplength=430).grid(row=2, columnspan=2, sticky="w")
    values = []
    entries = []
    for row, (title, initial) in enumerate(
        (
            ("HTTPS-адрес для POST", value.url),
            ("Интервал, с · 10–3600", value.interval),
            ("Тело запроса, байт · 64–4096", value.size),
            ("Лимит тел за сеанс, КиБ · 1–1024", value.budget),
        ),
        3,
    ):
        ttk.Label(frame, text=title).grid(row=row, column=0, sticky="w", padx=(0, 8))
        var = tk.StringVar(win, value=str(initial))
        values.append(var)
        entry = named(ttk.Entry(frame, textvariable=var, width=32), title)
        entry.grid(row=row, column=1, sticky="ew", pady=2)
        entries.append(entry)

    def toggle() -> None:
        for entry in entries:
            entry.state(["!disabled" if active.get() else "disabled"])

    check.configure(command=toggle)
    toggle()
    default_fake = "Как в профиле"
    padding = tk.StringVar(win, value=TOR_PADDING[value.padding])
    repeats = tk.StringVar(win, value=str(value.repeats) if value.repeats else default_fake)
    for row, (title, var, choices, supported) in enumerate(
        (
            ("Заполнение канала Tor", padding, tuple(TOR_PADDING.values()), tor),
            (
                "Повторы действия Fake в Zapret",
                repeats,
                (default_fake, *map(str, range(1, 9))),
                zapret,
            ),
        ),
        7,
    ):
        ttk.Label(frame, text=title).grid(row=row, column=0, sticky="w")
        named(
            ttk.Combobox(
                frame,
                textvariable=var,
                values=choices,
                state="readonly" if supported else "disabled",
            ),
            title,
        ).grid(row=row, column=1, sticky="ew", pady=2)
    message = tk.StringVar(win, value="Изменения вступят в силу при следующем запуске стратегии.")
    ttk.Label(frame, textvariable=message, wraplength=430).grid(
        row=9, columnspan=2, sticky="w", pady=6
    )

    def apply() -> None:
        try:
            try:
                interval, size, budget = (int(v.get()) for v in values[1:])
            except ValueError:
                raise ValueError("Введите целые числа для интервала, размера и лимита.") from None
            options = Noise(
                path if active.get() else "off",
                values[0].get().strip(),
                interval,
                size,
                budget,
                next(k for k, v in TOR_PADDING.items() if v == padding.get()),
                0 if repeats.get() == default_fake else int(repeats.get()),
            )
            options.validate(path, tor=tor, zapret=zapret)
            save(options)
        except (OSError, ValueError) as exc:
            message.set(str(exc))
            return
        win.destroy()

    actions = ttk.Frame(frame)
    actions.grid(row=10, columnspan=2, sticky="e")
    ttk.Button(actions, text="Применить", command=apply, style="Primary.TButton").pack(side="left")
    ttk.Button(actions, text="Отмена", command=win.destroy).pack(side="left", padx=4)
    win.bind("<Return>", lambda _: apply())
    win.bind("<Escape>", lambda _: win.destroy())
    win.grab_set()
    check.focus_set()
