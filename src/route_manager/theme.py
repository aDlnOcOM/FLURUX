"""Visual system and keyboard behaviour for the FLURUX desktop console."""

import tkinter as tk
from tkinter import ttk

from route_manager import VERSION as VERSION

BG = "#101112"
PANEL = "#1b1c1e"
HERO = "#161718"
INPUT = "#242629"
LINE = "#414142"
EDGE = "#777570"
TEXT = "#f0ede6"
MUTED = "#c3c1ba"
ACCENT = "#eed08b"
GOLD_DARK = "#322d21"
DANGER = "#ffc0ad"
INK = "#17150f"
MONO = "Consolas"
DISPLAY = "Bahnschrift"


def apply_style(root: tk.Tk) -> None:
    """Use a persistent focus outline, native ttk controls and text-labelled states."""
    root.configure(bg=BG)
    s = ttk.Style(root)
    s.theme_use("clam")
    s.configure(
        ".",
        font=("Segoe UI", 10),
        background=BG,
        foreground=TEXT,
        bordercolor=LINE,
        lightcolor=LINE,
        darkcolor=LINE,
        focuscolor=ACCENT,
        selectbackground=ACCENT,
        selectforeground=INK,
    )
    s.configure("Title.TLabel", font=(DISPLAY, 22, "bold"))
    s.configure("Meta.TLabel", font=(MONO, 10), foreground=MUTED)
    s.configure("Muted.TLabel", foreground=MUTED)
    s.configure("Card.TFrame", background=PANEL)
    s.configure("Card.TLabel", background=PANEL, foreground=TEXT)
    s.configure("CardMuted.TLabel", background=PANEL, foreground=MUTED)
    s.configure("CardHeading.TLabel", background=PANEL, font=(DISPLAY, 15, "bold"))
    s.configure("Score.TLabel", background=PANEL, foreground=TEXT, font=(DISPLAY, 15, "bold"))
    s.configure("Section.TLabel", font=(DISPLAY, 17, "bold"))
    s.configure("Hero.TFrame", background=HERO)
    s.configure("Hero.TLabel", background=HERO, foreground=TEXT)
    s.configure(
        "Motion.TButton",
        font=("Segoe UI Symbol", 10),
        padding=(2, 2),
        foreground=MUTED,
        background=HERO,
        bordercolor=HERO,
        lightcolor=HERO,
        darkcolor=HERO,
    )
    s.configure("HeroTitle.TLabel", background=HERO, font=(DISPLAY, 32, "bold"))
    s.configure("Kicker.TLabel", background=HERO, foreground=ACCENT, font=(MONO, 10, "bold"))
    s.configure("Engine.TLabel", background=HERO, foreground=TEXT, font=(MONO, 10, "bold"))
    for name, fg in (("CardReady", ACCENT), ("CardError", DANGER), ("EngineState", MUTED)):
        s.configure(name + ".TLabel", background=HERO, foreground=fg)
    s.configure(
        "TButton",
        background="#28292b",
        width=0,
        padding=(10, 5),
        relief="flat",
        borderwidth=1,
        bordercolor="#28292b",
        lightcolor="#28292b",
        darkcolor="#28292b",
    )
    s.map(
        "TButton",
        background=[("disabled", PANEL), ("pressed", GOLD_DARK), ("active", "#373736")],
        foreground=[("disabled", "#aba9a2"), ("!disabled", TEXT)],
        bordercolor=[
            ("focus", ACCENT),
            ("disabled", PANEL),
            ("pressed", GOLD_DARK),
            ("active", "#373736"),
        ],
    )
    s.map(
        "TButton",
        relief=[("focus", "solid")],
        lightcolor=[("focus", ACCENT)],
        darkcolor=[("focus", ACCENT)],
    )
    s.configure(
        "Primary.TButton",
        background=ACCENT,
        foreground=INK,
        font=("Segoe UI", 10, "bold"),
        padding=(15, 6),
    )
    s.map(
        "Primary.TButton",
        background=[
            ("disabled", PANEL),
            ("pressed", "#d0af68"),
            ("active", "#ffe5ad"),
            ("!disabled", ACCENT),
        ],
        foreground=[("disabled", MUTED), ("!disabled", INK)],
        focuscolor=[("focus", INK)],
        lightcolor=[("!disabled", ACCENT)],
        darkcolor=[("!disabled", ACCENT)],
        bordercolor=[("focus", TEXT), ("!disabled", ACCENT)],
    )
    for name in ("Caption.TButton", "Close.Caption.TButton"):
        s.configure(
            name,
            font=("Segoe MDL2 Assets", 11),
            background=BG,
            foreground=TEXT,
            padding=(6, 6),
            borderwidth=0,
        )
        s.map(
            name,
            background=[
                ("active", "#8c3333" if name.startswith("Close") else "#363634"),
                ("!active", BG),
            ],
            foreground=[("!disabled", TEXT)],
        )
    for name in ("TEntry", "TCombobox"):
        s.configure(
            name,
            foreground=TEXT,
            fieldbackground=INPUT,
            insertcolor=TEXT,
            bordercolor=INPUT,
            lightcolor=INPUT,
            darkcolor=INPUT,
            background=INPUT,
            arrowcolor=ACCENT,
            padding=(7, 5),
            selectforeground=INK,
            selectbackground=ACCENT,
        )
        s.map(
            name,
            foreground=[("disabled", MUTED), ("readonly", TEXT)],
            fieldbackground=[("disabled", BG), ("readonly", INPUT)],
            bordercolor=[("focus", ACCENT)],
            lightcolor=[("focus", ACCENT)],
            darkcolor=[("focus", ACCENT)],
        )
    s.configure("TCheckbutton", indicatorbackground=INPUT, indicatorforeground=ACCENT, padding=3)
    s.configure("Simple.TCheckbutton", background=PANEL)
    s.configure(
        "Checks.Horizontal.TProgressbar",
        background=ACCENT,
        troughcolor=INPUT,
        bordercolor=INPUT,
        lightcolor=ACCENT,
        darkcolor=ACCENT,
        thickness=7,
    )
    s.configure(
        "Country.TRadiobutton",
        background=INPUT,
        foreground=TEXT,
        font=("Segoe UI", 9),
        padding=(5, 5),
        indicatorbackground=PANEL,
    )
    s.map(
        "Country.TRadiobutton",
        background=[("selected", GOLD_DARK), ("active", "#373736")],
        foreground=[("selected", ACCENT)],
        indicatorbackground=[("selected", ACCENT)],
        indicatorforeground=[("selected", INK)],
    )
    s.map(
        "TCheckbutton",
        background=[("active", GOLD_DARK)],
        indicatorbackground=[("selected", ACCENT)],
        indicatorforeground=[("selected", INK)],
    )
    s.configure(
        "TScrollbar",
        background=LINE,
        troughcolor=BG,
        arrowcolor=TEXT,
        bordercolor=BG,
        lightcolor=LINE,
        darkcolor=LINE,
        borderwidth=0,
    )
    s.configure(
        "Treeview",
        background=INPUT,
        fieldbackground=INPUT,
        foreground=TEXT,
        bordercolor=INPUT,
        lightcolor=INPUT,
        darkcolor=INPUT,
        borderwidth=0,
        rowheight=28,
    )
    s.map(
        "Treeview",
        background=[("selected", ACCENT)],
        foreground=[("selected", INK)],
        bordercolor=[("focus", ACCENT)],
    )
    s.configure(
        "Treeview.Heading",
        background=PANEL,
        foreground=MUTED,
        font=(MONO, 10),
        padding=(5, 6),
        relief="flat",
        borderwidth=0,
        bordercolor=PANEL,
        lightcolor=PANEL,
        darkcolor=PANEL,
    )
    s.map("Treeview.Heading", background=[("active", GOLD_DARK)])
    s.configure(
        "TNotebook",
        background=BG,
        bordercolor=BG,
        borderwidth=0,
        lightcolor=BG,
        darkcolor=BG,
        tabmargins=(0, 0, 0, 7),
    )
    for prefix, pad in (("", (10, 5)), ("Main.", (6, 7))):
        style = prefix + "TNotebook.Tab"
        s.configure(
            style,
            padding=pad,
            background=BG,
            foreground=MUTED,
            bordercolor=BG,
            lightcolor=BG,
            darkcolor=BG,
            borderwidth=0,
            font=("Segoe UI", 10),
        )
        s.map(
            style,
            background=[("selected", ACCENT), ("active", PANEL)],
            foreground=[("selected", INK), ("active", TEXT)],
            lightcolor=[("selected", ACCENT), ("active", PANEL), ("!selected", BG)],
            darkcolor=[("selected", ACCENT), ("active", PANEL), ("!selected", BG)],
            bordercolor=[
                ("focus", TEXT),
                ("selected", ACCENT),
                ("active", PANEL),
                ("!selected", BG),
            ],
            font=[("selected", ("Segoe UI", 10, "bold"))],
            focuscolor=[("selected", INK)],
            expand=[("selected", (0, 0, 0, 0))],
            padding=[("selected", pad)],
        )
    root.option_add("*TCombobox*Listbox.background", INPUT)
    root.option_add("*TCombobox*Listbox.foreground", TEXT)
    root.option_add("*TCombobox*Listbox.selectBackground", ACCENT)
    root.option_add("*TCombobox*Listbox.selectForeground", INK)


def text_navigation(widget: tk.Text) -> None:
    """Move through text fields with Tab and Shift+Tab without inserting characters."""

    def traverse(backwards: bool) -> str:
        next_widget = widget.tk_focusPrev() if backwards else widget.tk_focusNext()
        if next_widget:
            next_widget.focus_set()
        return "break"

    widget.bind("<Tab>", lambda _: traverse(False))
    widget.bind("<Shift-Tab>", lambda _: traverse(True))


def brand(parent: ttk.Frame) -> None:
    """Render the application's F mark and wordmark in the header."""
    mark = tk.Canvas(parent, width=33, height=33, highlightthickness=0, bg=BG, takefocus=False)
    mark.pack(side="left", padx=(0, 10))
    mark.create_polygon(0, 0, 33, 0, 33, 25, 25, 33, 0, 33, fill=ACCENT, outline="")
    mark.create_polygon(
        8,
        8,
        26,
        8,
        23,
        12,
        13,
        12,
        13,
        15,
        23,
        15,
        20,
        19,
        13,
        19,
        13,
        25,
        8,
        25,
        fill=INK,
        outline="",
    )
    ttk.Label(parent, text="FLURUX", style="Title.TLabel").pack(side="left")


class NeonFrame(tk.Canvas):
    """Paint a clipped surface and a four-sided trace, clear of all child windows."""

    def __init__(
        self, parent: tk.Misc, *, surface: str = BG, gold: bool = True, cut: int = 15
    ) -> None:
        super().__init__(
            parent,
            bg=BG,
            width=1,
            height=1,
            highlightthickness=0,
            borderwidth=0,
            relief="flat",
            takefocus=False,
        )
        self.cut = max(3, 3 * round(cut / 3))
        self.surface = surface
        self.gold = gold
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)
        self.body = ttk.Frame(
            self,
            style="Hero.TFrame"
            if surface == HERO
            else "Card.TFrame"
            if surface == PANEL
            else "TFrame",
        )
        # The rectangular client area starts beyond the bevel at both axes.
        inset = 5 + (self.cut + 1) // 2
        self.body.grid(row=0, column=0, sticky="nsew", padx=inset, pady=inset)
        self.bind("<Configure>", self._draw)

    def _draw(self, event: "tk.Event[tk.Misc]") -> None:
        self.delete("trace")
        lo = 2
        right, bottom = event.width - 1 - lo, event.height - 1 - lo
        third = min(self.cut // 3, (right - lo) // 6, (bottom - lo) // 6)
        if third < 1:
            return
        cut = 3 * third
        self.create_polygon(
            lo + cut,
            lo,
            right - cut,
            lo,
            right,
            lo + cut,
            right,
            bottom - cut,
            right - cut,
            bottom,
            lo + cut,
            bottom,
            lo,
            bottom - cut,
            lo,
            lo + cut,
            fill=self.surface,
            outline="",
            tags="trace",
        )
        # Reflect a side at each corner. The empty middle spans exactly one third
        # of the 45-degree cut; butt caps keep the glow out of the gap.
        sides = (
            (
                lo + 2 * third,
                lo + third,
                lo + cut,
                lo,
                right - cut,
                lo,
                right - 2 * third,
                lo + third,
            ),
            (
                right - third,
                lo + 2 * third,
                right,
                lo + cut,
                right,
                bottom - cut,
                right - third,
                bottom - 2 * third,
            ),
            (
                right - 2 * third,
                bottom - third,
                right - cut,
                bottom,
                lo + cut,
                bottom,
                lo + 2 * third,
                bottom - third,
            ),
            (
                lo + third,
                bottom - 2 * third,
                lo,
                bottom - cut,
                lo,
                lo + cut,
                lo + third,
                lo + 2 * third,
            ),
        )
        halo, edge = ("#50412c", "#c8a660") if self.gold else ("#353a3c", "#81898b")
        for width, color in ((3, halo), (1, edge)):
            for side in sides:
                self.create_line(
                    list(side),
                    fill=color,
                    width=width,
                    capstyle="butt",
                    joinstyle="round",
                    tags="trace",
                )
        if right - lo >= 180 and bottom - lo >= 60:
            middle = (lo + right) // 2
            tab_color = "#b4955c" if self.gold else "#767e81"
            for start, inward in ((lo, 1), (bottom, -1)):
                inner = start + inward * 3
                for offset, span in ((-24, 5), (-14, 28), (19, 5)):
                    x = middle + offset
                    self.create_polygon(
                        x,
                        start,
                        x + span,
                        start,
                        x + span - 2,
                        inner,
                        x + 2,
                        inner,
                        fill=tab_color,
                        outline="",
                        tags="trace",
                    )
