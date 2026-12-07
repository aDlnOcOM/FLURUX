"""Offline resolver picker and the user's encrypted DNS address book."""

import json
import sqlite3
import tkinter as tk
from collections.abc import Callable
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tkinter import messagebox, ttk

from route_manager.accessibility import named
from route_manager.dns_catalog import PORTS, PROTOCOLS, Resolver, presets
from route_manager.profiles import protect


class AddressBook:
    """Keep private resolver entries independent of copies in active profiles."""

    def __init__(self, path: Path) -> None:
        self.path = path
        with closing(sqlite3.connect(path)) as db, db:
            db.execute(
                "CREATE TABLE IF NOT EXISTS entries(id INTEGER PRIMARY KEY AUTOINCREMENT, data BLOB NOT NULL)"
            )

    def entries(self) -> dict[int, Resolver]:
        """Load saved entries in stable order."""
        with closing(sqlite3.connect(self.path)) as db:
            entries = {}
            for key, encrypted in db.execute("SELECT id,data FROM entries ORDER BY id"):
                data = json.loads(protect(encrypted, decrypt=True))
                entries[key] = Resolver.read(
                    data, tunneled=isinstance(data, dict) and data.get("vpn") is True
                )
            return entries

    def save(self, item: Resolver, key: int | None) -> int:
        """Insert a copy or update one user-owned entry."""
        item.server(tunneled=item.vpn)
        encrypted = protect(json.dumps(asdict(item), ensure_ascii=False).encode())
        with closing(sqlite3.connect(self.path)) as db, db:
            if key is None:
                row = db.execute("INSERT INTO entries(data) VALUES(?)", (encrypted,)).lastrowid
                assert row is not None
                return row
            if not db.execute("UPDATE entries SET data=? WHERE id=?", (encrypted, key)).rowcount:
                raise ValueError("Запись уже удалена. Сохраните её как новую.")
            return key

    def delete(self, key: int) -> None:
        """Remove one user entry. Profiles retain their own copies."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DELETE FROM entries WHERE id=?", (key,))


class DnsDialog(tk.Toplevel):
    """Select, customize and apply a resolver to the FLURUX DNS profile."""

    def __init__(
        self,
        parent: tk.Misc,
        book: AddressBook,
        current: Resolver,
        apply: Callable[[Resolver], bool],
        *,
        tunneled: bool = False,
    ) -> None:
        self.book, self.apply_profile = book, apply
        self.tunneled = tunneled
        self.items = book.entries()
        super().__init__(parent)
        self.title("База DNS · FLURUX")
        self.transient(parent.winfo_toplevel())
        frame = ttk.Frame(self, padding=14)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        ttk.Label(frame, text="База DNS", style="Section.TLabel").grid(
            row=0, columnspan=2, sticky="w"
        )
        ttk.Label(frame, text="Запись").grid(row=1, column=0, sticky="w")
        self.selected = named(ttk.Combobox(frame, state="readonly", width=42), "Запись из базы DNS")
        self.selected.grid(row=1, column=1, sticky="ew")
        self.selected.bind("<<ComboboxSelected>>", lambda _: self.select())
        self.fields: dict[str, tk.StringVar] = {}
        self.controls: dict[str, ttk.Widget] = {}
        for row, (field, label) in enumerate(
            (
                ("name", "Название"),
                ("protocol", "Протокол"),
                ("address", "IPv4 или IPv6"),
                ("port", "Порт"),
                ("tls_name", "Имя сертификата TLS"),
                ("path", "Путь DoH"),
                ("interface", "Интерфейс Windows"),
            ),
            2,
        ):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 8))
            var = tk.StringVar(self)
            self.fields[field] = var
            control: ttk.Widget
            if field == "protocol":
                control = ttk.Combobox(
                    frame, textvariable=var, values=tuple(PROTOCOLS.values()), state="readonly"
                )
                control.bind("<<ComboboxSelected>>", lambda _: self.protocol_changed())
            else:
                control = ttk.Entry(frame, textvariable=var)
            self.controls[field] = named(control, label)
            control.grid(row=row, column=1, sticky="ew", pady=2)
        self.message = tk.StringVar(self)
        ttk.Label(frame, textvariable=self.message, wraplength=450).grid(
            row=9, columnspan=2, sticky="w", pady=6
        )
        actions = ttk.Frame(frame)
        actions.grid(row=10, columnspan=2, sticky="ew")
        ttk.Button(actions, text="Сохранить копию", command=lambda: self.save(copy=True)).pack(
            side="left"
        )
        self.update_btn = ttk.Button(
            actions, text="Обновить запись", command=lambda: self.save(copy=False)
        )
        self.update_btn.pack(side="left", padx=4)
        self.remove_btn = ttk.Button(actions, text="Удалить…", command=self.remove)
        self.remove_btn.pack(side="left")
        row2 = ttk.Frame(frame)
        row2.grid(row=11, columnspan=2, sticky="e", pady=(8, 0))
        ttk.Button(
            row2, text="Применить к профилю", style="Primary.TButton", command=self.use
        ).pack(side="left")
        ttk.Button(row2, text="Закрыть", command=self.destroy).pack(side="left", padx=4)
        self.current = current
        self.refresh()
        self.grab_set()
        self.selected.focus_set()
        self.bind("<Escape>", lambda _: self.destroy())

    def refresh(self, key: int | None = None) -> None:
        """Reload the picker after a library change."""
        self.items = self.book.entries()
        self.rows = [(None, self.current), *((None, v) for v in presets()), *self.items.items()]
        self.selected.configure(
            values=[
                ("Из профиля" if i == 0 else "Мои" if k is not None else "Базовые")
                + f" · {v.name} · {PROTOCOLS[v.protocol]}"
                for i, (k, v) in enumerate(self.rows)
            ]
        )
        self.selected.current(next((i for i, (k, _) in enumerate(self.rows) if k == key), 0))
        self.select()

    def select(self) -> None:
        """Fill the form from the selected record."""
        key, item = self.rows[self.selected.current()]
        self.vpn = item.vpn
        for name, var in self.fields.items():
            value = getattr(item, name)
            var.set(PROTOCOLS[value] if name == "protocol" else str(value))
        for btn in (self.update_btn, self.remove_btn):
            btn.state(["disabled" if key is None else "!disabled"])
        self.protocol_changed(reset=False)

    def protocol_changed(self, reset: bool = True) -> None:
        """Show fields required by this transport."""
        proto = next(k for k, v in PROTOCOLS.items() if v == self.fields["protocol"].get())
        if reset:
            self.fields["port"].set(str(PORTS[proto]))
            if proto == "https" and not self.fields["path"].get():
                self.fields["path"].set("/dns-query")
        for name, enabled in (
            ("address", proto != "local"),
            ("port", proto != "local"),
            ("interface", proto != "local" and not self.tunneled),
            ("tls_name", proto in ("tls", "https")),
            ("path", proto == "https"),
        ):
            self.controls[name].state(["!disabled" if enabled else "disabled"])
        self.message.set(
            "DNS пойдёт через выход выбранного туннеля. Укажите IP, доступный с этого выхода."
            if self.tunneled
            else "AmneziaDNS доступен внутри вашего VPN. Введите его внутренний IP и имя адаптера Windows."
            if self.vpn
            else "Системный режим использует резолвер Windows."
            if proto == "local"
            else "Для UDP и TCP запросы передаются открыто."
            if proto in ("udp", "tcp")
            else "TLS-сертификат проверяется по указанному имени."
        )

    def value(self) -> Resolver:
        """Create a validated snapshot from enabled fields."""
        data = {k: v.get().strip() for k, v in self.fields.items()}
        proto = next(k for k, v in PROTOCOLS.items() if v == data["protocol"])
        try:
            port = int(data["port"]) if proto != "local" else 0
        except ValueError:
            raise ValueError("Введите номер порта.") from None
        item = Resolver(
            data["name"],
            proto,
            data["address"] if proto != "local" else "",
            port,
            data["tls_name"] if proto in ("https", "tls") else "",
            data["path"] if proto == "https" else "",
            data["interface"] if proto != "local" else "",
            self.vpn,
        )
        item.server(tunneled=self.tunneled)
        return item

    def use(self) -> None:
        """Copy the selected DNS into a profile draft."""
        try:
            if self.apply_profile(self.value()):
                self.destroy()
        except (ValueError, OSError) as exc:
            self.message.set(str(exc))

    def save(self, *, copy: bool) -> None:
        """Save a new or edited entry."""
        try:
            key = self.rows[self.selected.current()][0]
            if not copy and key is None:
                return
            self.refresh(self.book.save(self.value(), None if copy else key))
            self.message.set("Запись сохранена в вашей базе DNS.")
        except (OSError, ValueError, sqlite3.Error) as exc:
            self.message.set(str(exc))

    def remove(self) -> None:
        """Confirm and delete a selected custom entry."""
        key, item = self.rows[self.selected.current()]
        if key is not None and messagebox.askyesno(
            "Удалить из базы DNS", f"Удалить «{item.name}»?", parent=self
        ):
            try:
                self.book.delete(key)
                self.refresh()
            except (OSError, ValueError, sqlite3.Error) as exc:
                self.message.set(str(exc))
