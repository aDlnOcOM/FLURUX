"""Expose the selected form as data. Only live, visible controls accept input."""

import tkinter as tk
from collections.abc import Callable
from tkinter import ttk
from typing import Any
from weakref import WeakKeyDictionary

from route_manager.accessibility import control_name
from route_manager.theme import HERO, NeonFrame

type Node = dict[str, Any]
MAX_TEXT = 131072


class EditorList(tk.Listbox):
    """Deliver selection changes even when the host keeps Tk withdrawn."""

    def __init__(self, parent: tk.Misc, *, command: Callable[[], None], **kwargs: Any) -> None:
        super().__init__(parent, **kwargs)
        self.command = command
        self.bind("<<ListboxSelect>>", lambda _: command())


class EditorDialog(tk.Toplevel):
    """Keep the dialog controller invisible when its content is hosted in WPF."""

    def __init__(self, parent: tk.Misc, **kwargs: Any) -> None:
        super().__init__(parent, **kwargs)
        self.requested_selection: tuple[tk.Text, int, int] | None = None
        self.inline = bool(getattr(parent.winfo_toplevel(), "inline", False))
        if self.inline:
            self.withdraw()
            stack: list[EditorDialog] = getattr(parent.winfo_toplevel(), "editor_stack")
            self.editor_stack = stack
            stack.append(self)

    def destroy(self) -> None:
        """Remove closed dialogs from the navigation stack."""
        if self.inline and self in self.editor_stack:
            self.editor_stack.remove(self)
        super().destroy()

    def grab_set(self) -> None:
        """Only standalone controls need a native modal grab."""
        if not self.inline:
            super().grab_set()


def enable_inline(root: tk.Tk) -> None:
    """Set up the per-interpreter stack before the first dialog can open."""
    if not getattr(root, "inline", False):
        setattr(root, "inline", True)
        setattr(root, "editor_stack", [])


def group(kind: str, parts: list[Node]) -> Node:
    """Collapse structural wrappers without losing section boundaries."""
    items = [item for item in parts if item]
    if not items:
        return {}
    if len(items) == 1 and kind in ("row", "stack", "pair"):
        return items[0]
    return {"kind": kind, "items": items}


class EditorView:
    """Translate visible form fields without exposing Tcl names or callbacks."""

    def __init__(self, root: tk.Tk) -> None:
        enable_inline(root)
        self.dialogs: list[EditorDialog] = getattr(root, "editor_stack")
        self.tokens: WeakKeyDictionary[tk.Misc, int] = WeakKeyDictionary()
        self.counter = 0
        self.controls: dict[int, tk.Misc] = {}
        self.options: dict[int, tuple[str, ...]] = {}
        self.list_actions: dict[tk.Listbox, Callable[[], None]] = {}
        self.tabs: list[int] = []
        self.title = ""

    def clear(self) -> None:
        """Invalidate the previous page's actions."""
        self.controls.clear()
        self.options.clear()
        self.tabs.clear()

    def _token(self, field: tk.Misc) -> int:
        if field not in self.tokens:
            self.counter += 1
            self.tokens[field] = self.counter
        return self.tokens[field]

    def render(self, field: tk.Misc, title: str = "") -> Node:
        """Build a view from the active page only."""
        self.clear()
        self.title = title
        return self._node(field)

    def _node(self, field: tk.Misc) -> Node:
        if isinstance(field, (ttk.Scrollbar, tk.Menu, tk.Toplevel)) and field not in self.dialogs:
            return {}
        if isinstance(field, NeonFrame):
            return group("hero" if field.surface == HERO else "card", [self._node(field.body)])
        if isinstance(field, ttk.Separator):
            return {"kind": "line"}
        if isinstance(field, ttk.Label):
            text = str(field.cget("text"))
            if text == self.title and str(field.cget("style")) == "Section.TLabel":
                return {}
            return (
                {"kind": "label", "style": str(field.cget("style")), "text": text} if text else {}
            )
        if isinstance(field, ttk.Progressbar):
            return {
                "kind": "progress",
                "index": int(
                    float(field.cget("value")) * 100 / max(1, float(field.cget("maximum")))
                ),
            }
        if isinstance(field, ttk.Menubutton):
            menu = field.nametowidget(str(field.cget("menu")))
            if not isinstance(menu, tk.Menu):
                return {}
            last = menu.index("end")
            keys = tuple(
                str(i)
                for i in range((last if last is not None else -1) + 1)
                if menu.type(i) == "command" and menu.entrycget(i, "state") != "disabled"
            )
            node = self._control(menu, "menu", keys)
            node["text"] = str(field.cget("text"))
            node["choices"] = [str(menu.entrycget(int(i), "label")) for i in keys]
            node["disabled"] = field.instate(["disabled"])
            return node
        if isinstance(field, ttk.Notebook):
            keys = tuple(i for i in field.tabs() if field.tab(i, "state") == "normal")  # type: ignore[no-untyped-call]
            active = str(field.select())  # type: ignore[no-untyped-call]
            if active not in keys:
                return {}
            node = self._control(field, "tabs", keys)
            node["choices"] = [str(field.tab(i, "text")) for i in keys]  # type: ignore[no-untyped-call]
            node["index"] = keys.index(active)
            self.tabs.extend((node["id"], node["index"]))
            return group("stack", [node, self._node(field.nametowidget(active))])
        if isinstance(field, (ttk.Button, ttk.Checkbutton, ttk.Radiobutton)):
            if str(field.cget("text")) == "← Назад" or str(field.cget("style")) == "Motion.TButton":
                return {}
            node = self._control(field, "button" if isinstance(field, ttk.Button) else "toggle")
            node.update(
                text=str(field.cget("text")),
                style=str(field.cget("style")),
                checked=field.instate(["selected"]),
            )
            return node
        if isinstance(field, ttk.Combobox):
            values = tuple(str(s) for s in field.tk.splitlist(field.cget("values")))
            node = self._control(field, "choice", values)
            node.update(
                text=field.get(),
                choices=values,
                index=field.current(),
                readonly=field.instate(["readonly"]),
            )
            return node
        if isinstance(field, ttk.Entry):
            hidden = bool(field.cget("show"))
            node = self._control(field, "password" if hidden else "entry")
            node.update(
                text="" if hidden else field.get(),
                readonly=field.instate(["readonly"]),
                filled=hidden and bool(field.get()),
            )
            return node
        if isinstance(field, tk.Text):
            node = self._control(field, "text")
            text = field.get("1.0", "end-1c")
            dialog = field.winfo_toplevel()
            if isinstance(dialog, EditorDialog) and dialog.requested_selection:
                target, start, length = dialog.requested_selection
                if target is field and start + length <= len(text):
                    # TextBox selection counts UTF-16 code units, not Python characters.
                    node.update(
                        select_start=len(text[:start].encode("utf-16-le")) // 2,
                        select_length=len(text[start : start + length].encode("utf-16-le")) // 2,
                    )
            node.update(
                text=text[-MAX_TEXT:],
                readonly=str(field.cget("state")) == "disabled" or len(text) > MAX_TEXT,
                index=int(field.cget("height")),
            )
            return node
        if isinstance(field, tk.Listbox):
            values = tuple(field.get(0, "end"))
            node = self._control(field, "list", values)
            selection = field.curselection()  # type: ignore[no-untyped-call]
            node.update(choices=values, index=selection[0] if selection else -1)
            return node
        if isinstance(field, ttk.Treeview):
            keys = tuple(field.get_children())
            node = self._control(field, "table", keys)
            columns = list(field.tk.splitlist(field.cget("columns")))
            tree = "tree" in str(field.cget("show"))
            selection = field.selection()
            rows = []
            for key in keys:
                cells = [str(v) for v in field.item(key, "values")]
                if tree:
                    cells.insert(0, str(field.item(key, "text")))
                rows.append(cells)
            if tree:
                columns.insert(0, "#0")
            node.update(
                choices=[str(field.heading(c, "text")) for c in columns],
                rows=rows,
                index=keys.index(selection[0]) if selection and selection[0] in keys else -1,
            )
            return node
        if isinstance(field, ttk.Panedwindow):
            return group("panes", [self._node(field.nametowidget(str(p))) for p in field.panes()])  # type: ignore[no-untyped-call]
        return self._layout(field)

    def _layout(self, field: tk.Misc) -> Node:
        rows: dict[int, list[tuple[int, Node]]] = {}
        parts: list[Node] = []
        line: list[Node] = []
        for child in field.winfo_children():
            manager = child.winfo_manager()
            if not manager or isinstance(child, tk.Toplevel):
                continue
            item = self._node(child)
            if not item:
                continue
            if manager == "grid":
                info = child.grid_info()
                rows.setdefault(int(info["row"]), []).append((int(info["column"]), item))
            elif manager == "pack" and str(child.pack_info()["side"]) in ("left", "right"):
                line.append(item)
            else:
                if line:
                    parts.append(group("row", line))
                    line = []
                parts.append(item)
        if line:
            parts.append(group("row", line))
        if (
            len(rows) == 2
            and set(rows) == {0, 1}
            and len(rows[0]) > 1
            and all(v["kind"] == "label" for _, v in rows[0])
            and all(v["kind"] in ("choice", "entry", "button") for _, v in rows[1])
        ):
            labels = dict(rows[0])
            fields = [
                group("stack", [labels.get(col, {}), v])
                for col, v in sorted(rows[1], key=lambda c: c[0])
            ]
            return group("fields", fields)
        for _, cells in sorted(rows.items()):
            fields = [item for _, item in sorted(cells, key=lambda v: v[0])]
            kind = "row"
            if len(fields) in (2, 3) and all(v["kind"] in ("card", "stack") for v in fields):
                kind = "columns"
            elif (
                (len(fields) == 2 or len(fields) == 3 and fields[2]["kind"] == "button")
                and fields[0]["kind"] == "label"
                and fields[1]["kind"] in ("entry", "choice", "password", "text")
            ):
                kind = "pair"
            parts.append(group(kind, fields))
        return group("stack", parts)

    def _control(self, field: tk.Misc, kind: str, options: tuple[str, ...] = ()) -> Node:
        token = self._token(field)
        disabled = isinstance(field, ttk.Widget) and field.instate(["disabled"])
        if not disabled:
            self.controls[token] = field
            self.options[token] = options
        return {"id": token, "kind": kind, "name": control_name(field), "disabled": disabled}

    def act(self, command: str, data: str) -> None:
        """Invoke only an enabled control from the last displayed form."""
        key, _, value = data.partition(":")
        token = int(key)
        field = self.controls.get(token)
        if (
            field is None
            or not field.winfo_exists()
            or isinstance(field, ttk.Widget)
            and field.instate(["disabled"])
        ):
            raise ValueError("Stale field")
        if self.dialogs and field.winfo_toplevel() is not self.dialogs[-1]:
            raise ValueError("Covered field")
        if command == "press" and isinstance(field, (ttk.Button, ttk.Checkbutton, ttk.Radiobutton)):
            field.invoke()
        elif command == "edit" and len(value) <= MAX_TEXT and "\0" not in value:
            if isinstance(field, ttk.Entry) and not field.instate(["readonly"]):
                variable = str(field.cget("textvariable"))
                if variable:
                    field.setvar(variable, value)
                else:
                    field.delete(0, "end")
                    field.insert(0, value)
            elif (
                isinstance(field, tk.Text)
                and str(field.cget("state")) == "normal"
                and len(field.get("1.0", "end-1c")) <= MAX_TEXT
            ):
                field.replace("1.0", "end-1c", value)
            else:
                raise ValueError("Read-only field")
        elif command == "pick":
            self._pick(field, self.options[token], int(value))
        elif command == "activate" and isinstance(field, ttk.Treeview):
            field.event_generate("<Return>")
        else:
            raise ValueError("Unsupported control")

    def _pick(self, field: tk.Misc, options: tuple[str, ...], index: int) -> None:
        if not 0 <= index < len(options):
            raise ValueError("Unknown option")
        choice = options[index]
        if isinstance(field, ttk.Combobox):
            values = field.tk.splitlist(field.cget("values"))
            if index >= len(values) or str(values[index]) != choice:
                raise ValueError("Changed option")
            field.current(index)
            field.event_generate("<<ComboboxSelected>>")
        elif isinstance(field, ttk.Notebook) and field.tab(choice, "state") == "normal":  # type: ignore[no-untyped-call]
            field.select(choice)  # type: ignore[no-untyped-call]
        elif isinstance(field, tk.Listbox) and field.get(index) == choice:
            field.selection_clear(0, "end")
            field.selection_set(index)
            field.activate(index)
            field.see(index)
            # The WPF host keeps Tk withdrawn. Virtual events can be dropped
            # there, so commit the selected row before taking the next snapshot.
            if isinstance(field, EditorList):
                field.command()
            elif action := self.list_actions.get(field):
                action()
            else:
                field.event_generate("<<ListboxSelect>>")
        elif isinstance(field, ttk.Treeview) and field.exists(choice):
            field.selection_set(choice)
            field.focus(choice)
        elif isinstance(field, tk.Menu) and field.type(int(choice)) == "command":
            field.invoke(int(choice))
        else:
            raise ValueError("Changed selection")
