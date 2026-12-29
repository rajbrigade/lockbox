"""Cut, copy, paste and the right-click menu for every text widget.

Tk's own bindings are not good enough for a password manager. Its Copy puts the
real contents of a masked field on the clipboard with no timed clear, and its
Paste keeps the trailing newline that comes along when a password is copied
from a terminal or a spreadsheet, which then gets saved as part of it. Tk also
ships no context menu at all.

The handlers replace the class bindings, so they cover the tools window and the
dialogs without each of those opting in.
"""

from __future__ import annotations

import sys
import tkinter as tk
from typing import Callable, Optional

from . import theme

ENTRY_CLASSES = ("Entry", "TEntry", "TCombobox", "Spinbox", "TSpinbox")
TEXT_CLASSES = ("Text",)


def single_line(text: str) -> str:
    """Clipboard text as a one-line field should receive it."""
    return " ".join(text.strip("\r\n").splitlines())


def make_menu(parent) -> tk.Menu:
    return tk.Menu(parent, tearoff=False, background=theme.BG_ALT, foreground=theme.FG,
                   activebackground=theme.ACCENT, activeforeground="#ffffff",
                   disabledforeground=theme.FG_FAINT, borderwidth=0,
                   font=theme.fonts()["mono_small"])


def popup(menu: tk.Menu, event) -> None:
    try:
        menu.tk_popup(event.x_root, event.y_root)
    finally:
        menu.grab_release()


def context_events():
    """macOS reports the secondary button as 2, and Ctrl+click counts too."""
    return ("<Button-2>", "<Control-Button-1>") if sys.platform == "darwin" else ("<Button-3>",)


def _is_text(widget) -> bool:
    return widget.winfo_class() in TEXT_CLASSES


def _editable(widget) -> bool:
    return str(widget.cget("state")) not in ("disabled", "readonly")


def _selection(widget) -> Optional[str]:
    try:
        if _is_text(widget):
            return widget.get("sel.first", "sel.last")
        return widget.get()[widget.index("sel.first"):widget.index("sel.last")]
    except tk.TclError:  # nothing selected
        return None


def _delete_selection(widget) -> None:
    try:
        widget.delete("sel.first", "sel.last")
    except tk.TclError:
        pass


class Editing:
    """Installs the bindings on `app`.

    `copy` receives (text, label) and returns whether the copy succeeded.
    `may_copy` decides whether a masked field may give up its contents.
    `touched` runs after any edit made here.
    """

    def __init__(self, app, copy: Callable[[str, str], bool],
                 may_copy: Callable[[tk.Misc], bool], touched: Callable[[], None]):
        self._copy_text = copy
        self._may_copy = may_copy
        self._touched = touched
        self._app = app
        self._menu = make_menu(app)
        for name in ENTRY_CLASSES + TEXT_CLASSES:
            app.bind_class(name, "<<Copy>>", self._on(self.copy))
            app.bind_class(name, "<<Cut>>", self._on(self.cut))
            app.bind_class(name, "<<Paste>>", self._on(self.paste))
            for sequence in context_events():
                app.bind_class(name, sequence, self._show_menu)

    @staticmethod
    def _on(action):
        def handler(event):
            action(event.widget)
            return "break"
        return handler

    def _copyable(self, widget) -> bool:
        return _is_text(widget) or not str(widget.cget("show") if "show" in widget.keys()
                                           else "") or self._may_copy(widget)

    def copy(self, widget) -> bool:
        text = _selection(widget)
        if not text or not self._copyable(widget):
            return False
        return self._copy_text(text, "Selection")

    def cut(self, widget) -> None:
        # Only delete what definitely reached the clipboard.
        if _editable(widget) and self.copy(widget):
            _delete_selection(widget)
            self._touched()

    def paste(self, widget) -> None:
        if not _editable(widget):
            return
        try:
            text = widget.clipboard_get()
        except tk.TclError:  # empty, or not text
            return
        if _is_text(widget):
            widget.configure(autoseparators=False)
            widget.edit_separator()
            _delete_selection(widget)
            widget.insert("insert", text)
            widget.edit_separator()
            widget.configure(autoseparators=True)
            widget.see("insert")
        else:
            _delete_selection(widget)
            widget.insert("insert", single_line(text))
            widget.xview("insert")
        self._touched()

    @staticmethod
    def select_all(widget) -> None:
        if _is_text(widget):
            widget.tag_add("sel", "1.0", "end-1c")
        else:
            widget.selection_range(0, tk.END)

    def _show_menu(self, event) -> str:
        widget = event.widget
        if isinstance(widget, str):  # a combobox popdown, unknown to tkinter
            return "break"
        widget.focus_set()
        editable = _editable(widget)
        can_copy = bool(_selection(widget)) and self._copyable(widget)
        menu = self._menu
        menu.delete(0, tk.END)
        for label, action, enabled in (
            ("Cut", self.cut, can_copy and editable),
            ("Copy", self.copy, can_copy),
            ("Paste", self.paste, editable),
            ("Select all", self.select_all, True),
        ):
            menu.add_command(label=label, command=lambda a=action: a(widget),
                             state="normal" if enabled else "disabled")
        popup(menu, event)
        return "break"
