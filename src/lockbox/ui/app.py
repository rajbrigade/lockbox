"""The Lockbox desktop window (Tk, standard library only).

One window, three panes: categories, item list, detail. A modal unlock screen
in front of it. No web view, no browser engine, no bundled runtime.

The only image the process ever loads is the window icon, read once at startup
from `assets/` and handed straight to Tk. Nothing else touches the disk for
presentation.

Timers use Tk's own `after()` rather than threads, so the process has exactly
one thread and sits at zero CPU when idle: the auto-lock tick runs once a
second and does nothing but compare two numbers.
"""

from __future__ import annotations

import os
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from typing import Dict, List, Optional, Tuple

from .. import __version__
from ..core import backup as backup_mod
from ..core import breach as breach_mod
from ..core import portio
from ..core.audit import audit as run_audit
from ..core.clipboard import Clipboard, ClipboardUnavailable
from ..core.crypto import wipe
from ..core.errors import DecryptError, LockboxError, VaultFormatError
from ..core.model import ITEM_TYPES, TYPE_LABELS, Item
from ..core.search import search as vault_search
from ..core.vault import Vault, default_vault_path
from ..tools.otp import current as totp_current, parse_otpauth
from . import editing, theme
from .palette import Command, CommandPalette
from .tools_view import ToolsWindow

CATEGORIES = [
    ("all", "All Items", ""),
    ("favorites", "Favorites", "fav:true"),
    ("login", "Logins", "type:login"),
    ("note", "Secure Notes", "type:note"),
    ("card", "Cards", "type:card"),
    ("identity", "Identities", "type:identity"),
    ("api_key", "API Keys", "type:api_key"),
    ("totp", "TOTP", "has:totp"),
]


def _asset(name: str) -> Optional[str]:
    """Locate a bundled asset, frozen or not.

    PyInstaller unpacks `datas` into `sys._MEIPASS` at launch; a source
    checkout has them in `assets/` beside the package. Try both, return None
    if neither has it.
    """
    roots = []
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        roots.append(os.path.join(meipass, "assets"))
    here = os.path.dirname(os.path.abspath(__file__))
    roots.append(os.path.abspath(os.path.join(here, "..", "..", "..", "assets")))
    for root in roots:
        candidate = os.path.join(root, name)
        if os.path.isfile(candidate):
            return candidate
    return None


class LockboxApp(tk.Tk):
    def __init__(self, vault_path: Optional[str] = None):
        super().__init__()
        self.title(f"Lockbox {__version__}")
        self.geometry("1240x780")
        self.minsize(1000, 620)
        self._set_window_icon()
        theme.apply_styles(self)
        self.fonts = theme.fonts()

        self.vault = Vault(vault_path or default_vault_path())
        self.clipboard_helper = Clipboard(tk_widget=self, schedule=self._schedule)
        self.category = tk.StringVar(value="all")
        self.query = tk.StringVar()
        self.status = tk.StringVar(value="Locked")
        self.visible: List[Item] = []
        # (column, descending). Favourites-first is the stored default, which
        # is what "title" ascending reproduces.
        self.sort: Tuple[str, bool] = ("title", False)
        self.selected: Optional[Item] = None
        self._pending_new: Optional[Item] = None  # drafted by ^N, added on save
        self._loaded: tuple = ()  # the form as last loaded or saved; see _edited
        self._asking = False  # the unsaved-changes question is on screen
        self._totp_job = None
        self._unlocking = False
        self._unlock_result = None
        self._progress_step = 0
        self._search_job = None
        self._strength_job = None
        self._palette = None

        self.unlock_frame = self._build_unlock()
        self.path_var.trace_add("write", self._sync_create_mode)
        # main_frame is placed inside this at an explicit size so that a window
        # drag does not lay it out on every pixel; see _host_resized.
        self.main_host = ttk.Frame(self)
        self.main_host.bind("<Configure>", self._host_resized)
        self._resize_job = None
        self.main_frame = self._build_main(self.main_host)
        self.main_frame.place(x=0, y=0)
        self._show_unlock()
        self._bind_keys()
        self._row_menu = editing.make_menu(self)
        self._clip_status = ""  # the countdown text we last showed, if any
        self._clip_label = ""
        editing.Editing(
            self, copy=self._copy, touched=self._note_activity,
            # The master password never leaves its field; item secrets may.
            may_copy=lambda widget: widget in (self.password_field, self.totp_field),
        )
        self.protocol("WM_DELETE_WINDOW", self._quit)
        self.after(1000, self._tick)

    def _set_window_icon(self) -> None:
        """Put the app icon on the window, best effort.

        Windows takes the .ico through iconbitmap and uses it for the title bar
        and Alt-Tab. Everywhere else Tk wants a PhotoImage, which Tk 8.6 can
        build from PNG without Pillow -- which matters, since PIL is excluded
        from the frozen binary on purpose.

        A missing or unreadable icon is cosmetic, never fatal: the window still
        opens with Tk's default. Keep the reference on self or Tk garbage
        collects the image and the icon silently blanks.
        """
        if sys.platform == "win32":
            ico = _asset("lockbox.ico")
            if ico:
                try:
                    self.iconbitmap(default=ico)
                    return
                except tk.TclError:
                    pass  # fall through to the PNG path

        png = _asset("lockbox.png")
        if not png:
            return
        try:
            self._icon_image = tk.PhotoImage(file=png)
            self.iconphoto(True, self._icon_image)
        except tk.TclError:
            pass

    # ------------------------------------------------------------- unlock --
    def _build_unlock(self) -> ttk.Frame:
        frame = ttk.Frame(self, padding=theme.PAD_XL)
        inner = ttk.Frame(frame)
        inner.place(relx=0.5, rely=0.42, anchor="center")

        brand = ttk.Frame(inner)
        brand.pack(anchor="w")
        ttk.Label(brand, text="\u258c", foreground=theme.ACCENT_BRIGHT,
                  font=self.fonts["brand"]).pack(side="left")
        ttk.Label(brand, text="LOCKBOX", font=self.fonts["brand"]).pack(side="left")
        ttk.Label(brand, text=f"v{__version__}", style="Faint.TLabel").pack(
            side="left", padx=(theme.PAD_SM, 0), pady=(6, 0))
        ttk.Label(inner, text="offline password manager \u2014 no network, ever",
                  style="Faint.TLabel").pack(anchor="w", pady=(theme.PAD_XS, theme.PAD_LG))

        self._rule(inner, pady=(0, theme.PAD_LG))

        ttk.Label(inner, text=theme.caption("vault"), style="Caption.TLabel").pack(anchor="w")
        self.path_var = tk.StringVar(value=self.vault.path)
        path_row = ttk.Frame(inner)
        path_row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        ttk.Entry(path_row, textvariable=self.path_var, width=52).pack(
            side="left", fill="x", expand=True)
        ttk.Button(path_row, text="\u2026", width=3, command=self._choose_vault).pack(
            side="left", padx=(theme.PAD_SM, 0))

        ttk.Label(inner, text=theme.caption("master password"),
                  style="Caption.TLabel").pack(anchor="w")
        entry_row = ttk.Frame(inner)
        entry_row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        ttk.Label(entry_row, text="\u203a", foreground=theme.ACCENT_BRIGHT,
                  font=self.fonts["mono_big"]).pack(side="left", padx=(0, theme.PAD_SM))
        self.password_var = tk.StringVar()
        self.password_entry = ttk.Entry(entry_row, textvariable=self.password_var,
                                        show="\u2022", width=48)
        self.password_entry.pack(side="left", fill="x", expand=True)
        self.password_entry.bind("<Return>", lambda _e: self._unlock())

        # Only shown when the path has no vault yet. Creating a vault from a
        # single typed password means one typo produces a vault nobody can ever
        # open -- there is no recovery -- so the create path asks twice, exactly
        # as `lockbox init` does.
        self.confirm_caption = ttk.Label(inner, text=theme.caption("confirm password"),
                                         style="Caption.TLabel")
        self.confirm_row = ttk.Frame(inner)
        ttk.Label(self.confirm_row, text="\u203a", foreground=theme.ACCENT_BRIGHT,
                  font=self.fonts["mono_big"]).pack(side="left", padx=(0, theme.PAD_SM))
        self.confirm_var = tk.StringVar()
        self.confirm_entry = ttk.Entry(self.confirm_row, textvariable=self.confirm_var,
                                       show="\u2022", width=48)
        self.confirm_entry.pack(side="left", fill="x", expand=True)
        self.confirm_entry.bind("<Return>", lambda _e: self._unlock())

        self.unlock_button = ttk.Button(inner, text="Unlock", style="Primary.TButton",
                                        command=self._unlock)
        self.unlock_button.pack(fill="x")
        self.unlock_message = ttk.Label(inner, text="", style="Faint.TLabel", wraplength=460)
        self.unlock_message.pack(anchor="w", pady=(theme.PAD_MD, 0))
        return frame

    # ------------------------------------------------------------- chrome --
    @staticmethod
    def _rule(parent, pady=0, padx=0, style: str = "Rule.TFrame"):
        """A 1px horizontal hairline.

        Regions are separated by rules rather than by nested panels each with
        their own background: stacking slightly different greys is what made
        the detail pane read as a wall of boxes.
        """
        line = ttk.Frame(parent, height=1, style=style)
        line.pack(fill="x", pady=pady, padx=padx)
        return line

    def _choose_vault(self) -> None:
        path = filedialog.askopenfilename(title="Open vault",
                                          filetypes=[("Lockbox vault", "*.lbx"), ("All", "*")])
        if path:
            self.path_var.set(path)

    def _show_unlock(self) -> None:
        self.main_host.pack_forget()
        self.unlock_frame.pack(fill="both", expand=True)
        self.password_var.set("")
        self.confirm_var.set("")
        self.path_var.set(self.vault.path)
        self._sync_create_mode()
        self.password_entry.focus_set()

    def _sync_create_mode(self, *_args) -> None:
        """Show or hide the confirmation field to match the chosen path.

        The path is editable, so this runs on every change to it rather than
        once when the screen appears.
        """
        exists = os.path.exists(self.path_var.get())
        self.unlock_button.configure(text="Unlock" if exists else "Create vault")
        self.unlock_message.configure(
            text="" if exists else "No vault at this path. Entering a password creates one. "
                                   "There is no recovery if you forget it."
        )
        if exists:
            self.confirm_row.pack_forget()
            self.confirm_caption.pack_forget()
            self.confirm_var.set("")
        else:
            self.confirm_caption.pack(anchor="w", before=self.unlock_button)
            self.confirm_row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD),
                                  before=self.unlock_button)

    def _unlock(self) -> None:
        """Start unlocking. The KDF runs on a worker thread.

        Argon2id at 256 MiB takes a noticeable fraction of a second -- longer on
        a slow disk or a frozen build -- and doing it on the UI thread freezes
        the window, which looks like a hang. This is the only thread Lockbox
        ever starts: it lives for one key derivation and then ends. No secret
        crosses a queue; the worker owns the password bytes and hands back the
        unlocked Vault object.
        """
        if self._unlocking:
            return
        password = bytearray(self.password_var.get().encode("utf-8"))
        if not password:
            self.unlock_message.configure(text="Enter a master password.")
            return
        vault = Vault(self.path_var.get())
        if not vault.exists:
            if len(password) < 8:
                self.unlock_message.configure(text="Use at least 8 characters.")
                return
            if self.confirm_var.get() != self.password_var.get():
                self.unlock_message.configure(
                    text="The two passwords do not match. A vault created with a "
                         "typo cannot be opened again."
                )
                self.confirm_var.set("")
                self.confirm_entry.focus_set()
                return

        self._unlocking = True
        self.password_var.set("")
        self.confirm_var.set("")
        self.unlock_button.configure(state="disabled")
        self.password_entry.configure(state="disabled")
        self.confirm_entry.configure(state="disabled")
        self._unlock_result = None
        self._progress_step = 0
        self._animate_unlock()

        def work() -> None:
            try:
                if vault.exists:
                    vault.unlock(password)
                    vault.upgrade_kdf(password)
                else:
                    vault.create(password)
                self._unlock_result = ("ok", vault)
            except DecryptError:
                self._unlock_result = ("error", "Wrong password, or the vault was modified.")
            except (VaultFormatError, LockboxError, OSError, ValueError) as exc:
                self._unlock_result = ("error", str(exc))
            except BaseException as exc:  # never leave the poller waiting forever
                self._unlock_result = ("error", f"{type(exc).__name__}: {exc}")
            finally:
                wipe(password)
                if self._unlock_result is None:
                    self._unlock_result = ("error", "Unlock failed for an unknown reason.")

        threading.Thread(target=work, daemon=True, name="lockbox-kdf").start()
        self.after(50, self._poll_unlock)

    def _animate_unlock(self) -> None:
        """A moving ellipsis, so a slow KDF reads as work rather than a hang."""
        if not self._unlocking:
            return
        self._progress_step = (self._progress_step + 1) % 4
        bar = "\u2588" * (self._progress_step + 1) + "\u2591" * (3 - self._progress_step)
        self.unlock_message.configure(
            text=f"deriving key  [{bar}]  argon2id is slow on purpose"
        )
        self.after(300, self._animate_unlock)

    def _poll_unlock(self) -> None:
        if self._unlock_result is None:
            self.after(50, self._poll_unlock)
            return
        self._unlocking = False
        self.unlock_button.configure(state="normal")
        self.password_entry.configure(state="normal")
        self.confirm_entry.configure(state="normal")
        status, payload = self._unlock_result
        self._unlock_result = None
        if status == "error":
            self.unlock_message.configure(text=payload)
            self.password_entry.focus_set()
            return
        self.vault = payload
        self.unlock_message.configure(text="")
        self._finish_unlock()

    def _finish_unlock(self) -> None:
        # Fill and size the panes before showing them, so they are laid out and
        # painted once. The host takes over the slot the unlock screen had.
        self.refresh()
        self.main_frame.place_configure(width=self.unlock_frame.winfo_width(),
                                        height=self.unlock_frame.winfo_height())
        self.unlock_frame.pack_forget()
        self.main_host.pack(fill="both", expand=True)
        self.search_entry.focus_set()
        self._check_backup_reminder()

    # ------------------------------------------------------------- resize --
    def _host_resized(self, _event=None) -> None:
        """Lay the panes out at most every 150 ms while the window is dragged.

        Every ttk widget is a native window, and moving all hundred-odd of them
        takes over 100 ms, so following each drag event made resizing crawl.
        """
        if self._resize_job is None:
            self._resize_job = self.after(150, self._fit_main)

    def _fit_main(self) -> None:
        if self._resize_job is not None:
            self.after_cancel(self._resize_job)
            self._resize_job = None
        self.main_frame.place_configure(width=self.main_host.winfo_width(),
                                        height=self.main_host.winfo_height())

    # --------------------------------------------------------------- main --
    def _build_main(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent)

        # ---- sidebar ------------------------------------------------------
        sidebar = ttk.Frame(frame, style="Alt.TFrame", width=210)
        sidebar.pack(side="left", fill="y")
        sidebar.pack_propagate(False)

        brand = ttk.Frame(sidebar, style="Alt.TFrame", padding=(theme.PAD_MD, theme.PAD_MD,
                                                               theme.PAD_MD, theme.PAD_SM))
        brand.pack(fill="x")
        ttk.Label(brand, text="\u258c", style="Brand.TLabel").pack(side="left")
        ttk.Label(brand, text="LOCKBOX", style="Brand.TLabel",
                  foreground=theme.FG).pack(side="left")
        self._rule(sidebar)

        caption_row = ttk.Frame(sidebar, style="Alt.TFrame",
                                padding=(theme.PAD_MD, theme.PAD_MD, theme.PAD_MD, theme.PAD_XS))
        caption_row.pack(fill="x")
        ttk.Label(caption_row, text=theme.caption("categories"),
                  style="CaptionAlt.TLabel").pack(side="left")

        # Listbox rows stay 1:1 with CATEGORIES -- refresh_list() maps the
        # selected index straight back into that tuple, so no header or spacer
        # row may ever be inserted here.
        # Without exportselection=False, selecting text in any field would take
        # the selection from here and silently reset the category filter.
        self.sidebar_list = tk.Listbox(
            sidebar, exportselection=False, height=len(CATEGORIES), activestyle="none", borderwidth=0,
            highlightthickness=0, background=theme.BG_ALT, foreground=theme.FG_DIM,
            selectbackground=theme.ACCENT_MUTED, selectforeground=theme.ACCENT_BRIGHT,
            font=self.fonts["mono"],
        )
        for _key, label, _q in CATEGORIES:
            self.sidebar_list.insert(tk.END, f"  {label}")
        self.sidebar_list.selection_set(0)
        self.sidebar_list.pack(fill="x", padx=theme.PAD_SM)
        self.sidebar_list.bind("<<ListboxSelect>>", self._category_changed)

        spacer = ttk.Frame(sidebar, style="Alt.TFrame")
        spacer.pack(fill="both", expand=True)

        self._rule(sidebar)
        actions = ttk.Frame(sidebar, style="Alt.TFrame", padding=(theme.PAD_SM, theme.PAD_SM))
        actions.pack(fill="x")
        for label, hint, command in (
            ("Security audit", "", self.show_audit),
            ("Micro tools", "^T", self.show_tools),
            ("Settings", "", self.show_settings),
            ("Backup now", "^B", self.make_backup),
            ("Lock vault", "^L", self.request_lock),
        ):
            text = f"{label:<15}{hint}" if hint else label
            ttk.Button(actions, text=text, style="Ghost.TButton",
                       command=command).pack(fill="x")

        # ---- item list ----------------------------------------------------
        middle = ttk.Frame(frame, padding=(theme.PAD_MD, theme.PAD_MD, theme.PAD_MD, 0))
        middle.pack(side="left", fill="both", expand=True)

        search_row = ttk.Frame(middle)
        search_row.pack(fill="x")
        ttk.Label(search_row, text="\u2315", foreground=theme.FG_FAINT,
                  font=self.fonts["mono"]).pack(side="left", padx=(0, theme.PAD_SM))
        self.search_entry = ttk.Entry(search_row, textvariable=self.query,
                                      style="Search.TEntry")
        self.search_entry.pack(side="left", fill="x", expand=True)
        ttk.Button(search_row, text="+ New", style="Primary.TButton",
                   command=self.new_item).pack(side="left", padx=(theme.PAD_SM, 0))
        # Debounced: rebuilding the list on every keystroke makes typing feel
        # sticky once the vault is more than a few dozen items.
        self.query.trace_add("write", lambda *_: self._debounce_search())

        meta_row = ttk.Frame(middle)
        meta_row.pack(fill="x", pady=(theme.PAD_MD, theme.PAD_XS))
        self.list_caption = tk.StringVar(value=theme.caption("items"))
        ttk.Label(meta_row, textvariable=self.list_caption, style="Caption.TLabel").pack(
            side="left")
        # Search-syntax reminder. Kept short: the list pane is the first thing
        # to lose width when the window is narrowed, and a longer line is the
        # part that gets clipped.
        ttk.Label(meta_row, text="filters:  type:  tag:  fav:true  has:totp",
                  style="Faint.TLabel").pack(side="right")

        list_wrap = ttk.Frame(middle)
        list_wrap.pack(fill="both", expand=True)
        columns = ("flag", "title", "username", "type")
        self.tree = ttk.Treeview(list_wrap, columns=columns, show="headings",
                                 selectmode="browse")
        self._headings = {
            "flag": "", "title": theme.caption("title"),
            "username": theme.caption("username"), "type": theme.caption("type"),
        }
        for column, width, anchor in (
            ("flag", 26, "center"),
            ("title", 240, "w"),
            ("username", 190, "w"),
            ("type", 100, "w"),
        ):
            self.tree.heading(column, text=self._headings[column], anchor=anchor,
                              command=lambda c=column: self._sort_by(c))
            self.tree.column(column, width=width, anchor=anchor,
                             stretch=(column == "title"))
        scroll = ttk.Scrollbar(list_wrap, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.tree.pack(side="left", fill="both", expand=True)
        # Zebra striping: a flat list of identical rows is hard to track across
        # at this row height, and Tk gives no alternating background for free.
        self.tree.tag_configure("odd", background=theme.BG_ALT)
        self.tree.tag_configure("even", background=theme.BG)
        self.tree.tag_configure("fav", foreground=theme.ACCENT_BRIGHT)
        self.tree.bind("<<TreeviewSelect>>", self._selection_changed)
        self.tree.bind("<Delete>", lambda _e: self.delete_item())
        self.tree.bind("<<Copy>>", lambda _e: self.copy_password())
        self.tree.bind("<Double-Button-1>", self._row_double_clicked)
        for sequence in editing.context_events():
            self.tree.bind(sequence, self._show_row_menu)

        # Placed (not packed) inside the list area: an empty-state line packed
        # after an expanding Treeview lands at the bottom of the pane, nowhere
        # near the rows it is talking about.
        self.empty_label = ttk.Label(list_wrap, text="", style="Faint.TLabel",
                                     background=theme.BG)

        # ---- detail -------------------------------------------------------
        divider = ttk.Frame(frame, width=1, style="Rule.TFrame")
        divider.pack(side="left", fill="y")
        detail = ttk.Frame(frame, padding=(theme.PAD_LG, theme.PAD_MD), width=420)
        detail.pack(side="left", fill="both")
        detail.pack_propagate(False)
        self.detail = detail
        self._build_detail(detail)

        # ---- status bar ---------------------------------------------------
        status_wrap = ttk.Frame(self)
        status_wrap.pack(side="bottom", fill="x")
        self._rule(status_wrap)
        status_bar = ttk.Frame(status_wrap, padding=(theme.PAD_MD, theme.PAD_SM))
        status_bar.pack(fill="x")
        ttk.Label(status_bar, text="\u25cf", foreground=theme.ACCENT,
                  font=self.fonts["mono_small"]).pack(side="left", padx=(0, theme.PAD_SM))
        ttk.Label(status_bar, textvariable=self.status, style="Faint.TLabel").pack(side="left")
        ttk.Label(status_bar, text="^K commands   \u2022   offline: no network calls",
                  style="Faint.TLabel").pack(side="right")
        return frame

    def _build_detail(self, parent) -> None:
        self.fields: Dict[str, tk.StringVar] = {
            name: tk.StringVar() for name in
            ("title", "username", "password", "url", "folder", "tags", "totp_secret")
        }
        self.type_var = tk.StringVar(value="login")
        self.favorite_var = tk.BooleanVar(value=False)

        footer = ttk.Frame(parent)
        footer.pack(fill="x", side="bottom")
        self._rule(footer, pady=(theme.PAD_MD, theme.PAD_MD))
        buttons = ttk.Frame(footer)
        buttons.pack(fill="x", pady=(0, theme.PAD_SM))
        ttk.Button(buttons, text="Save  ^S", style="Primary.TButton",
                   command=self.save_item).pack(side="left")
        ttk.Button(buttons, text="Delete", style="Danger.TButton",
                   command=self.delete_item).pack(side="right")

        header = ttk.Frame(parent)
        header.pack(fill="x")
        self.detail_title = tk.StringVar(value="No item selected")
        ttk.Label(header, textvariable=self.detail_title, style="Title.TLabel").pack(side="left")
        self.detail_id = tk.StringVar(value="")
        ttk.Label(header, textvariable=self.detail_id, style="Faint.TLabel").pack(
            side="right", pady=(6, 0))
        self._rule(parent, pady=(theme.PAD_SM, theme.PAD_MD))

        def section(title: str, first: bool = False):
            """A captioned group. Groups are separated by space, not borders."""
            if not first:
                ttk.Frame(parent, height=theme.PAD_MD).pack(fill="x")
            ttk.Label(parent, text=theme.caption(title), style="Caption.TLabel").pack(anchor="w")
            body = ttk.Frame(parent)
            body.pack(fill="x", pady=(theme.PAD_SM, 0))
            return body

        def row(parent_frame, label: str, key: str, secret: bool = False, copy=None):
            container = ttk.Frame(parent_frame)
            container.pack(fill="x", pady=theme.PAD_XS)
            ttk.Label(container, text=label.lower(), width=9,
                      style="Field.TLabel").pack(side="left")
            entry = ttk.Entry(container, textvariable=self.fields[key],
                              show="\u2022" if secret else "")
            if copy is not None:
                ttk.Button(container, text="copy", style="Ghost.TButton", width=5,
                           command=copy).pack(side="right", padx=(theme.PAD_XS, 0))
            entry.pack(side="left", fill="x", expand=True)
            # Typing is activity. Without this the idle timer only saw list and
            # selection changes, so the vault auto-locked mid-edit.
            entry.bind("<KeyRelease>", self._note_activity, add="+")
            return entry

        identity = section("identity", first=True)
        row(identity, "Title", "title")
        row(identity, "Username", "username", copy=self.copy_username)
        row(identity, "URL", "url", copy=self.copy_url)

        secret_box = section("secret")
        self.password_field = row(secret_box, "Password", "password", secret=True)

        meter_row = ttk.Frame(secret_box)
        meter_row.pack(fill="x", padx=(theme.PAD_SM * 12, 0), pady=(theme.PAD_XS, 0))
        self.strength_meter = ttk.Label(meter_row, text="", font=self.fonts["mono_small"],
                                        foreground=theme.FG_FAINT)
        self.strength_meter.pack(side="left")
        self.strength_label = ttk.Label(meter_row, text="", style="Faint.TLabel")
        self.strength_label.pack(side="left", padx=(theme.PAD_SM, 0))
        self.strength_note = ttk.Label(secret_box, text="", style="Faint.TLabel",
                                       wraplength=340)
        self.strength_note.pack(anchor="w", padx=(theme.PAD_SM * 12, 0))
        self.fields["password"].trace_add("write", lambda *_: self._debounce_strength())

        password_buttons = ttk.Frame(secret_box)
        password_buttons.pack(fill="x", pady=(theme.PAD_SM, 0),
                              padx=(theme.PAD_SM * 12, 0))
        self.reveal_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(password_buttons, text="show", variable=self.reveal_var,
                        command=self._toggle_reveal).pack(side="left", padx=(0, theme.PAD_SM))
        ttk.Button(password_buttons, text="copy", style="Ghost.TButton",
                   command=self.copy_password).pack(side="left")
        ttk.Button(password_buttons, text="generate", style="Ghost.TButton",
                   command=self.fill_generated).pack(side="left", padx=(theme.PAD_XS, 0))

        totp_box = section("two-factor")
        self.totp_field = row(totp_box, "TOTP", "totp_secret", secret=True)
        code_row = ttk.Frame(totp_box)
        code_row.pack(fill="x", pady=(theme.PAD_SM, 0), padx=(theme.PAD_SM * 12, 0))
        self.totp_label = ttk.Label(code_row, text="\u2014", style="Code.TLabel")
        self.totp_label.pack(side="left")
        ttk.Button(code_row, text="copy code", style="Ghost.TButton",
                   command=self.copy_totp).pack(side="right", pady=(theme.PAD_SM, 0))
        self.totp_row = code_row
        self.totp_progress = ttk.Progressbar(totp_box, maximum=30)
        self._totp_packed = False

        organise = section("organise")
        row(organise, "Folder", "folder")
        row(organise, "Tags", "tags")
        type_row = ttk.Frame(organise)
        type_row.pack(fill="x", pady=theme.PAD_XS)
        ttk.Label(type_row, text="type", width=9, style="Field.TLabel").pack(side="left")
        ttk.Combobox(type_row, textvariable=self.type_var, values=list(ITEM_TYPES),
                     state="readonly", width=12).pack(side="left")
        ttk.Checkbutton(type_row, text="favorite", variable=self.favorite_var).pack(
            side="left", padx=theme.PAD_MD)

        notes_box = section("notes")
        self.notes = tk.Text(notes_box, height=4, wrap="word", undo=True, background=theme.BG_INPUT,
                             foreground=theme.FG, insertbackground=theme.ACCENT_BRIGHT,
                             borderwidth=0, highlightthickness=1,
                             highlightbackground=theme.RULE, highlightcolor=theme.ACCENT,
                             selectbackground=theme.ACCENT,
                             font=self.fonts["mono"], padx=theme.PAD_SM, pady=theme.PAD_SM)
        self.notes.pack(fill="both", expand=True)
        self.notes.bind("<KeyRelease>", self._note_activity, add="+")
        self.search_entry.bind("<KeyRelease>", self._note_activity, add="+")

    def _note_activity(self, _event=None) -> None:
        """Reset the idle timer. Bound to every field the user types into."""
        if self.vault.unlocked:
            self.vault.touch_activity()



    # ----------------------------------------------------------- bindings --
    def _bind_keys(self) -> None:
        """Wire the global accelerators.

        Two things this has to get right:

        1. `<Command-...>` is a macOS sequence. Everywhere else Tk resolves
           "Command" to Mod1, which on X11 and Windows is **Alt** -- so binding
           it unconditionally made Alt+K (and any key the window manager routes
           through Alt) open the command palette out of nowhere. It is only
           bound on Darwin now.
        2. Every accelerator below is also a default Emacs-style binding in
           Tk's own Entry and Text widgets: Ctrl+K kills to end of line, Ctrl+F
           and Ctrl+B move the cursor, Ctrl+N goes to the next line, Ctrl+T
           transposes. Without "break" the class binding still runs, so
           Ctrl+K in the notes box opened the palette *and* silently deleted
           the rest of the line.
        """
        binds = {
            "<Control-k>": self.show_palette,
            "<Control-l>": self.request_lock,
            "<Control-f>": lambda: self.search_entry.focus_set(),
            "<Control-n>": self.new_item,
            "<Control-s>": self.save_item,
            "<Control-Shift-C>": self.copy_password,
            "<Control-Shift-U>": self.copy_username,
            "<Control-Shift-W>": self.copy_url,
            "<Control-Shift-O>": self.copy_totp,
            "<Control-b>": self.make_backup,
            "<Control-t>": self.show_tools,
        }
        if sys.platform == "darwin":
            binds.update({
                "<Command-k>": self.show_palette,
                "<Command-l>": self.request_lock,
                "<Command-f>": lambda: self.search_entry.focus_set(),
                "<Command-n>": self.new_item,
                "<Command-s>": self.save_item,
                "<Command-b>": self.make_backup,
                "<Command-t>": self.show_tools,
            })

        def accelerator(action):
            def handler(_event=None):
                action()
                return "break"
            return handler

        # bind_all installs into the "all" bindtag, which Tk evaluates *after*
        # the widget and class tags -- so returning "break" there is too late to
        # stop the class binding that already ran. Overriding the sequence on
        # the text-editing classes as well replaces the built-in Emacs binding
        # outright, which is what actually keeps Ctrl+K from eating the line.
        editing_classes = ("Text", "Entry", "TEntry", "TCombobox", "Spinbox")
        for sequence, action in binds.items():
            handler = accelerator(action)
            self.bind_all(sequence, handler)
            for widget_class in editing_classes:
                self.bind_class(widget_class, sequence, handler)
        # Escape clears the search box only while the search box has focus,
        # rather than globally stealing the key from every other widget.
        self.search_entry.bind("<Escape>", lambda _e: self.query.set(""))

    def _schedule(self, milliseconds: int, callback) -> None:
        self.after(milliseconds, callback)

    # ------------------------------------------------------------ refresh --
    def refresh(self) -> None:
        """Redraw after the vault's contents changed.

        Searching and switching category only need refresh_list(): they cannot
        change the sidebar counts, which cost a search per category.
        """
        self.refresh_list()
        self._refresh_sidebar_counts()
        self.status.set(
            f"unlocked  \u2022  {len(self.vault.items())} items  \u2022  "
            f"{os.path.basename(self.vault.path)}  \u2022  {self.vault.kdf_description()}"
        )

    def _debounce_search(self, delay: int = 120) -> None:
        if self._search_job is not None:
            self.after_cancel(self._search_job)
        self._search_job = self.after(delay, self._run_search)

    def _run_search(self) -> None:
        self._search_job = None
        self.refresh_list()

    def _debounce_strength(self, delay: int = 200) -> None:
        if self._strength_job is not None:
            self.after_cancel(self._strength_job)
        self._strength_job = self.after(delay, self._run_strength)

    def _run_strength(self) -> None:
        self._strength_job = None
        self._update_strength()

    def refresh_list(self) -> None:
        if not self.vault.unlocked:
            return
        index = self.sidebar_list.curselection()
        selected_index = index[0] if index else 0
        _key, label, filter_query = CATEGORIES[selected_index]
        query = " ".join(part for part in (filter_query, self.query.get()) if part)
        self.visible = self._sorted(vault_search(self.vault.items(), query))

        self.tree.delete(*self.tree.get_children())
        insert, tree = self.tree.tk.call, str(self.tree)
        for position, item in enumerate(self.visible):
            tags = ["odd" if position % 2 else "even"]
            if item.favorite:
                tags.append("fav")
            # Straight to Tcl: ttk's insert() formats every value in Python,
            # which adds up over a few thousand rows.
            insert(tree, "insert", "", "end", "-id", item.id, "-tags", tuple(tags),
                   "-values", ("\u2605" if item.favorite else "", item.title, item.username,
                               TYPE_LABELS.get(item.type, item.type)))

        self.list_caption.set(theme.caption(label) + f"   {len(self.visible)}")
        if self.visible:
            self.empty_label.place_forget()
        else:
            self.empty_label.configure(
                text="no matches \u2014 clear the search (Esc) or press ^N for a new item"
                if self.query.get() else "nothing here yet \u2014 press ^N to add an item"
            )
            self.empty_label.place(x=theme.PAD_MD, y=theme.ROW_HEIGHT + theme.PAD_MD)
        self.vault.touch_activity()

    def _sorted(self, items: List[Item]) -> List[Item]:
        column, descending = self.sort
        if column == "flag":
            key = lambda item: (not item.favorite, item.title.lower())  # noqa: E731
        elif column == "type":
            key = lambda item: (item.type, item.title.lower())  # noqa: E731
        elif column == "username":
            key = lambda item: (item.username.lower(), item.title.lower())  # noqa: E731
        else:
            key = lambda item: item.title.lower()  # noqa: E731
        return sorted(items, key=key, reverse=descending)

    def _sort_by(self, column: str) -> None:
        """Clicking the heading sorts; clicking the same one again reverses."""
        current, descending = self.sort
        self.sort = (column, not descending if column == current else False)
        for name, text in self._headings.items():
            marker = ""
            if name == self.sort[0] and text:
                marker = "  ↓" if self.sort[1] else "  ↑"
            self.tree.heading(name, text=text + marker)
        self.refresh_list()

    def _refresh_sidebar_counts(self) -> None:
        """Right-align a live count against each category.

        Rewriting the Listbox clears its selection, so it is restored
        afterwards -- otherwise the next refresh would silently fall back to
        "All Items".
        """
        items = self.vault.items()
        selection = self.sidebar_list.curselection()
        selected_index = selection[0] if selection else 0
        width = 18
        self.sidebar_list.delete(0, tk.END)
        for _key, label, filter_query in CATEGORIES:
            count = len(vault_search(items, filter_query)) if filter_query else len(items)
            self.sidebar_list.insert(tk.END, f" {label:<{width - 5}}{count:>4}")
        self.sidebar_list.selection_clear(0, tk.END)
        self.sidebar_list.selection_set(selected_index)

    def _category_changed(self, _event=None) -> None:
        self.refresh_list()

    # ---------------------------------------------------- unsaved changes --
    def _form(self) -> tuple:
        """Everything Save would write, as it stands on screen."""
        return (*(var.get() for var in self.fields.values()), self.type_var.get(),
                bool(self.favorite_var.get()), self.notes.get("1.0", "end-1c"))

    def _edited(self) -> bool:
        return self.selected is not None and self._form() != self._loaded

    def _confirm_leave(self) -> bool:
        """Offer to save edits before the form is replaced. False means stay."""
        if self._asking:
            return False
        if not self._edited():
            return True
        title = self.fields["title"].get().strip() or "(untitled)"
        self._asking = True
        try:
            choice = messagebox.askyesnocancel(
                "Unsaved changes", f"Save changes to {title!r}?", parent=self)
        finally:
            self._asking = False
        # Timers keep running behind the question, so auto-lock may have fired.
        if choice is None or not self.vault.unlocked:
            return False
        if choice:
            return self.save_item()
        self._loaded = self._form()  # discarded, so do not ask again
        return True

    def _selection_changed(self, _event=None) -> None:
        selection = self.tree.selection()
        if not selection:
            return
        try:
            item = self.vault.get(selection[0])
        except (KeyError, LockboxError):
            return
        if self._edited():
            if self.selected is not None and item.id == self.selected.id:
                return  # the same row again, e.g. after a search; keep the edits
            if not self._confirm_leave():
                if self.vault.unlocked and self.selected is not None:
                    if self.tree.exists(self.selected.id):
                        self.tree.selection_set(self.selected.id)
                    else:
                        self.tree.selection_remove(*self.tree.selection())
                return
            if self.tree.exists(item.id):  # saving selected the old row
                self.tree.selection_set(item.id)
        self._pending_new = None  # selecting a stored row abandons the draft
        self.selected = item
        self.detail_title.set(item.title or "(untitled)")
        self.detail_id.set(item.id[:8])
        self.fields["title"].set(item.title)
        self.fields["username"].set(item.username)
        self.fields["password"].set(item.password)
        self.fields["url"].set(item.url)
        self.fields["folder"].set(item.folder)
        self.fields["tags"].set(", ".join(item.tags))
        self.fields["totp_secret"].set(item.totp_secret)
        self.type_var.set(item.type)
        self.favorite_var.set(item.favorite)
        self.notes.delete("1.0", tk.END)
        self.notes.insert("1.0", item.notes)
        self.notes.edit_reset()  # undo must not bring back another item's notes
        self.reveal_var.set(False)
        self.password_field.configure(show="\u2022")
        self._loaded = self._form()
        self._update_totp()
        self.vault.touch_activity()

    def _show_totp_meter(self, visible: bool) -> None:
        """Only show the countdown when there is a code to count down."""
        if visible == self._totp_packed:
            return
        if visible:
            self.totp_progress.pack(fill="x", padx=(theme.PAD_SM * 12, 0),
                                    pady=(theme.PAD_XS, 0))
        else:
            self.totp_progress.pack_forget()
        self._totp_packed = visible

    def _toggle_reveal(self) -> None:
        self.password_field.configure(show="" if self.reveal_var.get() else "\u2022")

    def _update_strength(self) -> None:
        from ..tools.analysis import analyze

        password = self.fields["password"].get()
        if not password:
            self.strength_meter.configure(text="")
            self.strength_label.configure(text="")
            self.strength_note.configure(text="")
            return
        result = analyze(password)
        filled = max(1, min(5, result.score + 1))
        colour = theme.STRENGTH_COLORS[min(result.score, len(theme.STRENGTH_COLORS) - 1)]
        self.strength_meter.configure(
            text="\u2588" * filled + "\u2591" * (5 - filled), foreground=colour
        )
        self.strength_label.configure(
            text=f"{result.strength}  \u2022  {result.estimated_bits:.0f} bits"
        )
        self.strength_note.configure(text=result.patterns[0] if result.patterns else "")

    def _update_totp(self) -> None:
        secret = self.fields["totp_secret"].get().strip()
        if not secret:
            self.totp_label.configure(text="\u2014")
            self.totp_progress.configure(value=0)
            self._show_totp_meter(False)
            return
        try:
            config = parse_otpauth(secret)
            result = totp_current(config)
        except ValueError as exc:
            self.totp_label.configure(text=f"TOTP: {exc}")
            return
        self._show_totp_meter(True)
        code = result["code"]
        half = len(code) // 2
        self.totp_label.configure(text=f"{code[:half]} {code[half:]}")
        self.totp_progress.configure(maximum=result["period"],
                                     value=result["seconds_remaining"])

    # ------------------------------------------------------------ actions --
    def _clear_detail(self) -> None:
        for var in self.fields.values():
            var.set("")
        self.notes.delete("1.0", tk.END)
        self.notes.edit_reset()
        self.detail_title.set("No item selected")
        self.detail_id.set("")
        self.totp_label.configure(text="\u2014")
        self.totp_progress.configure(value=0)
        self._show_totp_meter(False)
        self.strength_meter.configure(text="")
        self.strength_label.configure(text="")
        self.strength_note.configure(text="")
        self._loaded = self._form()

    def new_item(self, item_type: str = "login") -> None:
        """Open a blank draft. Nothing reaches the vault until Save.

        Adding the item up front marked the vault dirty, so every abandoned
        "New item" was written out by the next lock or quit and the vault filled
        with blank rows. The draft is held here instead and only added on save.
        """
        if not self.vault.unlocked or not self._confirm_leave():
            return
        # An active search or category filter would hide the row once it is
        # saved, so clear the filter now rather than after the write.
        self.query.set("")
        self.sidebar_list.selection_clear(0, tk.END)
        self.sidebar_list.selection_set(0)
        self.refresh_list()
        self.tree.selection_remove(*self.tree.selection())

        self._pending_new = Item(type=item_type)
        self.selected = self._pending_new
        self._clear_detail()
        self.detail_title.set("New item")
        self.detail_id.set("unsaved")
        self.type_var.set(item_type)
        self.favorite_var.set(False)
        self._loaded = self._form()
        self.reveal_var.set(False)
        self.password_field.configure(show="•")
        self.status.set("New item - press ^S to save it into the vault")
        self.detail.focus_set()

    def save_item(self) -> bool:
        """Write the form into the vault. False if it was not saved."""
        if not (self.vault.unlocked and self.selected):
            return False
        item = self.selected

        # Validate everything that can be rejected *before* touching the item.
        # Writing the fields first and bailing on a bad TOTP secret left the
        # edits applied in memory with the vault still marked clean.
        secret = self.fields["totp_secret"].get().strip()
        if secret:
            try:
                config = parse_otpauth(secret)  # validates
            except ValueError as exc:
                messagebox.showerror("TOTP", f"Not a usable TOTP secret: {exc}")
                return False
            totp_secret = secret if secret.lower().startswith("otpauth://") else config.secret
        else:
            totp_secret = ""

        item.title = self.fields["title"].get().strip() or "(untitled)"
        item.username = self.fields["username"].get().strip()
        item.url = self.fields["url"].get().strip()
        item.folder = self.fields["folder"].get().strip()
        item.tags = [t.strip() for t in self.fields["tags"].get().split(",") if t.strip()]
        item.type = self.type_var.get()
        item.favorite = bool(self.favorite_var.get())
        item.notes = self.notes.get("1.0", tk.END).rstrip("\n")
        item.totp_secret = totp_secret

        new_password = self.fields["password"].get()
        if new_password != item.password:
            item.set_password(new_password, int(self.vault.settings["history_limit"]))

        is_new = item is self._pending_new
        try:
            if is_new:
                self.vault.add(item)
            else:
                self.vault.update(item)
            self.vault.save()
        except OSError as exc:
            messagebox.showerror("Save failed", str(exc))
            return False
        self._pending_new = None
        self._loaded = self._form()
        self.refresh()
        if self.tree.exists(item.id):
            self.tree.selection_set(item.id)
            self.tree.see(item.id)
        self.status.set(f"Saved {item.title} at {time.strftime('%H:%M:%S')}")
        return True

    def delete_item(self) -> None:
        if not (self.vault.unlocked and self.selected):
            return
        if self.selected is self._pending_new:  # never written; just drop it
            self._pending_new = None
            self.selected = None
            self._clear_detail()
            self.status.set("Discarded the unsaved item")
            return
        if not messagebox.askyesno("Delete", f"Delete {self.selected.title!r}?"):
            return
        self.vault.delete(self.selected.id)
        self.vault.save()
        self.selected = None
        self._clear_detail()
        self.refresh()

    def fill_generated(self) -> None:
        from ..tools.generators import generate_password

        self.fields["password"].set(generate_password(length=20).value)
        self.reveal_var.set(True)
        self._toggle_reveal()

    def _copy(self, text: str, label: str) -> bool:
        if not text:
            if self.vault.unlocked:
                self.status.set(f"No {label} to copy")
            return False
        seconds = int(self.vault.settings.get("clipboard_clear_seconds", 20)) \
            if self.vault.unlocked else 20
        try:
            self.clipboard_helper.copy(text, clear_after=seconds)
        except ClipboardUnavailable as exc:
            messagebox.showerror("Clipboard", str(exc))
            return False
        self._clip_label = label
        self._clip_status = f"{label} copied" + (
            f" - clipboard clears in {seconds}s" if seconds else "")
        self.status.set(self._clip_status)
        return True

    def _update_clip_status(self) -> None:
        """Count the clear down, unless a newer message has taken the bar."""
        if not self._clip_status or self.status.get() != self._clip_status:
            return
        left = self.clipboard_helper.seconds_until_clear()
        if left is not None:
            self._clip_status = f"{self._clip_label} copied - clipboard clears in {left}s"
            self.status.set(self._clip_status)
        elif " clears in " in self._clip_status:
            self._clip_status = ""
            self.status.set("Clipboard timer finished")

    def copy_password(self) -> None:
        self._copy(self.fields["password"].get(), "Password")

    def copy_username(self) -> None:
        self._copy(self.fields["username"].get(), "Username")

    def copy_url(self) -> None:
        self._copy(self.fields["url"].get(), "URL")

    def copy_notes(self) -> None:
        self._copy(self.notes.get("1.0", "end-1c"), "Notes")

    def _row_double_clicked(self, event) -> None:
        """Copy the username from its own column, the password from any other."""
        if not self.tree.identify_row(event.y):
            return  # a heading, or the space below the last row
        if self.tree.column(self.tree.identify_column(event.x), "id") == "username":
            self.copy_username()
        else:
            self.copy_password()

    def _show_row_menu(self, event) -> None:
        row = self.tree.identify_row(event.y)
        if not row:
            return
        if self.selected is None or row != self.selected.id:
            if not self._confirm_leave() or not self.tree.exists(row):
                return
            # Load it now: the menu copies from the form, and the selection
            # event might not have been handled by the time it is used.
            self.tree.selection_set(row)
            self._selection_changed()
        self.tree.focus_set()
        item = self.vault.get(row)
        menu = self._row_menu
        menu.delete(0, tk.END)
        for label, keys, command, value in (
            ("Copy password", "Ctrl+C", self.copy_password, item.password),
            ("Copy username", "Ctrl+Shift+U", self.copy_username, item.username),
            ("Copy URL", "Ctrl+Shift+W", self.copy_url, item.url),
            ("Copy TOTP code", "Ctrl+Shift+O", self.copy_totp, item.totp_secret),
            ("Copy notes", "", self.copy_notes, item.notes),
        ):
            menu.add_command(label=label, accelerator=keys, command=command,
                             state="normal" if value else "disabled")
        menu.add_separator()
        menu.add_command(label="Delete", accelerator="Del", command=self.delete_item)
        editing.popup(menu, event)

    def copy_totp(self) -> None:
        secret = self.fields["totp_secret"].get().strip()
        if not secret:
            self._copy("", "TOTP code")
            return
        try:
            self._copy(totp_current(parse_otpauth(secret))["code"], "TOTP code")
        except ValueError as exc:
            messagebox.showerror("TOTP", str(exc))

    def request_lock(self) -> None:
        """Lock because the user asked to, so there is someone to answer."""
        if self._confirm_leave():
            self.lock()

    def lock(self) -> None:
        """Lock at once, dropping any unsaved edits."""
        if self.vault.unlocked:
            if self.vault.dirty:
                try:
                    self.vault.save()
                except OSError:
                    pass
            if self.vault.settings.get("clear_clipboard_on_lock", True):
                self.clipboard_helper.clear_if_ours()
            self.vault.lock()
        self.selected = None
        self._pending_new = None
        self.visible = []
        self._clear_detail()
        self.tree.delete(*self.tree.get_children())
        self.status.set("Locked")
        self._show_unlock()

    def make_backup(self) -> None:
        try:
            info = backup_mod.create_backup(
                self.vault.path, keep=int(self.vault.settings.get("backup_keep", 10))
            )
        except (OSError, LockboxError) as exc:
            messagebox.showerror("Backup", str(exc))
            return
        self.vault.meta["last_backup"] = int(time.time())
        try:
            self.vault.save()
        except OSError:
            pass
        messagebox.showinfo("Backup", f"Encrypted backup written to:\n{info.path}")

    def _check_backup_reminder(self) -> None:
        settings = self.vault.settings
        if backup_mod.needs_backup(self.vault.meta.get("last_backup", 0),
                                   int(settings.get("backup_reminder_days", 14))):
            self.status.set("No recent backup - Ctrl+B makes one (stays on this machine)")

    # -------------------------------------------------------------- views --
    def show_tools(self) -> None:
        ToolsWindow(self, lambda text: self._copy(text, "Value"))

    def show_audit(self) -> None:
        if not self.vault.unlocked:
            return
        dataset = breach_mod.open_dataset(self.vault.settings.get("breach_dataset_path", ""))
        report = run_audit(self.vault.items(), self.vault.settings,
                           breach_lookup=dataset.lookup if dataset else None)

        window = tk.Toplevel(self)
        window.title("Security Audit - local only")
        window.geometry("760x560")
        window.configure(bg=theme.BG)
        header = ttk.Frame(window, padding=theme.PAD)
        header.pack(fill="x")
        ttk.Label(header, text=f"Vault health {report.score()}/100",
                  style="Title.TLabel").pack(anchor="w")
        stats = report.stats
        ttk.Label(header, style="Dim.TLabel",
                  text=f"{stats['items']} items - {stats['reused_passwords']} reused "
                       f"password(s) - {stats['with_totp']} with TOTP").pack(anchor="w")
        ttk.Label(header, text=f"Breach: {report.breach_status}", style="Dim.TLabel",
                  wraplength=700).pack(anchor="w", pady=(4, 0))

        tree = ttk.Treeview(window, columns=("severity", "item", "issue"), show="headings")
        for column, heading, width in (("severity", "Severity", 90), ("item", "Item", 190),
                                       ("issue", "Finding", 420)):
            tree.heading(column, text=heading)
            tree.column(column, width=width)
        tree.pack(fill="both", expand=True, padx=theme.PAD, pady=theme.PAD)
        for finding in report.findings:
            tree.insert("", "end", values=(finding.severity, finding.title, finding.message),
                        tags=(finding.severity,))
        for severity, color in theme.SEVERITY_COLORS.items():
            tree.tag_configure(severity, foreground=color)
        if not report.findings:
            ttk.Label(window, text="No findings.", style="Dim.TLabel").pack(pady=theme.PAD)
        window.bind("<Escape>", lambda _e: window.destroy())

    def show_settings(self) -> None:
        if not self.vault.unlocked:
            return
        window = tk.Toplevel(self)
        window.title("Settings")
        window.geometry("560x460")
        window.configure(bg=theme.BG)
        frame = ttk.Frame(window, padding=theme.PAD)
        frame.pack(fill="both", expand=True)

        variables: Dict[str, tk.Variable] = {}
        labels = {
            "auto_lock_seconds": "Auto-lock after (seconds, 0 = never)",
            "clipboard_clear_seconds": "Clear clipboard after (seconds)",
            "clear_clipboard_on_lock": "Clear clipboard when locking",
            "password_age_warning_days": "Flag passwords older than (days)",
            "min_password_length": "Minimum password length",
            "backup_reminder_days": "Remind to back up after (days)",
            "backup_keep": "Backups to keep",
            "history_limit": "Password history entries per item",
            "breach_dataset_path": "Local breach dataset (file or directory)",
        }
        for key, label in labels.items():
            value = self.vault.settings.get(key)
            row = ttk.Frame(frame)
            row.pack(fill="x", pady=3)
            ttk.Label(row, text=label, width=34, style="Dim.TLabel").pack(side="left")
            if isinstance(value, bool):
                var: tk.Variable = tk.BooleanVar(value=value)
                ttk.Checkbutton(row, variable=var).pack(side="left")
            else:
                var = tk.StringVar(value=str(value))
                ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)
            variables[key] = var

        status = breach_mod.status_for(str(self.vault.settings.get("breach_dataset_path", "")))
        ttk.Label(frame, text=status.describe(), style="Dim.TLabel", wraplength=520).pack(
            anchor="w", pady=theme.PAD)

        def save() -> None:
            for key, var in variables.items():
                raw = var.get()
                default = self.vault.settings.get(key)
                try:
                    value = bool(raw) if isinstance(default, bool) else (
                        int(raw) if isinstance(default, int) else str(raw)
                    )
                except (TypeError, ValueError):
                    messagebox.showerror("Settings", f"{key}: {raw!r} is not valid")
                    return
                self.vault.set_setting(key, value)
            self.vault.save()
            window.destroy()

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=theme.PAD)
        ttk.Button(buttons, text="Save", command=save).pack(side="left")
        ttk.Button(buttons, text="Change master password",
                   command=self._change_master_password).pack(side="left", padx=theme.PAD)
        window.bind("<Escape>", lambda _e: window.destroy())

    def _change_master_password(self) -> None:
        from tkinter import simpledialog

        first = simpledialog.askstring("New master password", "New master password:", show="\u2022",
                                       parent=self)
        if not first:
            return
        second = simpledialog.askstring("Confirm", "Repeat it:", show="\u2022", parent=self)
        if first != second:
            messagebox.showerror("Master password", "The two entries did not match.")
            return
        if len(first) < 8:
            messagebox.showerror("Master password", "Use at least 8 characters.")
            return
        try:
            self.vault.change_master_password(first.encode("utf-8"))
        except (OSError, MemoryError, LockboxError) as exc:
            messagebox.showerror("Master password", f"Not changed: {exc}")
            return
        messagebox.showinfo("Master password",
                            "Changed. Existing backups still open with the old password.")

    # ------------------------------------------------------- import/export --
    def do_import(self) -> None:
        path = filedialog.askopenfilename(
            title="Import CSV or JSON",
            filetypes=[("CSV", "*.csv"), ("JSON", "*.json"), ("All", "*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                result = portio.import_auto(fh.read(), path)
        except OSError as exc:
            messagebox.showerror("Import", str(exc))
            return
        added, duplicates = portio.merge(self.vault.items(), result.items)
        if not added:
            messagebox.showinfo("Import", f"{result.summary()}. Nothing new to add.")
            return
        if not messagebox.askyesno("Import", f"{result.summary()}.\nAdd {len(added)} item(s)?"):
            return
        self.vault.add_many(added)
        self.vault.save()
        self.refresh()
        messagebox.showinfo("Import", f"Added {len(added)}, skipped {duplicates} duplicate(s).")

    def do_export_encrypted(self) -> None:
        path = filedialog.asksaveasfilename(title="Export encrypted vault",
                                            defaultextension=".lbx")
        if not path:
            return
        try:
            if self.vault.dirty:
                self.vault.save()
            result = portio.export_encrypted(self.vault.path, path)
        except (OSError, LockboxError) as exc:
            messagebox.showerror("Export", str(exc))
            return
        messagebox.showinfo("Export", f"Encrypted copy written to:\n{result['path']}")

    def do_export_plaintext(self) -> None:
        if not messagebox.askyesno("Plaintext export", portio.PLAINTEXT_WARNING +
                                   "\n\nContinue?", icon="warning"):
            return
        path = filedialog.asksaveasfilename(title="Export PLAINTEXT CSV", defaultextension=".csv")
        if not path:
            return
        from tkinter import simpledialog

        typed = simpledialog.askstring(
            "Confirm", f"Type {portio.CONFIRM_TOKEN} to write readable secrets to disk:",
            parent=self,
        )
        try:
            result = portio.write_plaintext_export(path, self.vault.items(), "csv",
                                                   confirm=typed or "")
        except (PermissionError, OSError, ValueError) as exc:
            messagebox.showerror("Export", str(exc))
            return
        messagebox.showwarning(
            "Plaintext export",
            f"{result['items']} item(s) written in the clear to:\n{result['path']}\n\n"
            "Delete it as soon as you are done.",
        )

    def do_restore(self) -> None:
        if not self._confirm_leave():  # restoring ends by locking
            return
        path = filedialog.askopenfilename(title="Restore backup",
                                          filetypes=[("Lockbox vault", "*.lbx")])
        if not path:
            return
        from tkinter import simpledialog

        password = simpledialog.askstring("Restore", "Master password for that backup:",
                                          show="\u2022", parent=self)
        if not password:
            return
        try:
            result = backup_mod.restore_backup(path, self.vault.path, password.encode("utf-8"))
        except (DecryptError, VaultFormatError, OSError) as exc:
            messagebox.showerror("Restore", f"Nothing was changed.\n\n{exc}")
            return
        messagebox.showinfo("Restore", f"Restored {result['items']} item(s). Unlock again.")
        self.lock()

    def run_integrity_check(self) -> None:
        report = self.vault.integrity_check()
        lines = [f"[{'ok' if c['ok'] else 'FAIL'}] {c['name']}" for c in report["checks"]]
        lines.append(f"\nFile: {report['file_size']} bytes, mode {report['permissions']}")
        (messagebox.showinfo if report["ok"] else messagebox.showerror)(
            "Vault integrity", "\n".join(lines)
        )

    # ------------------------------------------------------------- palette --
    def show_palette(self) -> None:
        commands = [
            Command("search", "Search vault", "Ctrl+F", lambda: self.search_entry.focus_set()),
            Command("new_login", "Create login", "Ctrl+N", lambda: self.new_item("login")),
            Command("new_note", "Create secure note", "", lambda: self.new_item("note")),
            Command("new_key", "Create API key", "", lambda: self.new_item("api_key")),
            Command("new_card", "Create card", "", lambda: self.new_item("card")),
            Command("gen_password", "Generate password", "", self.fill_generated),
            Command("gen_passphrase", "Generate passphrase", "", self._fill_passphrase),
            Command("copy_password", "Copy password", "Ctrl+Shift+C", self.copy_password),
            Command("copy_username", "Copy username", "Ctrl+Shift+U", self.copy_username),
            Command("copy_url", "Copy URL", "Ctrl+Shift+W", self.copy_url),
            Command("totp", "Copy TOTP code", "Ctrl+Shift+O", self.copy_totp),
            Command("tools", "Open Micro Tools", "Ctrl+T", self.show_tools),
            Command("audit", "Run security audit", "", self.show_audit),
            Command("integrity", "Check vault integrity", "", self.run_integrity_check),
            Command("backup", "Create encrypted backup", "Ctrl+B", self.make_backup),
            Command("restore", "Restore from backup", "", self.do_restore),
            Command("import", "Import CSV or JSON", "", self.do_import),
            Command("export_enc", "Export encrypted vault", "", self.do_export_encrypted),
            Command("export_plain", "Export plaintext (dangerous)", "",
                    self.do_export_plaintext),
            Command("settings", "Open settings", "", self.show_settings),
            Command("clipboard", "Clear clipboard now", "",
                    lambda: self.clipboard_helper.clear()),
            Command("lock", "Lock vault", "Ctrl+L", self.request_lock),
        ]
        # The palette takes a grab; opening a second one over the first leaves
        # an unreachable window holding it.
        if self._palette is not None and self._palette.winfo_exists():
            self._palette.destroy()
        self._palette = CommandPalette(self, commands)

    def _fill_passphrase(self) -> None:
        from ..tools.generators import generate_passphrase

        self.fields["password"].set(generate_passphrase(words=6, capitalize=True).value)

    # ---------------------------------------------------------------- tick --
    def _tick(self) -> None:
        """Once a second: clipboard countdown, auto-lock check, TOTP code."""
        try:
            self._update_clip_status()
            if self.vault.unlocked:
                if self.vault.check_autolock():
                    # Nobody may be there to answer, and half-finished edits are
                    # not ours to save, so drop them but say so.
                    dropped = " Unsaved changes were discarded." if self._edited() else ""
                    self.clipboard_helper.clear_if_ours()
                    self.lock()
                    self.unlock_message.configure(
                        text="Vault locked automatically after idle." + dropped)
                elif self.fields["totp_secret"].get().strip():
                    self._update_totp()
        finally:
            self.after(1000, self._tick)

    def _quit(self) -> None:
        if not self._confirm_leave():
            return
        if self.vault.unlocked:
            if self.vault.dirty:
                try:
                    self.vault.save()
                except OSError:
                    pass
            self.clipboard_helper.clear_if_ours()
            self.vault.lock()
        self.destroy()


def main(vault_path: Optional[str] = None) -> int:
    app = LockboxApp(vault_path)
    app.mainloop()
    return 0
