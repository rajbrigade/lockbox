"""The Micro Tools window.

Two tiers, on purpose:

* the tools people reach for constantly (password, passphrase, TOTP, strength)
  get hand-built panels with live feedback;
* everything else gets a form built by introspection -- the registry describes
  each tool's keyword arguments (`Tool.params()`), and this module turns that
  description into real widgets, so adding a tool to the registry makes it
  properly usable without hand-writing a form for it.

Tools are imported on first use by the registry, so opening this window does not
load code for tools you never touch.
"""

from __future__ import annotations

import json
import tkinter as tk
from tkinter import filedialog, ttk
from typing import Any, Callable, Dict, List, Optional

from .. import tools as tool_registry
from . import theme

DOT = "•"
BLOCK = "█"


class ToolsWindow(tk.Toplevel):
    def __init__(self, parent, copy_fn: Callable[[str], bool]):
        super().__init__(parent)
        self.copy_fn = copy_fn
        self.title("Micro Tools - all local")
        self.geometry("1040x680")
        self.minsize(860, 560)
        self.configure(bg=theme.BG)
        self.fonts = theme.fonts()
        self._timers: List[str] = []
        # Ctrl+R / Ctrl+F mean "the visible tab's Run / search box". Tk sends a
        # key event to the focused widget, its class and then this window --
        # never to the tab frame in between -- so the dispatch has to live here.
        self._actions: Dict[str, Callable[[], None]] = {}
        self._searches: Dict[str, Callable[[], None]] = {}
        self._notebook: Optional[ttk.Notebook] = None

        self._build_header()
        # The status bar is built first (and packed to the bottom) so the tab
        # constructors below can already report into it.
        self._build_status()
        notebook = self._notebook = ttk.Notebook(self, style="Tools.TNotebook")
        notebook.pack(fill="both", expand=True, padx=theme.PAD_MD, pady=(0, theme.PAD_SM))
        notebook.add(self._password_tab(notebook), text="Password")
        notebook.add(self._passphrase_tab(notebook), text="Passphrase")
        notebook.add(self._totp_tab(notebook), text="TOTP")
        notebook.add(self._analyzer_tab(notebook), text="Analyzer")
        notebook.add(self._generic_tab(notebook), text=f"All tools ({len(tool_registry.TOOLS)})")

        self.bind("<Escape>", lambda _e: self.destroy())
        self.bind("<Destroy>", self._cancel_timers)
        self.bind("<Control-r>", lambda _e: self._dispatch(self._actions))
        self.bind("<Control-f>", lambda _e: self._dispatch(self._searches))

    def _dispatch(self, table: Dict[str, Callable[[], None]]) -> str:
        """Run the visible tab's handler, if it registered one."""
        if self._notebook is None:
            return "break"
        handler = table.get(str(self._notebook.select()))
        if handler is not None:
            handler()
        return "break"

    # ------------------------------------------------------------- chrome --
    def _build_header(self) -> None:
        bar = ttk.Frame(self, style="Alt.TFrame", padding=(theme.PAD_MD, theme.PAD_SM))
        bar.pack(fill="x")
        ttk.Label(bar, text=BLOCK, style="Brand.TLabel").pack(side="left")
        ttk.Label(bar, text=theme.caption("micro tools"), style="CaptionAlt.TLabel").pack(
            side="left", padx=(theme.PAD_SM, 0))
        ttk.Label(bar, text="no tool here makes a network request",
                  style="FaintAlt.TLabel").pack(side="right")
        self._rule(self)

    def _build_status(self) -> None:
        bar = ttk.Frame(self, padding=(theme.PAD_MD, theme.PAD_SM))
        bar.pack(side="bottom", fill="x")
        tk.Frame(self, height=1, bg=theme.RULE).pack(side="bottom", fill="x")
        self.status = tk.StringVar(value="Ready.")
        self.status_label = ttk.Label(bar, textvariable=self.status, style="Faint.TLabel")
        self.status_label.pack(side="left")
        ttk.Label(bar, text="Esc close   Ctrl+R run   Ctrl+F search",
                  style="Faint.TLabel").pack(side="right")

    def _say(self, text: str, tone: str = "faint") -> None:
        self.status.set(text)
        self.status_label.configure(
            style={"ok": "Ok.TLabel", "bad": "Crit.TLabel"}.get(tone, "Faint.TLabel"))

    @staticmethod
    def _rule(parent, pady=0, padx=0):
        line = tk.Frame(parent, height=1, bg=theme.RULE)
        line.pack(fill="x", pady=pady, padx=padx)
        return line

    def _cancel_timers(self, event=None) -> None:
        if event is not None and event.widget is not self:
            return
        for token in self._timers:
            try:
                self.after_cancel(token)
            except Exception:  # pragma: no cover - window already gone
                pass
        self._timers.clear()

    def _every(self, milliseconds: int, callback) -> None:
        """Repeat `callback` until the window closes, remembering the token so
        the loop cannot outlive the widget it draws into."""

        def tick() -> None:
            if not self.winfo_exists():
                return
            try:
                callback()
            except tk.TclError:  # pragma: no cover - widget destroyed mid-tick
                return
            self._timers.append(self.after(milliseconds, tick))

        tick()

    def _copy(self, text: str, what: str = "Value") -> None:
        if not text:
            self._say("Nothing to copy.", "bad")
            return
        if not self.copy_fn(text):
            return
        self._say(f"{what} copied to the clipboard.", "ok")

    # ------------------------------------------------------------ helpers --
    def _output_box(self, parent, height: int = 12) -> tk.Text:
        wrap = ttk.Frame(parent, style="Card.TFrame")
        wrap.pack(fill="both", expand=True, pady=(theme.PAD_SM, 0))
        box = tk.Text(
            wrap, height=height, wrap="none", background=theme.BG_ALT,
            foreground=theme.FG, insertbackground=theme.ACCENT_BRIGHT, borderwidth=0,
            highlightthickness=0, font=self.fonts["mono_small"], padx=theme.PAD_MD,
            pady=theme.PAD_SM, selectbackground=theme.ACCENT, selectforeground="#ffffff",
        )
        yscroll = ttk.Scrollbar(wrap, orient="vertical", command=box.yview)
        xscroll = ttk.Scrollbar(wrap, orient="horizontal", command=box.xview)
        box.configure(yscrollcommand=yscroll.set, xscrollcommand=xscroll.set)
        yscroll.pack(side="right", fill="y")
        xscroll.pack(side="bottom", fill="x")
        box.pack(side="left", fill="both", expand=True)
        box.tag_configure("error", foreground=theme.CRIT)
        box.tag_configure("hint", foreground=theme.FG_FAINT)
        return box

    @staticmethod
    def _set(box: tk.Text, text: str, tag: str = "") -> None:
        box.configure(state="normal")
        box.delete("1.0", tk.END)
        box.insert("1.0", text, tag or ())

    def _meter(self, parent, width: int = 220) -> tk.Canvas:
        """Five-segment strength bar. A canvas, not a progressbar: the segments
        are individually coloured and ttk cannot do that."""
        canvas = tk.Canvas(parent, width=width, height=6, background=theme.BG,
                           highlightthickness=0, borderwidth=0)
        canvas.segments = []  # type: ignore[attr-defined]
        gap, count = 4, 5
        seg = (width - gap * (count - 1)) / count
        for i in range(count):
            x = i * (seg + gap)
            canvas.segments.append(  # type: ignore[attr-defined]
                canvas.create_rectangle(x, 0, x + seg, 6, fill=theme.BG_INPUT, width=0))
        return canvas

    @staticmethod
    def _set_meter(canvas: tk.Canvas, score: int) -> None:
        colour = theme.STRENGTH_COLORS[max(0, min(4, score))]
        for i, item in enumerate(canvas.segments):  # type: ignore[attr-defined]
            canvas.itemconfigure(item, fill=colour if i <= score else theme.BG_INPUT)

    @staticmethod
    def _score_for_bits(bits: float) -> int:
        for index, floor in enumerate((0, 36, 60, 80, 100)):
            if bits < floor:
                return max(0, index - 1)
        return 4

    def _secret_display(self, parent) -> tk.Text:
        """The generated value itself. A Text rather than a Label so the value
        can be selected and copied by hand, and so a long password wraps
        instead of stretching the window."""
        box = tk.Text(parent, height=2, wrap="char", background=theme.BG_ALT,
                      foreground=theme.ACCENT_BRIGHT, insertbackground=theme.ACCENT_BRIGHT,
                      borderwidth=0, highlightthickness=0, font=self.fonts["mono_big"],
                      padx=theme.PAD_MD, pady=theme.PAD_SM,
                      selectbackground=theme.ACCENT, selectforeground="#ffffff")
        box.pack(fill="x", pady=(theme.PAD_SM, 0))
        return box

    # ----------------------------------------------------------- password --
    def _password_tab(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent, padding=theme.PAD_MD)
        state = {
            "length": tk.IntVar(value=20),
            "upper": tk.BooleanVar(value=True),
            "digits": tk.BooleanVar(value=True),
            "symbols": tk.BooleanVar(value=True),
            "ambiguous": tk.BooleanVar(value=False),
            "exclude": tk.StringVar(value=""),
            "count": tk.IntVar(value=1),
        }

        ttk.Label(frame, text=theme.caption("length"), style="Caption.TLabel").pack(anchor="w")
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        length_label = ttk.Label(row, text="20", style="Code.TLabel")
        scale = ttk.Scale(row, from_=8, to=64, variable=state["length"], orient="horizontal")
        scale.pack(side="left", fill="x", expand=True, padx=(0, theme.PAD_MD))
        length_label.pack(side="left")

        ttk.Label(frame, text=theme.caption("character classes"),
                  style="Caption.TLabel").pack(anchor="w")
        options = ttk.Frame(frame)
        options.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        for text, key in (("A-Z", "upper"), ("0-9", "digits"), ("symbols", "symbols"),
                          ("exclude look-alikes", "ambiguous")):
            ttk.Checkbutton(options, text=text, variable=state[key],
                            command=lambda: generate()).pack(side="left", padx=(0, theme.PAD_MD))

        exclude_row = ttk.Frame(frame)
        exclude_row.pack(fill="x")
        ttk.Label(exclude_row, text="exclude", width=9, style="Field.TLabel").pack(side="left")
        ttk.Entry(exclude_row, textvariable=state["exclude"], width=24).pack(side="left")
        ttk.Label(exclude_row, text="how many", style="Field.TLabel").pack(
            side="left", padx=(theme.PAD_LG, theme.PAD_SM))
        ttk.Spinbox(exclude_row, from_=1, to=25, textvariable=state["count"], width=5,
                    command=lambda: generate()).pack(side="left")

        self._rule(frame, pady=theme.PAD_MD)
        display = self._secret_display(frame)
        meter_row = ttk.Frame(frame)
        meter_row.pack(fill="x", pady=(theme.PAD_SM, 0))
        meter = self._meter(meter_row)
        meter.pack(side="left")
        detail = ttk.Label(meter_row, text="", style="Dim.TLabel")
        detail.pack(side="left", padx=(theme.PAD_MD, 0))

        extra = self._output_box(frame, height=8)
        self._set(extra, "Ask for more than one and the rest appear here.", "hint")

        def generate(*_args) -> None:
            count = max(1, int(state["count"].get() or 1))
            try:
                results = [
                    tool_registry.run(
                        "password",
                        length=int(state["length"].get()),
                        uppercase=state["upper"].get(),
                        digits=state["digits"].get(),
                        symbols=state["symbols"].get(),
                        exclude=state["exclude"].get(),
                        exclude_ambiguous=state["ambiguous"].get(),
                    )
                    for _ in range(count)
                ]
            except Exception as exc:
                self._set(display, "")
                detail.configure(text=str(exc))
                self._set_meter(meter, -1)
                self._say(str(exc), "bad")
                return
            from ..tools.analysis import strength_label

            first = results[0]
            self._set(display, first.value)
            self._set_meter(meter, self._score_for_bits(first.entropy_bits))
            detail.configure(
                text=f"{first.entropy_bits:.1f} bits "
                     f"({strength_label(first.entropy_bits)}), "
                     f"alphabet of {first.alphabet_size}")
            if count > 1:
                self._set(extra, "\n".join(r.value for r in results[1:]))
            else:
                self._set(extra, "Ask for more than one and the rest appear here.", "hint")
            self._say(f"Generated {count} password(s).", "ok")

        def on_length(_value=None) -> None:
            length_label.configure(text=str(int(state["length"].get())))
            generate()

        scale.configure(command=on_length)
        state["exclude"].trace_add("write", lambda *_a: generate())

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(theme.PAD_MD, 0))
        ttk.Button(buttons, text="Generate  Ctrl+R", style="Primary.TButton",
                   command=generate).pack(side="left")
        ttk.Button(buttons, text="Copy",
                   command=lambda: self._copy(_text(display), "Password")).pack(
                       side="left", padx=theme.PAD_SM)
        ttk.Button(buttons, text="Copy all",
                   command=lambda: self._copy(
                       "\n".join(x for x in (_text(display), _text(extra)) if x),
                       "Passwords")).pack(side="left")
        # Ctrl+R is bound once, on this window, and dispatched to whichever
        # tab is visible; bind_all would steal it from the main window behind.
        self._actions[str(frame)] = generate
        generate()
        return frame

    # --------------------------------------------------------- passphrase --
    def _passphrase_tab(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent, padding=theme.PAD_MD)
        words = tk.IntVar(value=6)
        separator = tk.StringVar(value="-")
        capitalize = tk.BooleanVar(value=True)
        number = tk.BooleanVar(value=False)

        ttk.Label(frame, text=theme.caption("shape"), style="Caption.TLabel").pack(anchor="w")
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        ttk.Label(row, text="words", style="Field.TLabel").pack(side="left")
        ttk.Spinbox(row, from_=3, to=16, textvariable=words, width=5,
                    command=lambda: generate()).pack(side="left", padx=(theme.PAD_SM,
                                                                       theme.PAD_LG))
        ttk.Label(row, text="separator", style="Field.TLabel").pack(side="left")
        ttk.Entry(row, textvariable=separator, width=4).pack(side="left",
                                                             padx=(theme.PAD_SM, theme.PAD_LG))
        ttk.Checkbutton(row, text="capitalise", variable=capitalize,
                        command=lambda: generate()).pack(side="left")
        ttk.Checkbutton(row, text="add a number", variable=number,
                        command=lambda: generate()).pack(side="left", padx=theme.PAD_MD)

        self._rule(frame, pady=theme.PAD_SM)
        display = self._secret_display(frame)
        meter_row = ttk.Frame(frame)
        meter_row.pack(fill="x", pady=(theme.PAD_SM, 0))
        meter = self._meter(meter_row)
        meter.pack(side="left")
        detail = ttk.Label(meter_row, text="", style="Dim.TLabel")
        detail.pack(side="left", padx=(theme.PAD_MD, 0))

        def generate(*_args) -> None:
            try:
                result = tool_registry.run(
                    "passphrase", words=int(words.get()), separator=separator.get() or "-",
                    capitalize=capitalize.get(), add_number=number.get(),
                )
            except Exception as exc:
                detail.configure(text=str(exc))
                self._say(str(exc), "bad")
                return
            self._set(display, result.value)
            self._set_meter(meter, self._score_for_bits(result.entropy_bits))
            detail.configure(text=f"{result.entropy_bits:.1f} bits - {result.note}")
            self._say("Generated a passphrase.", "ok")

        separator.trace_add("write", lambda *_a: generate())

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(theme.PAD_MD, 0))
        ttk.Button(buttons, text="Generate", style="Primary.TButton",
                   command=generate).pack(side="left")
        ttk.Button(buttons, text="Copy",
                   command=lambda: self._copy(_text(display), "Passphrase")).pack(
                       side="left", padx=theme.PAD_SM)
        self._actions[str(frame)] = generate
        ttk.Label(frame, text="Words come from the bundled local word list. "
                             "Nothing is fetched.", style="Dim.TLabel").pack(
            anchor="w", pady=(theme.PAD_MD, 0))
        generate()
        return frame

    # ---------------------------------------------------------------- OTP --
    def _totp_tab(self, parent) -> ttk.Frame:
        """A live TOTP panel: paste a secret or an otpauth:// URI and watch the
        code roll over. Previously this only existed for vault items, so there
        was no way to check a code before saving it."""
        frame = ttk.Frame(parent, padding=theme.PAD_MD)
        secret = tk.StringVar()
        digits = tk.IntVar(value=6)
        period = tk.IntVar(value=30)
        algorithm = tk.StringVar(value="SHA1")
        show = tk.BooleanVar(value=False)

        ttk.Label(frame, text=theme.caption("secret or otpauth uri"),
                  style="Caption.TLabel").pack(anchor="w")
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        entry = ttk.Entry(row, textvariable=secret, show=DOT)
        entry.pack(side="left", fill="x", expand=True)
        ttk.Checkbutton(row, text="show", variable=show,
                        command=lambda: entry.configure(
                            show="" if show.get() else DOT)).pack(side="left",
                                                                  padx=theme.PAD_SM)

        settings = ttk.Frame(frame)
        settings.pack(fill="x")
        ttk.Label(settings, text="digits", style="Field.TLabel").pack(side="left")
        ttk.Spinbox(settings, from_=6, to=10, textvariable=digits, width=5,
                    command=lambda: refresh()).pack(side="left", padx=(theme.PAD_SM,
                                                                      theme.PAD_LG))
        ttk.Label(settings, text="period", style="Field.TLabel").pack(side="left")
        ttk.Spinbox(settings, from_=5, to=300, increment=5, textvariable=period, width=5,
                    command=lambda: refresh()).pack(side="left", padx=(theme.PAD_SM,
                                                                      theme.PAD_LG))
        ttk.Label(settings, text="algorithm", style="Field.TLabel").pack(side="left")
        algo_box = ttk.Combobox(settings, textvariable=algorithm, width=8, state="readonly",
                                values=("SHA1", "SHA256", "SHA512"))
        algo_box.pack(side="left", padx=theme.PAD_SM)
        algo_box.bind("<<ComboboxSelected>>", lambda _e: refresh())

        self._rule(frame, pady=theme.PAD_MD)
        code_var = tk.StringVar(value="------")
        code = ttk.Label(frame, textvariable=code_var, style="Code.TLabel",
                         font=(self.fonts["mono_big"][0], 30, "bold"))
        code.pack(anchor="w")
        countdown = ttk.Progressbar(frame, orient="horizontal", mode="determinate",
                                    maximum=1000)
        countdown.pack(fill="x", pady=(theme.PAD_SM, theme.PAD_XS))
        note = ttk.Label(frame, text="Paste a base32 secret or an otpauth:// URI.",
                         style="Dim.TLabel")
        note.pack(anchor="w")

        uri_row = ttk.Frame(frame)
        uri_row.pack(fill="x", pady=(theme.PAD_MD, 0))
        ttk.Label(uri_row, text=theme.caption("otpauth uri"),
                  style="Caption.TLabel").pack(side="left")
        show_qr = tk.BooleanVar(value=True)
        ttk.Checkbutton(uri_row, text="show QR", variable=show_qr,
                        command=lambda: refresh()).pack(side="right")
        uri_var = tk.StringVar()
        ttk.Entry(frame, textvariable=uri_var, state="readonly").pack(
            fill="x", pady=(theme.PAD_XS, 0))
        uri_box = self._output_box(frame, height=6)
        self._set(uri_box, "A scannable QR code appears here once a secret is set.", "hint")

        drawn: Dict[str, str] = {"uri": ""}

        def apply_uri() -> None:
            """An otpauth:// URI carries every setting; unpack it into the form."""
            text = secret.get().strip()
            if not text.lower().startswith("otpauth://"):
                return
            try:
                config = tool_registry.run("otpauth_parse", text)
            except Exception as exc:
                self._say(str(exc), "bad")
                return
            digits.set(config.digits)
            period.set(config.period)
            algorithm.set(config.algorithm.upper())
            secret.set(config.secret)
            self._say(f"Loaded settings for {config.label or 'the account'}.", "ok")

        def refresh() -> None:
            raw = secret.get().strip()
            if not raw:
                code_var.set("------")
                countdown.configure(value=0)
                note.configure(text="Paste a base32 secret or an otpauth:// URI.")
                uri_var.set("")
                drawn["uri"] = ""
                self._set(uri_box, "A scannable QR code appears here once a secret is set.",
                          "hint")
                return
            try:
                result = tool_registry.run(
                    "totp", secret=raw, digits=int(digits.get()),
                    period=int(period.get()), algorithm=algorithm.get(),
                )
            except Exception as exc:
                code_var.set("------")
                countdown.configure(value=0)
                note.configure(text=str(exc))
                uri_var.set("")
                drawn["uri"] = ""
                self._set(uri_box, str(exc), "error")
                return
            left = float(result["seconds_remaining"])
            step = int(period.get()) or 30
            code_var.set(str(result["code"]))
            countdown.configure(value=max(0, min(1000, int(left / step * 1000))))
            note.configure(text=f"{left:.0f}s left in this step "
                                f"- {result['digits']} digits, {result['algorithm']}")
            from ..tools.otp import OTPConfig, build_otpauth

            try:
                uri = build_otpauth(OTPConfig(secret=raw, digits=int(digits.get()),
                                              period=step, algorithm=algorithm.get()))
            except Exception as exc:
                uri_var.set("")
                drawn["uri"] = ""
                self._set(uri_box, str(exc), "error")
                return
            uri_var.set(uri)
            # Drawn once per URI, not once per tick: this runs twice a second to
            # move the countdown, and encoding a QR every time would burn CPU
            # for a picture that has not changed.
            wanted = uri if show_qr.get() else ""
            if drawn["uri"] == wanted:
                return
            drawn["uri"] = wanted
            if show_qr.get():
                self._set(uri_box, tool_registry.run("qr_text", uri, quiet=1))
            else:
                self._set(uri_box, "QR hidden. The URI above is the same data.", "hint")

        def on_secret(*_args) -> None:
            apply_uri()
            refresh()

        secret.trace_add("write", on_secret)

        buttons = ttk.Frame(frame)
        buttons.pack(fill="x", pady=(theme.PAD_MD, 0))
        ttk.Button(buttons, text="Copy code", style="Primary.TButton",
                   command=lambda: self._copy(code_var.get(), "Code")).pack(side="left")
        ttk.Button(buttons, text="Copy URI",
                   command=lambda: self._copy(uri_var.get(), "URI")).pack(
                       side="left", padx=theme.PAD_SM)
        ttk.Button(buttons, text="New secret",
                   command=lambda: secret.set(tool_registry.run("totp_secret"))).pack(
                       side="left")
        ttk.Button(buttons, text="Clear", style="Danger.TButton",
                   command=lambda: secret.set("")).pack(side="right")

        self._actions[str(frame)] = refresh
        self._every(500, refresh)
        return frame

    # ----------------------------------------------------------- analyzer --
    def _analyzer_tab(self, parent) -> ttk.Frame:
        frame = ttk.Frame(parent, padding=theme.PAD_MD)
        entry_var = tk.StringVar()
        ttk.Label(frame, text=theme.caption("password to analyse"),
                  style="Caption.TLabel").pack(anchor="w")
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(theme.PAD_XS, theme.PAD_MD))
        entry = ttk.Entry(row, textvariable=entry_var, show=DOT)
        entry.pack(side="left", fill="x", expand=True)
        show = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            row, text="show", variable=show,
            command=lambda: entry.configure(show="" if show.get() else DOT),
        ).pack(side="left", padx=theme.PAD_SM)

        meter_row = ttk.Frame(frame)
        meter_row.pack(fill="x")
        meter = self._meter(meter_row, width=320)
        meter.pack(side="left")
        verdict = ttk.Label(meter_row, text="", style="Dim.TLabel")
        verdict.pack(side="left", padx=(theme.PAD_MD, 0))

        output = self._output_box(frame)

        def analyse(*_args) -> None:
            text = entry_var.get()
            if not text:
                self._set_meter(meter, -1)
                verdict.configure(text="")
                self._set(output, "Type a password. It is analysed in this process only, "
                                  "and never leaves it.", "hint")
                return
            result = tool_registry.run("strength", text).to_dict()
            self._set_meter(meter, int(result.get("score", 0)))
            verdict.configure(text=f"{result['strength']} "
                                   f"- {result['estimated_bits']} bits estimated")
            lines = [
                f"length            {result['length']}",
                f"alphabet          {result['charset_size']} symbols",
                f"entropy (random)  {result['charset_bits']} bits",
                f"entropy (est.)    {result['estimated_bits']} bits  -> {result['strength']}",
                "",
                "patterns found:",
            ]
            lines += [f"  - {p}" for p in result["patterns"]] or ["  (none)"]
            lines += ["", "time to guess:"]
            lines += [f"  {k:<28} {v}" for k, v in result["crack_times"].items()]
            if result["suggestions"]:
                lines += ["", "suggestions:"] + [f"  - {s}" for s in result["suggestions"]]
            self._set(output, "\n".join(lines))

        entry_var.trace_add("write", analyse)
        analyse()
        return frame

    # ------------------------------------------------------------ generic --
    def _generic_tab(self, parent) -> ttk.Frame:
        """Every registered tool, with a form built from its signature."""
        frame = ttk.Frame(parent, padding=theme.PAD_SM)
        left = ttk.Frame(frame, style="Card.TFrame", padding=theme.PAD_SM)
        left.pack(side="left", fill="y")
        right = ttk.Frame(frame, padding=(theme.PAD_MD, theme.PAD_SM))
        right.pack(side="left", fill="both", expand=True)

        # -- the tool list --------------------------------------------------
        filter_var = tk.StringVar()
        ttk.Label(left, text=theme.caption("find a tool"),
                  style="CaptionAlt.TLabel").pack(anchor="w", pady=(0, theme.PAD_XS))
        search_row = ttk.Frame(left, style="Card.TFrame")
        search_row.pack(fill="x")
        ttk.Label(search_row, text="/", style="AccentAlt.TLabel").pack(
            side="left", padx=(0, theme.PAD_XS))
        search = ttk.Entry(search_row, textvariable=filter_var, width=28,
                           style="Search.TEntry")
        search.pack(side="left", fill="x", expand=True)

        list_wrap = ttk.Frame(left, style="Card.TFrame")
        list_wrap.pack(fill="both", expand=True, pady=(theme.PAD_SM, 0))
        tree = ttk.Treeview(list_wrap, show="tree", style="Tools.Treeview", height=22,
                            selectmode="browse")
        scroll = ttk.Scrollbar(list_wrap, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        tree.pack(side="left", fill="both", expand=True)
        tree.column("#0", width=250, stretch=True)
        tree.tag_configure("category", foreground=theme.FG_FAINT)

        def populate(*_args) -> None:
            tree.delete(*tree.get_children())
            matches = {t.id for t in tool_registry.search(filter_var.get())}
            first: Optional[str] = None
            for category, tools in tool_registry.by_category().items():
                visible = [t for t in tools if t.id in matches]
                if not visible:
                    continue
                node = tree.insert("", "end", text=category.upper(), open=True,
                                   tags=("category",))
                for tool in visible:
                    tree.insert(node, "end", iid=tool.id, text=f"  {tool.name}")
                    first = first or tool.id
            if filter_var.get().strip() and first:
                tree.selection_set(first)
                tree.see(first)

        filter_var.trace_add("write", populate)
        populate()

        # -- the panel for the selected tool --------------------------------
        title = ttk.Label(right, text="Pick a tool", style="Heading.TLabel")
        title.pack(anchor="w")
        summary = ttk.Label(right, text="Its arguments appear here as a form.",
                            style="Dim.TLabel", wraplength=560, justify="left")
        summary.pack(anchor="w", pady=(theme.PAD_XS, theme.PAD_SM))
        self._rule(right)

        form_area = ttk.Frame(right)
        form_area.pack(fill="x", pady=theme.PAD_SM)
        output = self._output_box(right, height=14)
        self._set(output, "Select a tool on the left, fill the form and press Run.", "hint")

        current: Dict[str, Any] = {"id": None, "fields": {}}

        def build_form(tool_id: str) -> None:
            for child in form_area.winfo_children():
                child.destroy()
            current["fields"] = {}
            tool = tool_registry.get(tool_id)
            try:
                params = tool.params()
            except Exception as exc:  # pragma: no cover - a broken tool module
                ttk.Label(form_area, text=str(exc), style="Crit.TLabel").pack(anchor="w")
                return
            if not params:
                ttk.Label(form_area, text="This tool takes no arguments. Press Run.",
                          style="Dim.TLabel").pack(anchor="w")
                return
            for param in params:
                current["fields"][param.name] = self._field(form_area, param)

        def collect() -> Dict[str, Any]:
            kwargs: Dict[str, Any] = {}
            for name, getter in current["fields"].items():
                value = getter()
                if value is None:
                    continue
                kwargs[name] = value
            return kwargs

        def run(*_args) -> None:
            if not current["id"]:
                self._say("Pick a tool first.", "bad")
                return
            try:
                result = tool_registry.run(current["id"], **collect())
            except Exception as exc:
                self._set(output, f"{type(exc).__name__}: {exc}", "error")
                self._say(f"{current['id']} failed: {exc}", "bad")
                return
            self._set(output, _render(result))
            self._say(f"Ran {current['id']}.", "ok")

        def select(_event=None) -> None:
            selection = tree.selection()
            if not selection:
                return
            tool_id = selection[0]
            if tool_id not in tool_registry.TOOLS:  # a category row
                return
            tool = tool_registry.get(tool_id)
            current["id"] = tool_id
            title.configure(text=tool.name)
            summary.configure(text=f"{tool.summary}   [{tool.id}]")
            build_form(tool_id)
            self._set(output, "Press Run.", "hint")
            self._say(f"{tool.name} selected.")

        def save() -> None:
            text = _text(output)
            if not text:
                self._say("Nothing to save.", "bad")
                return
            path = filedialog.asksaveasfilename(
                parent=self, title="Save tool output",
                defaultextension=".txt",
                filetypes=[("Text", "*.txt"), ("SVG", "*.svg"), ("All files", "*.*")])
            if not path:
                return
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(text)
            self._say(f"Saved to {path}", "ok")

        tree.bind("<<TreeviewSelect>>", select)
        tree.bind("<Return>", run)

        buttons = ttk.Frame(right)
        buttons.pack(fill="x", pady=(theme.PAD_SM, 0))
        ttk.Button(buttons, text="Run  Ctrl+R", style="Primary.TButton",
                   command=run).pack(side="left")
        ttk.Button(buttons, text="Copy output",
                   command=lambda: self._copy(_text(output), "Output")).pack(
                       side="left", padx=theme.PAD_SM)
        ttk.Button(buttons, text="Save to file...", command=save).pack(side="left")
        ttk.Button(buttons, text="Reset form",
                   command=lambda: current["id"] and build_form(current["id"])).pack(
                       side="right")

        self._actions[str(frame)] = run
        self._searches[str(frame)] = search.focus_set
        return frame

    # ------------------------------------------------------------- fields --
    def _field(self, parent, param) -> Callable[[], Any]:
        """Build one row of the generic form and return a getter for its value.

        The getter returns None for an optional field the user left at its
        default, so the tool's own default applies rather than a value this
        form invented.
        """
        row = ttk.Frame(parent)
        row.pack(fill="x", pady=theme.PAD_XS)
        label = param.name + (" *" if param.required else "")
        ttk.Label(row, text=label, width=18, style="Field.TLabel").pack(side="left",
                                                                       anchor="n")

        if param.kind == "bool":
            var = tk.BooleanVar(value=bool(param.default))
            ttk.Checkbutton(row, variable=var).pack(side="left")
            return var.get

        if param.kind == "choice":
            var = tk.StringVar(value="" if param.default is None else str(param.default))
            box = ttk.Combobox(row, textvariable=var, values=list(param.choices),
                               state="readonly", width=20)
            box.pack(side="left")
            return lambda: _coerce_choice(var.get(), param)

        if param.kind == "int":
            var = tk.StringVar(value="" if param.default is None else str(param.default))
            low = param.minimum if param.minimum is not None else 0
            high = param.maximum if param.maximum is not None else 1_000_000
            ttk.Spinbox(row, from_=low, to=high, textvariable=var, width=10).pack(side="left")
            return lambda: _to_int(var.get())

        if param.kind == "multiline":
            box = tk.Text(row, height=4, wrap="word", background=theme.BG_INPUT,
                          foreground=theme.FG, insertbackground=theme.ACCENT_BRIGHT,
                          borderwidth=0, highlightthickness=1,
                          highlightbackground=theme.BG_INPUT,
                          highlightcolor=theme.ACCENT, font=self.fonts["mono"],
                          padx=theme.PAD_SM, pady=theme.PAD_XS,
                          selectbackground=theme.ACCENT, selectforeground="#ffffff")
            if param.default:
                box.insert("1.0", str(param.default))
            box.pack(side="left", fill="x", expand=True)
            return lambda: _or_none(box.get("1.0", tk.END).rstrip("\n"), param)

        var = tk.StringVar(value="" if param.default is None else str(param.default))
        entry = ttk.Entry(row, textvariable=var,
                          show=DOT if param.kind == "secret" else "")
        entry.pack(side="left", fill="x", expand=True)
        if param.kind == "secret":
            reveal = tk.BooleanVar(value=False)
            ttk.Checkbutton(row, text="show", variable=reveal,
                            command=lambda: entry.configure(
                                show="" if reveal.get() else DOT)).pack(side="left",
                                                                       padx=theme.PAD_SM)
        return lambda: _or_none(var.get(), param)


# ----------------------------------------------------------------- values --
def _or_none(value: str, param) -> Optional[str]:
    """Empty and optional means "not supplied"; empty and required stays empty
    so the tool raises its own error rather than a silently different one."""
    if value == "" and not param.required:
        return None
    return value


def _to_int(value: str) -> Optional[int]:
    value = (value or "").strip()
    if not value:
        return None
    return int(value)


def _coerce_choice(value: str, param) -> Any:
    if value == "" and not param.required:
        return None
    if isinstance(param.default, int) and not isinstance(param.default, bool):
        try:
            return int(value)
        except ValueError:
            return value
    return value


def _text(widget: tk.Text) -> str:
    return widget.get("1.0", tk.END).strip()


def _render(result: Any) -> str:
    if hasattr(result, "to_dict"):
        result = result.to_dict()
    if isinstance(result, bool):
        return "true" if result else "false"
    if isinstance(result, str):
        return result
    if isinstance(result, (int, float)):
        return str(result)
    try:
        return json.dumps(result, indent=2, default=str, ensure_ascii=False)
    except TypeError:
        return str(result)
