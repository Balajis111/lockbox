"""Desktop app built on Tkinter."""

from __future__ import annotations

import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import messagebox, ttk

from . import passwords, totp
from .vault import Entry, Vault, VaultError

AUTO_LOCK_SECONDS = 5 * 60
CLEAR_CLIPBOARD_SECONDS = 20

BG, PANEL, FIELD = "#14181f", "#1c222c", "#272f3c"
TEXT, MUTED, ACCENT = "#e8ecf2", "#9aa6b8", "#4cc2a0"
LEVEL_COLORS = {
    "Empty": FIELD,
    "Very weak": "#e5645f",
    "Weak": "#e5645f",
    "Fair": "#e0b050",
    "Strong": ACCENT,
    "Excellent": ACCENT,
}
FONT = "Segoe UI"
BREACH_BUTTON = "Check for breaches online"


_scale = 1.0


def px(size: int) -> int:
    """Convert a size designed for a 96 DPI screen to this screen's pixels."""
    return round(size * _scale)


def create_root() -> tk.Tk:
    global _scale
    if sys.platform == "win32":
        # Without this, Windows stretches the window on scaled displays and blurs it.
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    root = tk.Tk()
    _scale = max(1.0, root.winfo_fpixels("1i") / 96)
    return root


def apply_theme(root: tk.Tk) -> None:
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", background=BG, foreground=TEXT, font=(FONT, 10), bordercolor=FIELD,
                    lightcolor=FIELD, darkcolor=FIELD, focuscolor=ACCENT)
    style.configure("Panel.TFrame", background=PANEL)
    style.configure("Panel.TLabel", background=PANEL)
    style.configure("Muted.TLabel", foreground=MUTED)
    style.configure("PanelMuted.TLabel", background=PANEL, foreground=MUTED, font=(FONT, 9))
    style.configure("Title.TLabel", font=(FONT, 22, "bold"))
    style.configure("Heading.TLabel", background=PANEL, font=(FONT, 16, "bold"))
    style.configure("Error.TLabel", foreground="#f08a86")
    style.configure("TEntry", fieldbackground=FIELD, foreground=TEXT, insertcolor=TEXT, padding=px(7))
    style.map("TEntry", bordercolor=[("focus", ACCENT)], lightcolor=[("focus", ACCENT)])
    style.configure("TButton", background=FIELD, padding=(px(12), px(7)), borderwidth=0)
    style.map("TButton", background=[("disabled", PANEL), ("active", "#344052")],
              foreground=[("disabled", MUTED)])
    style.configure("Accent.TButton", background=ACCENT, foreground="#0c1512", font=(FONT, 10, "bold"))
    style.map("Accent.TButton", background=[("active", "#66d3b4")])
    style.configure("Treeview", background=PANEL, fieldbackground=PANEL, foreground=TEXT,
                    rowheight=px(34), borderwidth=0)
    style.map("Treeview", background=[("selected", "#2c4a45")], foreground=[("selected", TEXT)])
    style.configure("Treeview.Heading", background=BG, foreground=MUTED, relief="flat", padding=6)
    style.map("Treeview.Heading", background=[("active", BG)])
    style.configure("Vertical.TScrollbar", background=FIELD, troughcolor=PANEL, arrowcolor=MUTED)
    style.map("Vertical.TScrollbar", background=[("disabled", PANEL), ("active", "#344052")],
              arrowcolor=[("disabled", PANEL)])


class StrengthMeter(ttk.Frame):
    def __init__(self, parent):
        super().__init__(parent)
        self.bar = tk.Canvas(self, height=6, width=1, bg=FIELD, highlightthickness=0)
        self.bar.pack(fill="x")
        self.label = ttk.Label(self, style="Muted.TLabel", wraplength=px(360), justify="left")
        self.label.pack(anchor="w", pady=(4, 0))
        self.result = passwords.strength("")
        self.bar.bind("<Configure>", lambda _: self._draw())

    def show(self, password: str) -> None:
        self.result = passwords.strength(password)
        advice = f". {self.result.advice[0]}" if password and self.result.advice else ""
        self.label["text"] = f"{self.result.label}{advice}" if password else ""
        self._draw()

    def _draw(self) -> None:
        self.bar.delete("all")
        width = self.bar.winfo_width() * min(self.result.bits / 110, 1)
        self.bar.create_rectangle(0, 0, width, 6, fill=LEVEL_COLORS[self.result.label], width=0)


class UnlockScreen(ttk.Frame):
    """Asks for the master password, or sets one if there is no vault yet."""

    def __init__(self, app: App, message: str = ""):
        super().__init__(app.root)
        self.app = app
        self.creating = not app.path.exists()
        box = ttk.Frame(self)
        box.place(relx=0.5, rely=0.45, anchor="center", width=px(380))

        ttk.Label(box, text="Lockbox", style="Title.TLabel").pack(anchor="w")
        intro = (
            "Choose a master password. It cannot be recovered if you forget it."
            if self.creating
            else "Enter your master password to unlock."
        )
        ttk.Label(box, text=intro, style="Muted.TLabel", wraplength=px(380)).pack(anchor="w", pady=(2, 18))

        self.master_text = tk.StringVar()
        self.repeat_text = tk.StringVar()
        ttk.Label(box, text="Master password").pack(anchor="w")
        first = ttk.Entry(box, textvariable=self.master_text, show="•")
        first.pack(fill="x", pady=(4, 8))
        if self.creating:
            self.meter = StrengthMeter(box)
            self.meter.pack(fill="x", pady=(0, 8))
            self.master_text.trace_add("write", lambda *_: self.meter.show(self.master_text.get()))
            ttk.Label(box, text="Repeat it").pack(anchor="w")
            ttk.Entry(box, textvariable=self.repeat_text, show="•").pack(fill="x", pady=(4, 8))

        self.error = ttk.Label(box, text=message, style="Error.TLabel", wraplength=px(380))
        self.error.pack(anchor="w", pady=(0, 8))
        text = "Create vault" if self.creating else "Unlock"
        ttk.Button(box, text=text, style="Accent.TButton", command=self.submit).pack(fill="x")
        app.root.bind("<Return>", lambda _: self.submit())
        first.focus_set()

    def submit(self) -> None:
        master = self.master_text.get()
        try:
            if self.creating:
                if master != self.repeat_text.get():
                    raise VaultError("The passwords do not match.")
                if self.meter.result.bits < passwords.WEAK_BELOW_BITS:
                    raise VaultError("That master password is too easy to guess.")
                vault = Vault.create(self.app.path, master)
            else:
                vault = Vault.open(self.app.path, master)
        except (VaultError, OSError) as error:
            self.error["text"] = str(error)
            return
        self.app.show_vault(vault)


class VaultScreen(ttk.Frame):
    def __init__(self, app: App, vault: Vault):
        super().__init__(app.root, padding=px(18))
        self.app, self.vault = app, vault
        self.revealed = False
        self.code_label: ttk.Label | None = None
        self.code_source: totp.Totp | None = None

        top = ttk.Frame(self)
        top.pack(fill="x", pady=(0, 14))
        ttk.Label(top, text="Search").pack(side="left", padx=(0, 8))
        self.query = tk.StringVar()
        self.query.trace_add("write", lambda *_: self.refresh())
        ttk.Entry(top, textvariable=self.query, width=34).pack(side="left")
        ttk.Button(top, text="Lock", command=app.lock).pack(side="right")
        ttk.Button(top, text="Audit", command=lambda: AuditDialog(self)).pack(side="right", padx=8)
        ttk.Button(top, text="Add password", style="Accent.TButton",
                   command=lambda: EntryDialog(self, None)).pack(side="right")

        self.status = ttk.Label(self, style="Muted.TLabel")
        self.status.pack(side="bottom", anchor="w", pady=(10, 0))

        self.details = ttk.Frame(self, style="Panel.TFrame", padding=px(20), width=px(350))
        self.details.pack(side="right", fill="y", padx=(14, 0))
        self.details.pack_propagate(False)

        holder = ttk.Frame(self)
        holder.pack(side="left", fill="both", expand=True)
        self.table = ttk.Treeview(holder, columns=("title", "username"), show="headings",
                                  selectmode="browse")
        for column, text in (("title", "Title"), ("username", "Username")):
            self.table.heading(column, text=text, anchor="w")
            self.table.column(column, width=px(180), anchor="w")
        scroll = ttk.Scrollbar(holder, command=self.table.yview)
        self.table.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.table.pack(side="left", fill="both", expand=True)
        self.table.bind("<<TreeviewSelect>>", lambda _: self.show_details())
        self.refresh()
        self._update_code()

    def refresh(self, select: str | None = None) -> None:
        selected = select or next(iter(self.table.selection()), None)
        self.table.delete(*self.table.get_children())
        found = self.vault.search(self.query.get())
        for entry in found:
            self.table.insert("", "end", iid=entry.id, values=(entry.title, entry.username))
        if selected and self.table.exists(selected):
            self.table.selection_set(selected)
            self.table.see(selected)
        self.status["text"] = f"{len(found)} of {len(self.vault.entries)} entries"
        self.show_details()

    def selected(self) -> Entry | None:
        selection = self.table.selection()
        return self.vault.get(selection[0]) if selection else None

    def show_details(self, reveal: bool = False) -> None:
        for child in self.details.winfo_children():
            child.destroy()
        self.code_label = self.code_source = None
        self.revealed = reveal
        entry = self.selected()
        if entry is None:
            text = ("Select an entry to see it." if self.vault.entries
                    else "Add your first password to get started.")
            ttk.Label(self.details, text=text, style="PanelMuted.TLabel").pack(anchor="w")
            return

        # Packed first so long notes can never push the buttons out of view.
        bottom = ttk.Frame(self.details, style="Panel.TFrame")
        bottom.pack(side="bottom", fill="x", pady=(12, 0))
        ttk.Button(bottom, text="Copy password", style="Accent.TButton",
                   command=self.copy_password).pack(fill="x")
        if entry.totp:
            ttk.Button(bottom, text="Copy two-factor code",
                       command=self.copy_code).pack(fill="x", pady=(8, 0))
        row = ttk.Frame(bottom, style="Panel.TFrame")
        row.pack(fill="x", pady=(8, 0))
        buttons = (
            ("Hide" if reveal else "Show", lambda: self.show_details(not self.revealed)),
            ("Edit", lambda: EntryDialog(self, entry)),
            ("Delete", self.delete),
        )
        for index, (text, command) in enumerate(buttons):
            row.columnconfigure(index, weight=1, uniform="buttons")
            ttk.Button(row, text=text, command=command, width=6).grid(
                row=0, column=index, sticky="ew", padx=(0 if index == 0 else 8, 0))

        ttk.Label(self.details, text=entry.title, style="Heading.TLabel", wraplength=px(300)).pack(anchor="w")
        if entry.totp:
            self.code_source = totp.parse(entry.totp)
        rows = [
            ("Username", entry.username),
            ("Password", entry.password if reveal else "•" * 12),
            ("Two-factor code", self._code_text()),
            ("Strength", passwords.strength(entry.password).label),
            ("Website", entry.url),
            ("Password changed", f"{datetime.fromtimestamp(entry.password_changed):%d %b %Y}"),
            ("Notes", entry.notes),
        ]
        for name, value in rows:
            if value:
                ttk.Label(self.details, text=name, style="PanelMuted.TLabel").pack(anchor="w", pady=(12, 0))
                label = ttk.Label(self.details, text=value, style="Panel.TLabel", wraplength=px(300))
                label.pack(anchor="w")
                if name == "Two-factor code":
                    self.code_label = label

    def _code_text(self) -> str:
        if self.code_source is None:
            return ""
        code = self.code_source.code()
        half = len(code) // 2
        return f"{code[:half]} {code[half:]}   ({self.code_source.seconds_left()} s left)"

    def _update_code(self) -> None:
        if not self.winfo_exists():
            return
        if self.code_label:
            self.code_label["text"] = self._code_text()
        # Scheduled on the root window: a timer on a destroyed widget is an error.
        self.app.root.after(500, self._update_code)

    def copy_code(self) -> None:
        if self.code_source:
            self.app.copy_secret(self.code_source.code())
            self.status["text"] = "Two-factor code copied."

    def copy_password(self) -> None:
        entry = self.selected()
        if entry:
            self.app.copy_secret(entry.password)
            self.status["text"] = f"Copied. The clipboard clears in {CLEAR_CLIPBOARD_SECONDS} seconds."

    def delete(self) -> None:
        entry = self.selected()
        if not messagebox.askyesno("Delete entry", f"Permanently delete {entry.title}?",
                                   parent=self, default="no"):
            return
        # The vault may have auto-locked while the question was open.
        if not self.winfo_exists():
            return
        try:
            self.vault.delete(entry.id)
        except (VaultError, OSError) as error:
            messagebox.showerror("Not deleted", str(error), parent=self)
        self.refresh()


class Dialog(tk.Toplevel):
    """Child of the vault screen, so locking the vault closes it too."""

    def __init__(self, screen: VaultScreen, title: str):
        super().__init__(screen, bg=BG)
        self.screen = screen
        self.title(title)
        root = screen.winfo_toplevel()
        self.transient(root)
        self.geometry(f"+{root.winfo_rootx() + px(120)}+{root.winfo_rooty() + px(30)}")
        self.body = ttk.Frame(self, padding=px(22))
        self.body.pack(fill="both", expand=True)
        self.bind("<Escape>", lambda _: self.destroy())
        self.grab_set()


class EntryDialog(Dialog):
    def __init__(self, screen: VaultScreen, entry: Entry | None):
        super().__init__(screen, "Edit password" if entry else "Add password")
        self.entry = entry
        self.resizable(False, False)
        self.values = {}
        labels = {"title": "Title", "username": "Username", "password": "Password",
                  "totp": "Two-factor key (optional)", "url": "Website", "notes": "Notes"}
        for name, label in labels.items():
            ttk.Label(self.body, text=label).pack(anchor="w")
            value = self.values[name] = tk.StringVar(value=getattr(entry, name) if entry else "")
            if name == "password":
                self._build_password_field(value)
                continue
            field = ttk.Entry(self.body, textvariable=value, width=52,
                              show="•" if name == "totp" else "")
            field.pack(fill="x", pady=(4, 10))
            if name == "title":
                field.focus_set()

        self.error = ttk.Label(self.body, style="Error.TLabel", wraplength=px(380))
        self.error.pack(anchor="w")
        row = ttk.Frame(self.body)
        row.pack(fill="x", pady=(8, 0))
        ttk.Button(row, text="Save", style="Accent.TButton", command=self.save).pack(side="right")
        ttk.Button(row, text="Cancel", command=self.destroy).pack(side="right", padx=8)
        self.bind("<Return>", lambda _: self.save())

    def _build_password_field(self, value: tk.StringVar) -> None:
        row = ttk.Frame(self.body)
        row.pack(fill="x", pady=(4, 6))
        self.password_field = ttk.Entry(row, textvariable=value, show="•", font=("Consolas", 11))
        self.password_field.pack(side="left", fill="x", expand=True)
        self.reveal = ttk.Button(row, text="Show", width=6, command=self.toggle)
        self.reveal.pack(side="left", padx=(8, 0))
        ttk.Button(row, text="Generate", command=self.generate).pack(side="left", padx=(8, 0))
        self.meter = StrengthMeter(self.body)
        self.meter.pack(fill="x")
        self.meter.show(value.get())
        self.breach = ttk.Button(self.body, text=BREACH_BUTTON, command=self.check_breach)
        self.breach.pack(anchor="w", pady=(8, 12))
        value.trace_add("write", lambda *_: self._password_edited())

    def _password_edited(self) -> None:
        self.meter.show(self.values["password"].get())
        self.breach["text"] = BREACH_BUTTON  # an earlier result no longer applies

    def _set_visible(self, visible: bool) -> None:
        self.password_field["show"] = "" if visible else "•"
        self.reveal["text"] = "Hide" if visible else "Show"

    def toggle(self) -> None:
        self._set_visible(bool(self.password_field["show"]))

    def generate(self) -> None:
        self.values["password"].set(passwords.generate())
        self._set_visible(True)

    def check_breach(self) -> None:
        password = self.values["password"].get()
        if not password:
            return
        self.breach.configure(text="Checking...", state="disabled")
        answer = []

        def work():
            try:
                count = passwords.breach_count(password)
                answer.append(f"Found {count:,} times in breaches. Do not use it." if count
                              else "Not found in known breaches")
            except (OSError, ValueError):
                answer.append("Could not reach the breach service")

        def poll():
            # Tkinter is not thread-safe, so the worker never touches a widget.
            if not self.winfo_exists():
                return
            if not answer:
                self.screen.app.root.after(100, poll)
                return
            unchanged = password == self.values["password"].get()
            self.breach.configure(text=answer[0] if unchanged else BREACH_BUTTON, state="normal")

        threading.Thread(target=work, daemon=True).start()
        poll()

    def save(self) -> None:
        values = {name: value.get() for name, value in self.values.items()}
        values["title"] = values["title"].strip()
        if not values["title"] or not values["password"]:
            self.error["text"] = "Enter a title and a password."
            return
        values["totp"] = values["totp"].strip()
        try:
            if values["totp"]:
                totp.parse(values["totp"])
            if self.entry:
                saved = self.screen.vault.update(self.entry.id, **values)
            else:
                saved = self.screen.vault.add(Entry(**values))
        except (VaultError, ValueError, OSError) as error:
            self.error["text"] = str(error)
            return
        self.destroy()
        self.screen.refresh(select=saved.id)


class AuditDialog(Dialog):
    def __init__(self, screen: VaultScreen):
        super().__init__(screen, "Password audit")
        findings = passwords.audit(screen.vault.entries)
        text = f"{len(findings)} problem(s) found" if findings else "No weak, reused or old passwords."
        ttk.Label(self.body, text=text).pack(anchor="w", pady=(0, 10))
        if findings:
            table = ttk.Treeview(self.body, columns=("title", "problem"), show="headings", height=9)
            for column, label, width in (("title", "Entry", 160), ("problem", "Problem", 360)):
                table.heading(column, text=label, anchor="w")
                table.column(column, width=px(width), anchor="w")
            for finding in findings:
                table.insert("", "end", values=(finding.entry.title, finding.problem))
            table.pack(fill="both", expand=True)
        ttk.Button(self.body, text="Close", command=self.destroy).pack(anchor="e", pady=(14, 0))


class App:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.root = create_root()
        self.root.title("Lockbox")
        self.root.geometry(f"{px(940)}x{px(680)}")
        self.root.minsize(px(820), px(640))
        self.root.configure(bg=BG)
        apply_theme(self.root)
        self.screen: ttk.Frame | None = None
        self.copied: str | None = None
        self.clear_job: str | None = None
        self.last_activity = time.monotonic()
        for event in ("<KeyPress>", "<ButtonPress>", "<MouseWheel>"):
            self.root.bind_all(event, self._touch, add="+")
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self._show(UnlockScreen(self))
        self._watch_idle()

    def _show(self, screen: ttk.Frame) -> None:
        if self.screen:
            self.screen.destroy()
        self.screen = screen
        screen.pack(fill="both", expand=True)

    def show_vault(self, vault: Vault) -> None:
        self.root.unbind("<Return>")
        self._touch()
        self._show(VaultScreen(self, vault))

    def lock(self, message: str = "") -> None:
        self.clear_clipboard()
        self._show(UnlockScreen(self, message))

    def _touch(self, _event=None) -> None:
        self.last_activity = time.monotonic()

    def _watch_idle(self) -> None:
        idle = time.monotonic() - self.last_activity
        if isinstance(self.screen, VaultScreen) and idle > AUTO_LOCK_SECONDS:
            self.lock("Locked because it was not in use.")
        self.root.after(1000, self._watch_idle)

    def copy_secret(self, text: str) -> None:
        if self.clear_job:
            self.root.after_cancel(self.clear_job)
        self.root.clipboard_clear()
        self.root.clipboard_append(text)
        self.copied = text
        self.clear_job = self.root.after(CLEAR_CLIPBOARD_SECONDS * 1000, self.clear_clipboard)

    def clear_clipboard(self) -> None:
        """Clear the clipboard, unless the user has copied something else since."""
        if self.clear_job:
            self.root.after_cancel(self.clear_job)
            self.clear_job = None
        try:
            if self.copied is not None and self.root.clipboard_get() == self.copied:
                self.root.clipboard_clear()
                self.root.clipboard_append("")
                self.root.update_idletasks()
        except tk.TclError:
            pass  # the clipboard is empty or holds something that is not text
        self.copied = None

    def close(self) -> None:
        self.clear_clipboard()
        self.root.destroy()


def run(path: Path) -> None:
    App(path).root.mainloop()
