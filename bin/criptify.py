from __future__ import annotations
import os
import queue
import threading
from pathlib import Path
from typing import Iterable, List
import tkinter as tk
from tkinter import filedialog, messagebox
from tkinter import ttk

from crypto_core import Credential, generate_key, validate_credential
from file_safety import open_source, staged_output, shred_file
from operations import FileResult, encrypt_file, decrypt_file, process_file

BACKGROUND = "#091712"
PAPER = "#10231B"
INK = "#ECF7EC"
MUTED = "#A2C0AA"
LINE = "#355244"
ACCENT = "#76FFA2"
ACCENT_INK = "#0E2118"
FONT = "Segoe UI"
MONO = "Consolas"
WORDMARK = (
    ("01111", "11110", "11111", "11110", "11111", "11111", "11111", "10001"),
    ("11000", "11001", "00100", "11001", "00100", "00100", "11000", "10001"),
    ("11000", "11001", "00100", "11001", "00100", "00100", "11000", "01010"),
    ("11000", "11110", "00100", "11110", "00100", "00100", "11110", "00100"),
    ("11000", "11010", "00100", "11000", "00100", "00100", "11000", "00100"),
    ("11000", "11001", "00100", "11000", "00100", "00100", "11000", "00100"),
    ("01111", "11001", "11111", "11000", "00100", "11111", "11000", "00100"),
)


def style_window_caption(event):
    window = event.widget
    if os.name != "nt" or not isinstance(window, (tk.Tk, tk.Toplevel)):
        return

    from ctypes import Structure, byref, c_long, c_void_p, sizeof, windll
    from ctypes.wintypes import BOOL, DWORD, HWND, LPWSTR, UINT

    class HighContrast(Structure):
        _fields_ = [("size", UINT), ("flags", DWORD), ("scheme", LPWSTR)]

    contrast = HighContrast(sizeof(HighContrast))
    get_high_contrast = windll.user32.SystemParametersInfoW
    get_high_contrast.argtypes = (UINT, UINT, c_void_p, UINT)
    get_high_contrast.restype = BOOL
    if not get_high_contrast(0x0042, contrast.size, byref(contrast), 0) or contrast.flags & 1:
        return

    # Tk exposes the outer window with its native title bar once it is mapped.
    hwnd = int(window.wm_frame(), 0)
    set_attribute = windll.dwmapi.DwmSetWindowAttribute
    set_attribute.argtypes = (HWND, DWORD, c_void_p, DWORD)
    set_attribute.restype = c_long

    def set_color(attribute, color):
        red, green, blue = bytes.fromhex(color[1:])
        value = DWORD(red | green << 8 | blue << 16)
        return set_attribute(hwnd, attribute, byref(value), sizeof(value)) == 0

    dark_mode = BOOL(True)
    set_attribute(hwnd, 20, byref(dark_mode), sizeof(dark_mode))  # DWMWA_USE_IMMERSIVE_DARK_MODE
    if set_color(35, PAPER) and not set_color(36, INK):  # DWMWA_CAPTION_COLOR and DWMWA_TEXT_COLOR
        default = DWORD(0xFFFFFFFF)
        set_attribute(hwnd, 35, byref(default), sizeof(default))


def configure_styles(root):
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure(".", font=(FONT, 10), foreground=INK, background=BACKGROUND)
    for name, fill, hover, foreground in (
        ("Action.TButton", ACCENT, "#A6FEC1", ACCENT_INK),
        ("Secondary.TButton", PAPER, "#213C2C", INK),
    ):
        style.configure(name, background=fill, foreground=foreground,
                        bordercolor=ACCENT if name == "Action.TButton" else "#729B84",
                        lightcolor=fill, darkcolor=fill, focuscolor=foreground,
                        focusthickness=2, padding=(14, 9))
        style.map(name, background=[("pressed", hover), ("active", hover)])
        style.configure(f"Home.{name}", font=(MONO, 11, "bold"), padding=(16, 11))
    for name in ("TRadiobutton", "TCheckbutton"):
        style.configure(name, background=BACKGROUND, focuscolor=ACCENT, bordercolor=MUTED,
                        indicatorbackground=PAPER, indicatorforeground=ACCENT_INK)
        style.map(name, background=[("active", PAPER)],
                  indicatorbackground=[("selected", ACCENT), ("!selected", PAPER)])
    style.configure("TEntry", padding=(8, 6), fieldbackground=PAPER,
                    bordercolor="#729B84", lightcolor=PAPER, darkcolor=PAPER, insertcolor=INK,
                    selectbackground=ACCENT, selectforeground=ACCENT_INK)
    style.map("TEntry", bordercolor=[("focus", ACCENT)])
    style.configure("Batch.Horizontal.TProgressbar", background=ACCENT, troughcolor=PAPER,
                    bordercolor=LINE, lightcolor=ACCENT, darkcolor=ACCENT, thickness=10)
    style.configure("Results.Vertical.TScrollbar", background=LINE, troughcolor=PAPER,
                    bordercolor=LINE, lightcolor=LINE, darkcolor=LINE, arrowcolor=INK)
    style.map("Results.Vertical.TScrollbar", background=[("active", "#466E55")])


def make_button(parent, text, command, *, primary=False):
    style = "Action.TButton" if primary else "Secondary.TButton"
    button = ttk.Button(parent, text=text, command=command, style=style, cursor="hand2")

    def invoke(_event):
        button.invoke()
        return "break"

    button.bind("<Return>", invoke)
    return button


def label(parent, text, *, size=11, bold=False, color=INK, family=FONT, **options):
    font = (family, size, "bold") if bold else (family, size)
    return tk.Label(parent, text=text, bg=parent.cget("bg"), fg=color,
                    font=font, anchor="w", justify="left", **options)


def rule(parent, **pack_options):
    tk.Frame(parent, bg=LINE, height=1).pack(fill="x", **pack_options)


def draw_wordmark(parent):
    pixel = 5
    width = (len(WORDMARK[0]) * 6 - 1) * pixel
    mark = tk.Canvas(parent, width=width + 4, height=len(WORDMARK) * pixel + 4,
                     bg=BACKGROUND, highlightthickness=0, takefocus=False)
    for offset, color in ((3, "#28563D"), (0, INK)):
        for row, letters in enumerate(WORDMARK):
            for column, bit in enumerate("0".join(letters)):
                if bit == "1":
                    x = column * pixel + offset
                    y = row * pixel + offset
                    mark.create_rectangle(x, y, x + pixel, y + pixel, fill=color, width=0)
    mark.pack(anchor="w")


class KeyDialog(tk.Toplevel):
    def __init__(self, parent: "App", mode: str, files: Iterable[Path]):
        super().__init__(parent)
        self.parent, self.mode, self.files = parent, mode, list(files)
        self.configure(bg=BACKGROUND)
        self.title(f"{mode.title()} files")
        self.resizable(False, False)
        self.transient(parent)
        self.bind("<Map>", style_window_caption, add="+")
        self.key_file = None
        self.credential_mode = tk.StringVar(self, "key")
        self.show_var = tk.BooleanVar(self, False)
        self.delete_var = tk.BooleanVar(self, False)
        self.key_var = tk.StringVar(self)
        self.confirm_var = tk.StringVar(self)

        body = tk.Frame(self, bg=BACKGROUND)
        body.pack(fill="both", expand=True, padx=24, pady=16)
        tk.Frame(body, bg=ACCENT, width=38, height=3).pack(anchor="w", pady=(0, 9))
        count = len(self.files)
        label(body, f"{mode.title()} {count} {'file' if count == 1 else 'files'}",
              size=21, bold=True).pack(fill="x")
        if count == 1:
            label(body, self.files[0].name, color=MUTED, family=MONO, wraplength=420).pack(fill="x", pady=(2, 0))

        rule(body, pady=(12, 9))
        label(body, "Credential", size=12, bold=True).pack(fill="x")
        choice = tk.Frame(body, bg=BACKGROUND)
        choice.pack(fill="x", pady=(4, 8))
        for title, value in (("Key", "key"), ("Password", "password")):
            ttk.Radiobutton(choice, text=title, value=value, variable=self.credential_mode,
                            command=self._credential_changed).pack(side="left", padx=(0, 20))
        ttk.Checkbutton(choice, text="Show credential", variable=self.show_var,
                        command=self._update_mask).pack(side="right")

        self.credential_label = label(body, "", size=10, bold=True)
        self.credential_label.pack(fill="x", pady=(0, 4))
        self.entry = ttk.Entry(body, textvariable=self.key_var, width=46, show="*")
        self.entry.pack(fill="x")
        self.entry.bind("<Return>", lambda _event: self._run())

        self.options = tk.Frame(body, bg=BACKGROUND)
        self.options.pack(fill="x")
        self.confirm_frame = tk.Frame(self.options, bg=BACKGROUND)
        label(self.confirm_frame, "Confirm password", size=10, bold=True).pack(fill="x", pady=(0, 4))
        self.confirm_entry = ttk.Entry(self.confirm_frame, textvariable=self.confirm_var, show="*")
        self.confirm_entry.pack(fill="x")
        self.confirm_entry.bind("<Return>", lambda _event: self._run())
        self.credential_hint = label(body, "", size=10, color=MUTED, wraplength=420)
        self.credential_hint.pack(fill="x", pady=(6, 0))

        self.key_buttons = tk.Frame(self.options, bg=BACKGROUND)
        if mode == "encrypt":
            make_button(self.key_buttons, "Generate key", self._gen).pack(side="left", padx=(0, 8))
        make_button(self.key_buttons, "Load key…", self._load_key).pack(side="left", padx=(0, 8))
        if mode == "encrypt":
            make_button(self.key_buttons, "Save key…", self._save_key).pack(side="left")

        rule(body, pady=(12, 8))
        label(body, "Original files", size=12, bold=True).pack(fill="x")
        ttk.Checkbutton(body, text="Overwrite and remove originals after verification",
                        variable=self.delete_var).pack(anchor="w", pady=(4, 0))
        label(body, "Originals are kept by default. Overwriting can leave traces on SSDs and backups.",
              size=10, color=MUTED, wraplength=420).pack(fill="x", pady=(4, 0))

        row = tk.Frame(body, bg=BACKGROUND)
        row.pack(fill="x", pady=(12, 0))
        row.columnconfigure(0, weight=1)
        make_button(row, "Cancel", self.destroy).grid(row=0, column=1, padx=(0, 8))
        self.action_button = make_button(row, mode.title(), self._run, primary=True)
        self.action_button.grid(row=0, column=2)
        self.key_var.trace_add("write", self._edited)
        self.bind("<Escape>", lambda _event: self.destroy())
        self._credential_changed()
        self.grab_set()
        self.entry.focus_set()

    def _center(self):
        self.update_idletasks()
        # Fit all controls, including the action row and a changed credential mode.
        w, h = self.winfo_reqwidth(), self.winfo_reqheight()
        x = max(0, self.parent.winfo_rootx() + (self.parent.winfo_width() - w) // 2)
        y = max(0, self.parent.winfo_rooty() + (self.parent.winfo_height() - h) // 2)
        self.geometry(f"{w}x{h}+{x}+{y}")

    def _gen(self):
        self.key_var.set(generate_key().decode())

    def _edited(self, *_args):
        self.key_file = None

    def _update_mask(self):
        mask = "" if self.show_var.get() else "*"
        self.entry.configure(show=mask)
        self.confirm_entry.configure(show=mask)

    def _credential_changed(self):
        is_key = self.credential_mode.get() == "key"
        self.credential_label.configure(text="Fernet key" if is_key else "Password")
        self.key_buttons.pack_forget()
        self.confirm_frame.pack_forget()
        if is_key:
            self.key_buttons.pack(fill="x", pady=(8, 0))
            hint = "Store the key somewhere safe. You’ll need it to decrypt these files."
            if self.mode == "decrypt":
                hint = "Use the original key, including for files from earlier versions."
        elif self.mode == "encrypt":
            self.confirm_frame.pack(fill="x", pady=(8, 0))
            hint = "Use at least 12 characters. A long, unique passphrase is best."
        else:
            hint = "Enter the same password used to encrypt these files."
        self.credential_hint.configure(text=hint)
        self.key_var.set("")
        self.confirm_var.set("")
        self._center()

    def _load_key(self):
        name = filedialog.askopenfilename(parent=self, title="Load your saved key")
        if not name:
            return
        try:
            with open_source(Path(name)) as source:
                if source.snapshot.size > 128:
                    raise ValueError("This is not a supported key file.")
                key = source.file.read(129).strip()
                source.assert_unchanged()
            validate_credential(Credential("key", key))
            self.key_var.set(key.decode("ascii"))
            self.key_file = Path(name)
        except Exception as exc:
            messagebox.showerror("Cannot load key", str(exc), parent=self)

    def _save_key(self):
        try:
            key = self.key_var.get().strip().encode("ascii")
            validate_credential(Credential("key", key))
        except (ValueError, UnicodeError) as exc:
            messagebox.showerror("Invalid key", str(exc), parent=self)
            return
        name = filedialog.asksaveasfilename(
            parent=self, title="Save key in a safe location", defaultextension=".key",
            filetypes=[("Key file", "*.key")])
        if not name:
            return
        saved_output = None
        try:
            with staged_output(Path(name)) as staged:
                saved_output = staged
                data = key + b"\n"
                view = memoryview(data)
                while view:
                    count = staged.file.write(view)
                    if count is None or count <= 0 or count > len(view):
                        raise OSError("Could not write the complete key.")
                    view = view[count:]
                staged.file.flush()
                os.fsync(staged.file.fileno())
                staged.file.seek(0)
                if staged.file.read(128) != data:
                    raise OSError("Key verification failed.")
                staged.commit()
            self.key_file = Path(name)
            messagebox.showinfo("Key saved", "Keep this key separately and protect its access.\n"
                                "Anyone with the key can decrypt your files.", parent=self)
        except Exception as exc:
            if saved_output is not None and saved_output.committed:
                self.key_file = Path(name)
                messagebox.showerror(
                    "Key backup needs verification",
                    "The key file was created, but final synchronization or cleanup failed.\n"
                    "Keep the originals and make a verified backup before proceeding.\n" + str(exc),
                    parent=self)
            else:
                messagebox.showerror("Cannot save key", str(exc), parent=self)

    def _run(self):
        try:
            kind = self.credential_mode.get()
            value = self.key_var.get()
            if kind == "key":
                credential = Credential(kind, value.strip().encode("ascii"))
            else:
                if self.mode == "encrypt":
                    if len(value) < 12:
                        raise ValueError("Use a password of at least 12 characters, preferably a long passphrase.")
                    if value != self.confirm_var.get():
                        raise ValueError("The passwords do not match.")
                credential = Credential(kind, value.encode("utf-8"))
            validate_credential(credential)
            if self.key_file and any(p.absolute() == self.key_file.absolute() for p in self.files):
                raise ValueError("Your key file cannot be included in this operation.")
        except (ValueError, UnicodeError) as exc:
            messagebox.showerror("Invalid credential", str(exc), parent=self)
            return
        remove = self.delete_var.get()
        if remove and not messagebox.askyesno(
            "Remove originals", "After verifying each output, its original will be overwritten and removed.\n"
            "An overwrite failure can leave an original partially damaged.\n"
            "This cannot guarantee removal of SSD remnants, snapshots or backups.\n\n"
            "Continue with original removal?", parent=self, default="no"):
            return
        self.parent.start_operation(self.mode, self.files, credential, remove)
        self.key_var.set("")
        self.confirm_var.set("")
        self.destroy()

# ─── MAIN APP ──────────────────────────────────────────────────────────────────


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.busy = False
        self.events = queue.Queue(maxsize=128)
        self.title("Criptify")
        self.configure(bg=BACKGROUND)
        self.bind("<Map>", style_window_caption, add="+")
        configure_styles(self)

        icon_path = Path(__file__).resolve().parents[1] / "media" / "criptify-icon.png"
        if icon_path.is_file():
            self.icon = tk.PhotoImage(file=icon_path)
            self.iconphoto(True, self.icon)

        self.workspace = tk.Frame(self, bg=BACKGROUND)
        self.workspace.pack(fill="both", expand=True, padx=32, pady=28)
        self.home = tk.Frame(self.workspace, bg=BACKGROUND)
        self._build_home()
        self.home.pack(fill="both", expand=True)

        self.update_idletasks()
        width = max(760, self.winfo_reqwidth())
        height = max(470, self.winfo_reqheight())
        self.minsize(width, height)
        x = max(0, (self.winfo_screenwidth() - width) // 2)
        y = max(0, (self.winfo_screenheight() - height) // 2)
        self.geometry(f"{width}x{height}+{x}+{y}")
        self.protocol("WM_DELETE_WINDOW", self._close)
        self.encrypt_button.focus_set()

    def _build_home(self):
        footer = tk.Frame(self.home, bg=BACKGROUND)
        footer.pack(side="bottom", fill="x", pady=(14, 0))
        tk.Frame(footer, bg=ACCENT, width=6, height=6).pack(side="left", padx=(0, 9))
        label(footer, "Originals kept by default", size=10, color=INK).pack(side="left")
        label(footer, "Existing files are never replaced", size=10, color=MUTED).pack(side="right")
        rule(self.home, side="bottom", pady=(14, 0))

        controls = tk.Frame(self.home, bg=BACKGROUND)
        controls.pack(side="left", padx=(0, 28), pady=12)
        draw_wordmark(controls)
        label(controls, "Local file encryption", size=14, bold=True).pack(fill="x", pady=(14, 2))
        label(controls, "Use a key or password", size=11, color=MUTED).pack(fill="x", pady=(0, 27))
        self.encrypt_button = make_button(controls, "Encrypt files…", lambda: self._select_files("encrypt"),
                                          primary=True)
        self.encrypt_button.configure(style="Home.Action.TButton")
        self.encrypt_button.pack(fill="x", pady=(0, 9))
        decrypt_button = make_button(controls, "Decrypt files…", lambda: self._select_files("decrypt"))
        decrypt_button.configure(style="Home.Secondary.TButton")
        decrypt_button.pack(fill="x")

        preview = tk.Canvas(self.home, width=365, height=332, bg=PAPER, takefocus=False,
                            highlightthickness=0)
        preview.pack(side="right", fill="both", expand=True)
        self.preview_mode = "encrypt"
        preview.bind("<Configure>", lambda _event: self._draw_preview(preview, self.preview_mode))

        def show(mode):
            self.preview_mode = mode
            self._draw_preview(preview, mode)

        def follow_focus(_event):
            show("decrypt" if self.focus_get() is decrypt_button else "encrypt")

        for button, mode in ((self.encrypt_button, "encrypt"), (decrypt_button, "decrypt")):
            for event in ("<FocusIn>", "<Enter>"):
                button.bind(event, lambda _event, operation=mode: show(operation))
            button.bind("<Leave>", follow_focus)

    def _draw_preview(self, canvas, mode):
        canvas.delete("all")
        w, h = canvas.winfo_width(), canvas.winfo_height()
        if w < 320 or h < 275:
            return
        x, y = w // 2, h // 2 + 3
        canvas.create_rectangle(1, 1, w - 2, h - 2, outline=LINE, width=2)
        canvas.create_rectangle(11, 11, w - 12, h - 12, fill=BACKGROUND, outline=LINE)
        for row in range(15, h - 13, 5):
            canvas.create_line(12, row, w - 13, row, fill="#11291D")
        canvas.create_line(11, 33, w - 12, 33, fill=LINE)
        canvas.create_rectangle(22, 19, 27, 24, fill=ACCENT, width=0)
        canvas.create_text(35, 22, text=f"{mode.title()} preview", anchor="w", fill=MUTED,
                           font=(MONO, -13))

        decrypting = mode == "decrypt"
        for left, encrypted in ((x - 146, decrypting), (x + 38, not decrypting)):
            top = y - 70
            stroke = ACCENT if encrypted else MUTED
            canvas.create_polygon(left + 5, top + 5, left + 84, top + 5, left + 113, top + 34,
                                  left + 113, top + 145, left + 5, top + 145,
                                  fill="#163D29" if encrypted else PAPER, width=0)
            canvas.create_polygon(left, top, left + 79, top, left + 108, top + 29,
                                  left + 108, top + 140, left, top + 140,
                                  fill=BACKGROUND, outline=stroke, width=2)
            canvas.create_line(left + 79, top, left + 79, top + 29, left + 108, top + 29,
                               fill=stroke, width=2)
            if encrypted:
                for index, chunk in enumerate(("0F A9 1C", "C2 4E 77", "3B 08 D6")):
                    canvas.create_text(left + 14, top + 52 + index * 19, text=chunk, anchor="w",
                                       font=(MONO, -15), fill=ACCENT)
                canvas.create_rectangle(left + 14, top + 106, left + 67, top + 126, fill=ACCENT, width=0)
                canvas.create_text(left + 40, top + 116, text=".enc", font=(MONO, -14, "bold"), fill=ACCENT_INK)
            else:
                for index, length in enumerate((65, 53, 70, 38)):
                    line_y = top + 49 + index * 17
                    canvas.create_line(left + 15, line_y, left + 15 + length, line_y, fill=MUTED, width=2)
            canvas.create_text(left + 54, y + 97, text="Encrypted file" if encrypted else "Plain file",
                               font=(MONO, -14), fill=stroke)

        canvas.create_line(x - 24, y, x + 24, y, fill=ACCENT, width=2, arrow="last", arrowshape=(8, 10, 4))

    def _select_files(self, mode="encrypt"):
        if self.busy:
            return
        filetypes = [("All files", "*")]
        if mode == "decrypt":
            filetypes.insert(0, ("Encrypted files", ("*.enc", "*.ENC")))
        selected = filedialog.askopenfilenames(parent=self, title=f"Choose files to {mode}", filetypes=filetypes)
        paths = [Path(path) for path in selected]
        if not paths:
            return

        if mode == "decrypt" and any(p.suffix.lower() != ".enc" for p in paths):
            messagebox.showerror(
                "Choose encrypted files", "Select .enc files to decrypt.", parent=self
            )
            return
        KeyDialog(self, mode, paths)

    def encrypt_files(self, files: Iterable[Path], key: bytes):
        self.start_operation("encrypt", list(files), Credential("key", key))

    def decrypt_files(self, files: Iterable[Path], key: bytes):
        self.start_operation("decrypt", list(files), Credential("key", key))

    def start_operation(self, mode: str, files: List[Path], credential: Credential,
                        delete_original: bool = False):
        if self.busy:
            return
        self.busy = True
        self.home.pack_forget()
        self.progress = tk.Frame(self.workspace, bg=BACKGROUND, takefocus=True)
        self.progress.pack(fill="both", expand=True)
        self.progress.focus_set()
        label(self.progress, "Criptify", family=MONO, color=ACCENT).pack(fill="x", pady=(0, 8))
        heading = "Encrypting files" if mode == "encrypt" else "Decrypting files"
        label(self.progress, heading, size=22, bold=True).pack(fill="x", pady=(0, 18))
        panel = tk.Frame(self.progress, bg=PAPER, highlightbackground=LINE, highlightcolor=LINE,
                         highlightthickness=1)
        panel.pack(fill="x")
        self.progress_count = label(panel, f"0 of {len(files)} files processed", size=13, bold=True)
        self.progress_count.pack(fill="x", padx=18, pady=(16, 10))
        self.progress_bar = ttk.Progressbar(panel, maximum=len(files), style="Batch.Horizontal.TProgressbar")
        self.progress_bar.pack(fill="x", padx=18)
        self.progress_label = label(panel, "Preparing files…", color=MUTED, wraplength=550)
        self.progress_label.pack(fill="x", padx=18, pady=(10, 16))
        label(self.progress, "Each output is written and verified before it becomes available.",
              size=10, color=MUTED).pack(fill="x", pady=(14, 0))
        threading.Thread(target=self._work, args=(mode, files, credential, delete_original),
                         daemon=False).start()
        self.after(50, self._poll_events)

    def _work(self, mode, files, credential, delete_original):
        results = []
        try:
            for index, path in enumerate(files, 1):
                # Cosmetic progress only; source validation occurs inside process_file.
                def report(done, name=path.name, number=index):
                    try:
                        self.events.put_nowait(("progress", name, number, len(files), done))
                    except queue.Full:
                        pass
                result = process_file(mode, path, credential, delete_original, report)
                results.append(result)
                self.events.put(("file_done", index, len(files)))
        except Exception as exc:
            results.append(FileResult(Path("batch"), None, False, error=str(exc)))
        finally:
            self.events.put(("done", results))

    def _poll_events(self):
        while True:
            try:
                event = self.events.get_nowait()
            except queue.Empty:
                break
            if event[0] == "progress":
                _, name, index, count, done = event
                self.progress_label.configure(
                    text=f"File {index} of {count}: {name}\n{done / (1024 * 1024):.1f} MiB processed")
            elif event[0] == "file_done":
                _, index, count = event
                self.progress_bar.configure(value=index)
                self.progress_count.configure(text=f"{index} of {count} files processed")
            elif event[0] == "done":
                self.progress.destroy()
                self.busy = False
                self._show_results(event[1])
                return
        self.after(50, self._poll_events)

    def _close(self):
        if self.busy:
            messagebox.showinfo("Operation in progress", "Wait for writing and verification to finish before closing.",
                                parent=self)
            return
        self.destroy()

    def _show_results(self, results: List[FileResult]):
        pane = tk.Frame(self.workspace, bg=BACKGROUND)
        pane.pack(fill="both", expand=True)
        label(pane, "Criptify", family=MONO, color=ACCENT).pack(fill="x", pady=(0, 8))
        label(pane, "Operation results", size=22, bold=True).pack(fill="x", pady=(0, 4))
        failed = sum(not result.success for result in results)
        warnings = sum(bool(result.warning) for result in results)
        summary = f"{len(results) - failed} completed   /   {failed} failed   /   {warnings} warnings"
        label(pane, summary, color=MUTED, family=MONO).pack(fill="x", pady=(0, 16))

        def back():
            self.unbind("<Escape>")
            pane.destroy()
            self.home.pack(fill="both", expand=True)
            self.encrypt_button.focus_set()

        footer = tk.Frame(pane, bg=BACKGROUND)
        footer.pack(side="bottom", fill="x", pady=(14, 0))
        done_button = make_button(footer, "Back to start", back, primary=True)
        done_button.pack(side="right")

        panel = tk.Frame(pane, bg=PAPER, highlightbackground=LINE, highlightcolor=LINE, highlightthickness=1)
        panel.pack(fill="both", expand=True)
        scrollbar = ttk.Scrollbar(panel, orient="vertical", style="Results.Vertical.TScrollbar")
        scrollbar.pack(side="right", fill="y")
        box = tk.Text(panel, height=7, width=1, wrap="word", bg=PAPER, fg=INK,
                      font=(FONT, 11), padx=14, pady=12, bd=0, exportselection=False,
                      highlightthickness=2, highlightbackground=PAPER, highlightcolor=ACCENT,
                      yscrollcommand=scrollbar.set, takefocus=True)
        box.pack(side="left", fill="both", expand=True)

        def move_focus(target):
            target.focus_set()
            return "break"

        box.bind("<Tab>", lambda _event: move_focus(box.tk_focusNext()))
        box.bind("<Shift-Tab>", lambda _event: move_focus(box.tk_focusPrev()))
        scrollbar.configure(command=box.yview)
        box.tag_configure("file", font=(MONO, 11, "bold"), spacing1=6)
        box.tag_configure("detail", foreground=MUTED, spacing3=8)
        box.tag_configure("failed", foreground="#FF9D9F", font=(FONT, 10, "bold"))
        box.tag_configure("warning", foreground="#FFCD87", font=(FONT, 10, "bold"))
        for result in results:
            if result.success:
                box.insert("end", f"{result.source.name} → {result.output.name}\n", "file")
                if result.warning:
                    box.insert("end", "Warning  ", "warning")
                    box.insert("end", f"{result.warning}\n", "detail")
                else:
                    status = "Original overwritten and removed" if result.source_deleted else "Original kept"
                    box.insert("end", f"{status}\n", "detail")
            else:
                box.insert("end", f"{result.source.name}\n", "file")
                box.insert("end", "Failed  ", "failed")
                box.insert("end", f"{result.error}\n", "detail")
        box.configure(state="disabled")
        self.bind("<Escape>", lambda _event: back())
        done_button.focus_set()

if __name__ == "__main__":
    App().mainloop()
