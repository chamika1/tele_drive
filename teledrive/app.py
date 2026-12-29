"""Windows desktop UI. Telegram I/O is serialized on a background event loop."""
from __future__ import annotations
import asyncio
import queue
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
from datetime import datetime
from pathlib import Path

from .backend import open_account
from .config import load_config, save_config, InstanceLock, LocalCheckpoint
from .crypto import VaultError
from .source_files import is_provider_unavailable, RECOVERY
from .vault import ROOT, Vault

BG = "#f2f5f9"
NAV = "#132a40"
INK = "#14283c"
MUTED = "#61758b"
BLUE = "#147da8"


def size_text(size):
    for suffix in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or suffix == "TB":
            return f"{size:,.0f} {suffix}" if suffix == "B" else f"{size:,.1f} {suffix}"
        size /= 1024


def friendly_error(exc):
    if is_provider_unavailable(exc):
        return RECOVERY
    if isinstance(exc, VaultError):
        return str(exc)
    if type(exc).__name__ == "FloodWaitError":
        return f"Telegram rate limit. Wait {getattr(exc, 'seconds', '?')} seconds before retrying."
    if isinstance(exc, (OSError, TimeoutError)):
        return "Network or local disk operation failed. Check the connection, destination and free space."
    return f"Operation failed ({type(exc).__name__}). Check your connection or reconnect with setup."


class Worker:
    def __init__(self, events):
        self.events = events
        self.loop = asyncio.new_event_loop()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        self.client = self.vault = None

    def _run(self):
        asyncio.set_event_loop(self.loop)
        self.loop.run_forever()
        self.loop.close()

    def submit(self, coroutine, callback=None):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        def finished(f):
            try:
                self.events.put(("done", f.result(), callback))
            except BaseException as exc:
                self.events.put(("error", exc, None))
        future.add_done_callback(finished)

    async def connect(self, config, secret):
        client, backend = await open_account(config)
        try:
            vault = await Vault.open(backend, secret, LocalCheckpoint(config["user_id"], config["channel_id"]))
            # When Telegram migrates the session, persist the new protected session.
            save_config(config | {"session": client.session.save()})
        except BaseException:
            await client.disconnect()
            raise
        self.client, self.vault = client, vault
        return vault

    async def disconnect(self):
        if self.client is not None:
            await self.client.disconnect()

    def stop(self):
        self.loop.call_soon_threadsafe(self.loop.stop)
        self.thread.join(timeout=2)

    def progress(self, done, total, label):
        self.events.put(("progress", (done, total, label), None))


class App:
    def __init__(self, root, config, secret):
        self.root = root
        self.events = queue.Queue()
        self.worker = Worker(self.events)
        self.vault = None
        self.parent = ROOT
        self.trash_mode = False
        self.busy = False
        self.closing = False
        self.actions = []
        self.root.title("TeleDrive — Personal Cloud")
        self.root.geometry("1040x650")
        self.root.minsize(800, 480)
        root.configure(bg=BG)
        self.style()
        self.build()
        self.root.protocol("WM_DELETE_WINDOW", self.close)
        self.root.after(80, self.poll)
        self.run(self.worker.connect(config, secret), "Unlocking vault…", self.connected)

    def style(self):
        style = ttk.Style()
        style.theme_use("clam")
        style.configure("TFrame", background=BG)
        style.configure("TLabel", background=BG, foreground=INK, font=("Segoe UI", 10))
        style.configure("TButton", font=("Segoe UI", 10), padding=(12, 7))
        style.configure("Accent.TButton", background=BLUE, foreground="white", borderwidth=0)
        style.map("Accent.TButton", background=[("active", "#106a90"), ("disabled", "#8aabbe")])
        style.configure("Treeview", background="white", fieldbackground="white", foreground=INK,
                        rowheight=34, borderwidth=0, font=("Segoe UI", 10))
        style.configure("Treeview.Heading", background="#e7edf4", foreground=INK, relief="flat",
                        padding=8, font=("Segoe UI Semibold", 10))
        style.map("Treeview", background=[("selected", "#cce8f6")], foreground=[("selected", INK)])
        style.configure("Horizontal.TProgressbar", troughcolor="#dbe4ee", background=BLUE)

    def build(self):
        side = tk.Frame(self.root, bg=NAV, width=210)
        side.pack(side="left", fill="y")
        side.pack_propagate(False)
        tk.Label(side, text="TeleDrive", fg="white", bg=NAV,
                 font=("Segoe UI Semibold", 22)).pack(anchor="w", padx=22, pady=(28, 0))
        tk.Label(side, text="Personal cloud storage", bg=NAV, fg="#a3bbce",
                 font=("Segoe UI", 10)).pack(anchor="w", padx=22, pady=(0, 30))
        for label, action in [("My drive", self.home), ("Trash", self.show_trash)]:
            button = tk.Button(side, text=label, command=action, bg=NAV, fg="white",
                               activebackground="#28445a", activeforeground="white", relief="flat",
                               anchor="w", padx=22, pady=12, font=("Segoe UI", 12))
            button.pack(fill="x")
            self.actions.append(button)
        tk.Label(side, text="AES-256-GCM\nClient-side encryption", bg=NAV, fg="#a3bbce",
                 justify="left", font=("Segoe UI", 10)).pack(side="bottom", anchor="w", padx=22, pady=24)
        content = ttk.Frame(self.root, padding=22)
        content.pack(fill="both", expand=True)
        top = ttk.Frame(content)
        top.pack(fill="x", pady=(0, 16))
        self.heading = tk.StringVar(value="My drive")
        ttk.Label(top, textvariable=self.heading, font=("Segoe UI Semibold", 23)).pack(side="left")
        self.usage = tk.StringVar(value="Not connected")
        ttk.Label(top, textvariable=self.usage, foreground=MUTED).pack(side="right")
        self.path_var = tk.StringVar(value="/")
        ttk.Label(content, textvariable=self.path_var, foreground=MUTED).pack(anchor="w", pady=(0, 10))

        toolbar = ttk.Frame(content)
        toolbar.pack(fill="x", pady=(0, 10))
        self.button(toolbar, "Upload", self.upload, accent=True)
        self.button(toolbar, "New folder", self.mkdir)
        self.button(toolbar, "Download", self.download)
        self.button(toolbar, "Refresh", self.refresh)
        self.search = tk.StringVar()
        search_box = ttk.Entry(toolbar, textvariable=self.search, width=19)
        search_box.pack(side="right", padx=(8, 0))
        ttk.Label(toolbar, text="Filter").pack(side="right")
        self.search.trace_add("write", lambda *_: self.render() if not self.busy else None)

        table_frame = ttk.Frame(content)
        table_frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(table_frame, columns=("name", "type", "size", "modified"),
                                 show="headings", selectmode="browse")
        for column, label, width in [("name", "Name", 290), ("type", "Type", 95),
                                      ("size", "Size", 90), ("modified", "Modified", 150)]:
            self.tree.heading(column, text=label)
            self.tree.column(column, width=width, minwidth=65, stretch=column == "name")
        self.tree.pack(side="left", fill="both", expand=True)
        scroll = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.bind("<Double-1>", self.open_selected)
        lower = ttk.Frame(content)
        lower.pack(fill="x", pady=12)
        self.button(lower, "Up", self.up)
        self.button(lower, "Rename", self.rename)
        self.button(lower, "Move", self.move)
        self.button(lower, "Move to trash", self.trash)
        self.button(lower, "Restore", self.restore)

        self.progress_bar = ttk.Progressbar(content, maximum=100)
        self.progress_bar.pack(fill="x")
        self.status = tk.StringVar(value="Connecting…")
        ttk.Label(content, textvariable=self.status, foreground=MUTED, wraplength=760).pack(anchor="w", pady=(6, 0))

    def button(self, parent, label, command, accent=False):
        button = ttk.Button(parent, text=label, command=command,
                            style="Accent.TButton" if accent else "TButton")
        button.pack(side="left", padx=(0, 5))
        self.actions.append(button)

    def set_busy(self, busy):
        self.busy = busy
        for action in self.actions:
            action.configure(state="disabled" if busy or self.vault is None else "normal")
        self.root.configure(cursor="watch" if busy else "")

    def run(self, coroutine, label, callback=None):
        self.set_busy(True)
        self.progress_bar["value"] = 0
        self.status.set(label)
        self.worker.submit(coroutine, callback)

    def poll(self):
        try:
            while True:
                kind, payload, callback = self.events.get_nowait()
                if kind == "progress":
                    done, total, label = payload
                    percent = min(100, 100 * done / total) if total else 0
                    self.progress_bar["value"] = percent
                    self.status.set(f"{label} · {size_text(done)} / {size_text(total)}")
                elif kind == "done":
                    self.set_busy(False)
                    self.progress_bar["value"] = 100
                    self.status.set("Ready — encrypted cloud storage")
                    if callback:
                        callback(payload)
                    elif self.vault:
                        self.render()
                elif kind == "error":
                    self.set_busy(False)
                    self.progress_bar["value"] = 0
                    detail = friendly_error(payload)
                    if self.vault is not None and self.vault.stale:
                        detail += " Refresh before making more changes."
                    self.status.set(detail)
                    if self.vault is not None:
                        self.render()
                    if self.closing:
                        self.finish_close()
                        return
                    messagebox.showerror("TeleDrive", detail, parent=self.root)
                    if self.vault is None:
                        self.close()
        except queue.Empty:
            pass
        if not self.closing or self.busy:
            self.root.after(80, self.poll)

    def connected(self, vault):
        self.vault = vault
        self.set_busy(False)
        self.render()

    def render(self):
        if self.vault is None:
            return
        v = self.vault
        selected = self.tree.selection()
        if not self.trash_mode:
            try:
                v.folder(self.parent)
            except VaultError:
                self.parent = ROOT
        self.heading.set("Trash" if self.trash_mode else "My drive")
        self.path_var.set("Restorable items (cloud data retained)" if self.trash_mode else v.path(self.parent))
        files = [n for i, n in v.index["nodes"].items() if n["kind"] == "file" and v.visible(i)]
        self.usage.set(f"{len(files)} files · {size_text(sum(n['size'] for n in files))}")
        self.tree.delete(*self.tree.get_children())
        items = v.trash_items() if self.trash_mode else v.children(self.parent)
        query = self.search.get().strip().casefold()
        for ident, node in items:
            if query not in node["name"].casefold():
                continue
            name = node["name"] if not self.trash_mode else v.path(ident)
            modified = datetime.fromtimestamp(node["modified"]).strftime("%Y-%m-%d %H:%M")
            self.tree.insert("", "end", iid=ident, values=(name, node["kind"].title(),
                             size_text(node["size"]) if node["kind"] == "file" else "—", modified))
        if selected and self.tree.exists(selected[0]):
            self.tree.selection_set(selected[0])

    def ready(self):
        return self.vault is not None and not self.busy and not self.closing

    def selected(self):
        if not self.ready():
            return None
        selection = self.tree.selection()
        if not selection:
            messagebox.showinfo("TeleDrive", "Select an item first.", parent=self.root)
            return None
        return selection[0]

    def home(self):
        if self.ready():
            self.parent, self.trash_mode = ROOT, False
            self.search.set("")
            self.render()

    def show_trash(self):
        if self.ready():
            self.trash_mode = True
            self.search.set("")
            self.render()

    def up(self):
        if self.ready() and not self.trash_mode and self.parent != ROOT:
            self.parent = self.vault.item(self.parent)["parent"]
            self.search.set("")
            self.render()

    def open_selected(self, _):
        if not self.ready() or self.trash_mode or not self.tree.selection():
            return
        ident = self.tree.selection()[0]
        if self.vault.item(ident)["kind"] == "folder":
            self.parent = ident
            self.search.set("")
            self.render()
        else:
            self.download()

    def refresh(self):
        if self.ready():
            self.run(self.vault.refresh(), "Fetching cloud index…")

    def upload(self):
        if not self.ready() or self.trash_mode:
            return
        paths = filedialog.askopenfilenames(parent=self.root, title="Choose files to upload")
        if not paths:
            return
        parent = self.parent
        async def upload_all():
            for i, path in enumerate(paths):
                def progress(done, total, label):
                    self.worker.progress(done, total, f"{i + 1}/{len(paths)} · {label}")
                await self.vault.upload(parent, Path(path), progress)
        self.run(upload_all(), "Uploading files…")

    def download(self):
        ident = self.selected()
        if not ident:
            return
        node = self.vault.item(ident)
        if node["kind"] != "file":
            messagebox.showinfo("TeleDrive", "Open a folder to select a file.", parent=self.root)
            return
        dest = filedialog.asksaveasfilename(parent=self.root, initialfile=node["name"],
                                            title="Save a new local copy")
        if dest:
            self.run(self.vault.download(ident, Path(dest), self.worker.progress), "Downloading…")

    def mkdir(self):
        if self.ready() and not self.trash_mode:
            name = simpledialog.askstring("New folder", "Folder name:", parent=self.root)
            if name:
                self.run(self.vault.mkdir(self.parent, name), "Creating folder…")

    def rename(self):
        if self.trash_mode:
            return
        ident = self.selected()
        if ident:
            name = simpledialog.askstring("Rename", "New name:", initialvalue=self.vault.item(ident)["name"],
                                          parent=self.root)
            if name:
                self.run(self.vault.rename(ident, name), "Renaming…")

    def move(self):
        if self.trash_mode:
            return
        ident = self.selected()
        if not ident:
            return
        folders = {"/": ROOT}
        for i, n in self.vault.index["nodes"].items():
            if n["kind"] == "folder" and self.vault.visible(i):
                folders[self.vault.path(i)] = i
        dialog = tk.Toplevel(self.root)
        dialog.title("Move item")
        dialog.transient(self.root)
        dialog.grab_set()
        frame = ttk.Frame(dialog, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text="Destination folder").pack(anchor="w")
        select = ttk.Combobox(frame, values=sorted(folders), state="readonly", width=45)
        select.set("/")
        select.pack(fill="x", pady=8)
        def confirm():
            dest = folders[select.get()]
            dialog.destroy()
            self.run(self.vault.move(ident, dest), "Moving item…")
        ttk.Button(frame, text="Move", command=confirm).pack(anchor="e")

    def trash(self):
        if self.trash_mode:
            return
        ident = self.selected()
        if ident and messagebox.askyesno("Move to trash", "Hide this item and its contents? You can restore it.",
                                          parent=self.root):
            self.run(self.vault.trash(ident), "Moving to trash…")

    def restore(self):
        if not self.trash_mode:
            return
        ident = self.selected()
        if ident:
            self.run(self.vault.restore(ident), "Restoring…")

    def close(self):
        if self.busy:
            messagebox.showinfo("TeleDrive", "Please wait for the current operation to finish.", parent=self.root)
            return
        self.closing = True
        self.run(self.worker.disconnect(), "Disconnecting…", lambda _: self.finish_close())

    def finish_close(self):
        self.worker.stop()
        self.root.destroy()


def main():
    root = tk.Tk()
    root.withdraw()
    try:
        with InstanceLock():
            config = load_config()
            secret = simpledialog.askstring("Unlock TeleDrive", "Vault passphrase:", show="*", parent=root)
            if not secret:
                root.destroy()
                return
            root.deiconify()
            app = App(root, config, secret)
            del secret
            root.mainloop()
    except Exception as exc:
        messagebox.showerror("TeleDrive", friendly_error(exc), parent=root)
        root.destroy()
