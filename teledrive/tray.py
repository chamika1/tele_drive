"""Visible per-user background controller; unlock interactively after login."""
from __future__ import annotations

import asyncio
import os
import queue
import subprocess
import sys
import threading
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

from .config import InstanceLock
from .crypto import VaultError
from .mount import MountLost, run_mount, validate_drive
from .tray_native import TrayIcon
from .mount_status import TransferMeter


STARTUP_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_NAME = "TeleDrive"
PROJECT = Path(__file__).resolve().parent.parent


def startup_command():
    pythonw = Path(sys.executable).absolute()
    if pythonw.name.lower() != "pythonw.exe":
        pythonw = pythonw.with_name("pythonw.exe")
    launcher = PROJECT / "tray_launcher.pyw"
    if not pythonw.is_file() or not launcher.is_file():
        raise VaultError("Run TeleDrive using tray.bat from the installed project.")
    command = subprocess.list2cmdline([str(pythonw), str(launcher)])
    if len(command) > 260:
        raise VaultError("The startup command is too long. Move TeleDrive to a shorter installation path.")
    return command


def startup_enabled():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, STARTUP_KEY) as key:
            value, kind = winreg.QueryValueEx(key, STARTUP_NAME)
        return kind == winreg.REG_SZ and value == startup_command()
    except FileNotFoundError:
        return False


def set_startup(enabled):
    import winreg
    command = startup_command()
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, STARTUP_KEY, 0,
                           winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE) as key:
        try:
            value, kind = winreg.QueryValueEx(key, STARTUP_NAME)
        except FileNotFoundError:
            value, kind = None, None
        if value is not None and (value != command or kind != winreg.REG_SZ):
            raise VaultError("Another TeleDrive startup entry exists. Review Windows Startup Apps first.")
        if enabled:
            winreg.SetValueEx(key, STARTUP_NAME, 0, winreg.REG_SZ, command)
        elif value is not None:
            winreg.DeleteValue(key, STARTUP_NAME)


async def supervise(drive, writable, secret, stop, emit, retry=True, runner=run_mount):
    """Retry only a lost mount or transient connection failures, never a vault error."""
    for attempt in range(4 if retry else 1):
        if stop.is_set():
            return
        try:
            await runner(drive, writable, secret, stop=stop, emit=emit, background=True)
            return
        except (MountLost, ConnectionError, TimeoutError):
            if stop.is_set():
                return
            if not retry or attempt == 3:
                raise
            delay = 5 * 2**attempt
            emit("state", f"Connection lost. Retrying in {delay}s ({attempt + 1}/3)…")
            for _ in range(delay * 2):
                if stop.is_set():
                    return
                await asyncio.sleep(0.5)


class Controller:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.stop = self.worker = None
        self.mounted = self.quitting = False
        self.active_drive = None
        self.commits = 0
        self.meter = TransferMeter()
        root.title("TeleDrive • Cloud drive")
        root.geometry("490x495")
        root.minsize(470, 485)
        root.protocol("WM_DELETE_WINDOW", self.hide)
        panel = ttk.Frame(root, padding=20)
        panel.pack(fill="both", expand=True)
        ttk.Label(panel, text="TeleDrive", font=("Segoe UI", 23, "bold")).pack(anchor="w")
        self.status = tk.StringVar(value="Locked • not connected")
        ttk.Label(panel, textvariable=self.status, font=("Segoe UI", 11, "bold"),
                  wraplength=420).pack(anchor="w", pady=(8, 12))
        fields = ttk.Frame(panel)
        fields.pack(fill="x")
        ttk.Label(fields, text="Drive").pack(side="left")
        self.drive = tk.StringVar(value="T:")
        self.drive_select = ttk.Combobox(fields, width=5, state="readonly",
                                         values=[f"{x}:" for x in "DEFGHIJKLMNOPQRSTUVWXYZ"],
                                         textvariable=self.drive)
        self.drive_select.pack(side="left", padx=(8, 12))
        self.write = tk.BooleanVar(value=False)
        self.write_check = ttk.Checkbutton(fields, text="Allow file changes", variable=self.write)
        self.write_check.pack(side="left")
        self.retry = tk.BooleanVar(value=True)
        self.retry_check = ttk.Checkbutton(panel, text="Reconnect automatically while unlocked", variable=self.retry)
        self.retry_check.pack(anchor="w", pady=(7, 0))
        self.autostart = tk.BooleanVar(value=False)
        try:
            self.autostart.set(startup_enabled())
        except (OSError, VaultError):
            pass
        ttk.Checkbutton(panel, text="Start with Windows (ask to unlock)",
                        variable=self.autostart, command=self.toggle_startup).pack(anchor="w", pady=(4, 8))
        ttk.Separator(panel).pack(fill="x", pady=5)
        self.activity = tk.StringVar(value="No cloud changes this session.")
        ttk.Label(panel, textvariable=self.activity, wraplength=415).pack(anchor="w", pady=(4, 5))
        self.queue_status = tk.StringVar(value="Queue not connected.")
        ttk.Label(panel, textvariable=self.queue_status, wraplength=415).pack(anchor="w", pady=(0, 5))
        self.progress = ttk.Progressbar(panel, maximum=100)
        self.progress.pack(fill="x")
        self.note = tk.StringVar(value="Unlock to mount. Passphrase is never saved.")
        ttk.Label(panel, textvariable=self.note, wraplength=415, foreground="#59636d").pack(anchor="w", pady=7)
        controls = ttk.Frame(panel)
        controls.pack(fill="x", pady=5)
        self.connect = ttk.Button(controls, text="Unlock & connect", command=self.unlock)
        self.connect.pack(side="left", padx=(0, 5))
        self.disconnect = ttk.Button(controls, text="Disconnect", command=self.request_stop, state="disabled")
        self.disconnect.pack(side="left", padx=(0, 5))
        self.open = ttk.Button(controls, text="Open drive", command=self.open_drive, state="disabled")
        self.open.pack(side="left")
        last = ttk.Frame(panel)
        last.pack(fill="x", pady=(5, 0))
        ttk.Button(last, text="Minimize to tray", command=self.hide).pack(side="left")
        ttk.Button(last, text="Quit TeleDrive", command=self.quit).pack(side="right")
        self.tray = TrayIcon(lambda: self.events.put(("show", None)))
        root.after(100, self.poll)

    def toggle_startup(self):
        preferred = self.autostart.get()
        try:
            set_startup(preferred)
        except (OSError, VaultError) as exc:
            self.autostart.set(not preferred)
            messagebox.showerror("TeleDrive", str(exc) if isinstance(exc, VaultError) else
                                 "Could not change your per-user Windows startup setting.", parent=self.root)

    def unlock(self):
        if self.worker is not None:
            return
        try:
            drive = validate_drive(self.drive.get())
        except VaultError as exc:
            messagebox.showerror("TeleDrive", str(exc), parent=self.root)
            return
        writable = self.write.get()
        if writable and not messagebox.askyesno(
                "Writable mode", "Writable mode caches both reads and writes as plaintext on your disk. "
                "Keep device encryption enabled and verify uploads before deleting originals. Continue?",
                parent=self.root):
            return
        secret = simpledialog.askstring("Unlock TeleDrive", "Vault passphrase:", show="*", parent=self.root)
        if not secret:
            return
        self.stop = threading.Event()
        self.active_drive = drive
        self.commits = 0
        self.progress["value"] = 0
        self.status.set("Unlocking vault…")
        self.activity.set("Waiting for connection.")
        self.queue_status.set("Waiting for queue status…" if writable else "Read-only • disk cache disabled.")
        self.meter = TransferMeter()
        self.note.set("Keep this app running. You may minimize it to the tray.")
        self.connect.configure(state="disabled")
        self.disconnect.configure(state="normal")
        self.drive_select.configure(state="disabled")
        self.write_check.configure(state="disabled")
        self.retry_check.configure(state="disabled")
        self.worker = threading.Thread(target=self.run, args=(drive, writable, secret, self.retry.get()), daemon=False)
        self.worker.start()

    def run(self, drive, writable, secret, retry):
        try:
            with InstanceLock():
                asyncio.run(supervise(drive, writable, secret, self.stop,
                                      lambda kind, value: self.events.put((kind, value)), retry))
        except Exception as exc:
            text = str(exc) if isinstance(exc, VaultError) else f"Connection failed ({type(exc).__name__})."
            self.events.put(("error", text))
        finally:
            self.events.put(("done", None))

    def show(self):
        self.root.deiconify()
        self.root.lift()
        self.root.focus_force()

    def hide(self):
        if self.tray.available:
            self.root.withdraw()
        else:
            self.root.iconify()

    def open_drive(self):
        if self.mounted and self.active_drive:
            try:
                os.startfile(self.active_drive + "\\")
            except OSError:
                messagebox.showerror("TeleDrive", "Drive is not available yet.", parent=self.root)

    def request_stop(self):
        if self.worker is None or self.stop.is_set():
            return
        if not messagebox.askyesno("Disconnect TeleDrive",
                "Close files in the drive and confirm all uploads have reached the vault. "
                "Unfinished writes may remain in the local cache. Disconnect now?", parent=self.root):
            return
        self.stop.set()
        self.status.set("Disconnecting…")
        self.disconnect.configure(state="disabled")
        self.open.configure(state="disabled")

    def quit(self):
        if self.worker is not None:
            self.request_stop()
            if not self.stop.is_set():
                return
            self.quitting = True
            return
        self.tray.close()
        self.root.destroy()

    def poll(self):
        try:
            while True:
                kind, value = self.events.get_nowait()
                if kind == "show":
                    self.show()
                elif kind == "state":
                    if not self.stop or not self.stop.is_set():
                        self.mounted = False
                        self.open.configure(state="disabled")
                        self.status.set(value)
                        self.queue_status.set("Queue not connected.")
                elif kind == "mounted":
                    if not self.stop.is_set():
                        self.mounted = True
                        self.status.set(f"Connected • {value}")
                        self.queue_status.set("Waiting for queue status…" if self.write.get() else "Read-only • disk cache disabled.")
                        self.open.configure(state="normal")
                elif kind == "connection" and self.mounted and not self.stop.is_set():
                    self.status.set(f"Connected • {self.active_drive}" if value else "Telegram transport reconnecting…")
                elif kind == "queue":
                    self.queue_status.set(value.describe() if value else "Queue status unavailable • verify cloud files.")
                elif kind == "progress":
                    percent, label = self.meter.update(*value)
                    self.progress["value"] = percent
                    self.activity.set(label)
                elif kind == "commit":
                    self.commits += 1
                    self.progress["value"] = 100
                    self.activity.set(f"Synced change • {self.commits} encrypted cloud commits (verify files)")
                elif kind == "write_error":
                    self.activity.set("Cloud change failed • rclone may retry cached uploads. Retain originals.")
                elif kind == "note":
                    self.note.set(value)
                elif kind == "error":
                    self.note.set(value)
                    self.show()
                elif kind == "done":
                    self.mounted = False
                    self.worker = None
                    self.stop = None
                    self.status.set("Locked • disconnected")
                    self.queue_status.set("Queue disconnected • verify any pending files after reconnect.")
                    self.open.configure(state="disabled")
                    self.connect.configure(state="normal")
                    self.disconnect.configure(state="disabled")
                    self.drive_select.configure(state="readonly")
                    self.write_check.configure(state="normal")
                    self.retry_check.configure(state="normal")
                    if self.quitting:
                        self.quit()
                        return
        except queue.Empty:
            pass
        self.root.after(100, self.poll)


def main():
    root = tk.Tk()
    if os.name != "nt":
        messagebox.showerror("TeleDrive", "The tray controller requires Windows.")
        root.destroy()
        return
    try:
        with InstanceLock(tray=True):
            Controller(root)
            root.mainloop()
    except VaultError as exc:
        messagebox.showinfo("TeleDrive", str(exc), parent=root)
        root.destroy()


if __name__ == "__main__":
    main()
