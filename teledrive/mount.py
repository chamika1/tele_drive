"""Experimental Explorer mount; shared console and visible tray controller."""
import asyncio
import ctypes
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
from pathlib import Path

from .backend import open_account
from .config import load_config, InstanceLock, LocalCheckpoint, data_dir
from .crypto import VaultError
from .vault import Vault
from .webdav import DAVServer
from .setup import secure_prompt
from .mount_status import QueueMonitor, TransferMeter


def validate_drive(value):
    drive = (value.strip().upper() or "T:").rstrip(":") + ":"
    if not re.fullmatch("[D-Z]:", drive):
        raise VaultError("Choose an unused drive letter from D: to Z:.")
    return drive


def drive_present(drive):
    # GetLogicalDrives does not perform I/O on the remote filesystem.
    if os.name == "nt":
        from ctypes import wintypes
        fn = ctypes.WinDLL("kernel32", use_last_error=True).GetLogicalDrives
        fn.argtypes, fn.restype = [], wintypes.DWORD
        mask = fn()
        if not mask:
            raise OSError("Could not enumerate Windows drives.")
        return bool(mask & (1 << (ord(drive[0]) - ord("A"))))
    return os.path.exists(drive + "\\")


def find_rclone():
    rclone = shutil.which("rclone.exe")
    if not rclone:
        raise VaultError("Install official rclone and add rclone.exe to PATH.")
    executable = Path(rclone).resolve(strict=True)
    if executable.is_relative_to(Path.cwd().resolve()):
        raise VaultError("Use an official rclone installation outside the current project directory.")
    return str(executable)


def rclone_environment(port, token):
    # No token stored in config, command arguments or logs.
    env = {k: v for k, v in os.environ.items()
           if not k.upper().startswith("RCLONE_")
           and k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}}
    env.update(RCLONE_CONFIG_TELEDRIVE_TYPE="webdav",
               RCLONE_CONFIG_TELEDRIVE_URL=f"http://127.0.0.1:{port}/",
               RCLONE_CONFIG_TELEDRIVE_VENDOR="other",
               RCLONE_CONFIG_TELEDRIVE_BEARER_TOKEN=token, NO_PROXY="127.0.0.1")
    return env


class MountLost(VaultError):
    """A previously mounted rclone drive exited unexpectedly."""


async def stop_hidden_process(process):
    # The helper attaches only to this child's dedicated hidden console.
    # No passphrase or bearer token is passed to it.
    if process.poll() is not None:
        return
    try:
        helper = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "teledrive.console_stop", str(process.pid),
            creationflags=subprocess.CREATE_NO_WINDOW,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        await asyncio.wait_for(helper.wait(), 5)
    except (OSError, asyncio.TimeoutError):
        pass


def cache_arguments(cache):
    # Keep the existing per-vault cache identity so queued writes are not abandoned.
    # Full mode also caches read ranges and enables bounded sequential read-ahead.
    return ["--vfs-cache-mode", "full", "--cache-dir", str(cache),
            "--vfs-write-back", "0s", "--vfs-cache-max-age", "1h",
            "--vfs-cache-max-size", "8G", "--vfs-cache-poll-interval", "1m",
            "--buffer-size", "8M", "--vfs-read-ahead", "32M",
            "--vfs-read-chunk-size", "32M", "--vfs-read-chunk-size-limit", "128M",
            "--transfers", "1", "--dir-cache-time", "5s", "--poll-interval", "0",
            "--timeout", "15m"]


async def run_mount(drive, writable, secret, *, emit, stop=None, background=False):
    rclone = find_rclone()
    drive = validate_drive(drive)
    if drive_present(drive):
        raise VaultError("Choose an unused drive letter from D: to Z:.")
    config = load_config()
    emit("state", "Connecting to Telegram…")
    client, backend = await open_account(config)
    process = server = thread = None
    mounted = False
    vault = monitor = None
    try:
        vault = await Vault.open(backend, secret, LocalCheckpoint(config["user_id"], config["channel_id"]))
        del secret
        if stop is not None and stop.is_set():
            return
        token = secrets.token_urlsafe(32)
        server = DAVServer(vault, asyncio.get_running_loop(), token, writable=writable,
                           on_commit=lambda: emit("commit", None),
                           on_progress=lambda done, total: emit("progress", (done, total)),
                           on_write_error=lambda: emit("write_error", None))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        env = rclone_environment(server.server_port, token)
        args = [rclone, "mount", "TELEDRIVE:", drive, "--config", "NUL",
                "--network-mode", "--volname", "TeleDrive"]
        if writable:
            cache = data_dir() / "mount-cache" / f"{config['user_id']}-{config['channel_id']}"
            cache.mkdir(parents=True, exist_ok=True)
            args += cache_arguments(cache)
            monitor = QueueMonitor()
            monitor.configure(args, env)
            emit("note", f"Local plaintext read/write cache: {cache}" if not background else
                 "Local plaintext read/write cache enabled; keep disk encrypted and originals until verified.")
            emit("queue", None)
        else:
            args += ["--read-only", "--vfs-cache-mode", "off"]
        emit("state", f"Mounting {drive} {'READ/WRITE' if writable else 'read-only'}")
        options = {}
        if background:
            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            # Dedicated console permits a normal Ctrl+C to just this rclone process.
            options = dict(creationflags=subprocess.CREATE_NEW_CONSOLE, startupinfo=startup,
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
        process = subprocess.Popen(args, env=env, **options)
        deadline = asyncio.get_running_loop().time() + 45
        connected = None
        last_queue = object()
        next_poll = 0.0
        while process.poll() is None:
            if stop is not None and stop.is_set():
                break
            if vault.stale:
                raise VaultError("Cloud catalog has changed or a commit is uncertain. Disconnect, verify, and reconnect manually.")
            if not mounted:
                if drive_present(drive):
                    mounted = True
                    emit("mounted", drive)
                elif asyncio.get_running_loop().time() >= deadline:
                    raise VaultError("Drive did not appear. Check WinFsp and the drive letter.")
            if mounted:
                online = client.is_connected()
                if online != connected:
                    connected = online
                    emit("connection", online)
                now = asyncio.get_running_loop().time()
                if monitor and now >= next_poll:
                    observed = await asyncio.to_thread(monitor.read)
                    if observed != last_queue:
                        emit("queue", observed)
                        last_queue = observed
                    next_poll = now + 2
            await asyncio.sleep(0.5)
        if stop is None or not stop.is_set():
            if mounted and background:
                raise MountLost("The mapped drive disconnected unexpectedly.")
            if process.returncode:
                raise VaultError("rclone mount failed. Check WinFsp installation and drive letter.")
    finally:
        if monitor and process and process.poll() is None:
            observed = await asyncio.to_thread(monitor.read)
            if observed is None or observed.queued or observed.uploading or observed.errors or observed.disk_full:
                emit("note", "Queue is not confirmed empty. Pending local cache writes may remain; retain originals.")
        if process and process.poll() is None:
            if background:
                await stop_hidden_process(process)
            try:
                await asyncio.to_thread(process.wait, 15 if background else 10)
            except subprocess.TimeoutExpired:
                emit("note", "Mount stopped with possible pending local writes. Verify files after reconnecting.")
                process.terminate()
                try:
                    await asyncio.to_thread(process.wait, 5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    await asyncio.to_thread(process.wait)
        if server:
            server.closing.set()
            if thread and thread.is_alive():
                await asyncio.to_thread(server.shutdown)
            if not await asyncio.to_thread(server.writes_idle.wait, 60):
                emit("note", "Cloud write did not finish before timeout. Verify the vault after reconnecting.")
            server.server_close()
            if thread and thread.is_alive():
                thread.join(timeout=2)
            server.cache_data = None
        if writable and process:
            emit("note", "Verify copied files in the vault before deleting originals. Pending cache writes may remain.")
        await client.disconnect()
        if vault is not None and vault.stale:
            raise VaultError("Cloud catalog changed or a commit is uncertain. Verify the vault before reconnecting manually.")


_console_meter = TransferMeter()


def console_event(kind, value):
    if kind == "commit":
        print("Encrypted cloud change committed.", flush=True)
    elif kind == "progress":
        print(_console_meter.update(*value)[1], flush=True)
    elif kind == "queue":
        print(value.describe() if value else "Queue status unavailable; verify uploads.", flush=True)
    elif kind == "mounted":
        print(f"{value} mounted. Ctrl+C to unmount after verifying uploads.", flush=True)
    elif kind == "connection":
        if not value:
            print("Telegram transport disconnected; reconnecting.", flush=True)
    elif kind == "write_error":
        print("Cloud write failed. Keep originals and verify.", flush=True)
    else:
        print(value, flush=True)


async def mount():
    drive = validate_drive(input("Free Windows drive letter [T:]: "))
    print("Writable mode enables Explorer copy/paste, new folders, rename and recoverable delete.")
    print("It uses a local plaintext rclone read/write cache; keep your Windows disk encrypted.")
    writable = input("Enable writable mode? [y/N]: ").strip().lower() == "y"
    secret = secure_prompt("Vault passphrase: ")
    await run_mount(drive, writable, secret, emit=console_event)


def main():
    try:
        with InstanceLock():
            asyncio.run(mount())
    except KeyboardInterrupt:
        print("\nMount stopped.")
    except Exception as exc:
        print(f"Mount failed: {exc if isinstance(exc, VaultError) else type(exc).__name__}")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
