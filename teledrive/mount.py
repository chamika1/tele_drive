"""Experimental Windows Explorer mount with opt-in write support via rclone + WinFsp."""
import asyncio
import os
import re
import secrets
import shutil
import subprocess
import threading

from .backend import open_account
from .config import load_config, InstanceLock, LocalCheckpoint, data_dir
from .crypto import VaultError
from .vault import Vault
from .webdav import DAVServer
from .setup import secure_prompt


async def mount():
    rclone = shutil.which("rclone.exe")
    if not rclone:
        raise VaultError("Install rclone from https://rclone.org/downloads/ and add rclone.exe to PATH.")
    from pathlib import Path
    executable = Path(rclone).resolve(strict=True)
    if executable.is_relative_to(Path.cwd().resolve()):
        raise VaultError("Use an official rclone installation outside the current project directory.")
    rclone = str(executable)
    drive = (input("Free Windows drive letter [T:]: ").strip().upper() or "T:").rstrip(":") + ":"
    if not re.fullmatch("[D-Z]:", drive) or os.path.exists(drive + "\\"):
        raise VaultError("Choose an unused drive letter from D: to Z:.")
    print("Writable mode enables Explorer copy/paste, new folders, rename and recoverable delete.")
    print("It uses a local plaintext rclone write cache; keep your Windows disk encrypted.")
    writable = input("Enable writable mode? [y/N]: ").strip().lower() == "y"
    config = load_config()
    secret = secure_prompt("Vault passphrase: ")
    client, backend = await open_account(config)
    process = server = thread = None
    try:
        vault = await Vault.open(backend, secret, LocalCheckpoint(config["user_id"], config["channel_id"]))
        del secret
        token = secrets.token_urlsafe(32)
        server = DAVServer(vault, asyncio.get_running_loop(), token, writable=writable,
                           on_commit=lambda: print("Encrypted cloud change committed.", flush=True))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        # Only the child receives the temporary local token; nothing written to config.
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith("RCLONE_")
               and k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}}
        # Stable named remote + vault-scoped cache makes pending write cache
        # distinguishable on reconnect. Remote configuration exists only in env.
        env.update(RCLONE_CONFIG_TELEDRIVE_TYPE="webdav",
                   RCLONE_CONFIG_TELEDRIVE_URL=f"http://127.0.0.1:{server.server_port}/",
                   RCLONE_CONFIG_TELEDRIVE_VENDOR="other",
                   RCLONE_CONFIG_TELEDRIVE_BEARER_TOKEN=token,
                   NO_PROXY="127.0.0.1")
        args = [rclone, "mount", "TELEDRIVE:", drive, "--config", "NUL",
                "--network-mode", "--volname", "TeleDrive"]
        if writable:
            cache = data_dir() / "mount-cache" / f"{config['user_id']}-{config['channel_id']}"
            cache.mkdir(parents=True, exist_ok=True)
            args += ["--vfs-cache-mode", "writes", "--cache-dir", str(cache),
                     "--vfs-write-back", "0s", "--vfs-cache-max-age", "1h",
                     "--vfs-cache-poll-interval", "1m", "--transfers", "1",
                     "--dir-cache-time", "5s", "--poll-interval", "0",
                     "--timeout", "15m"]
            print(f"Mounting {drive} READ/WRITE. Wait for cloud commit messages after copying.")
            print("Cached writes are not cloud backups until committed. Keep the console open.")
            print(f"Local writable cache: {cache}")
        else:
            args += ["--read-only", "--vfs-cache-mode", "off"]
            print(f"Mounting {drive} read-only. Close it before editing with the desktop app.")
        print("Ctrl+C to unmount after closing open files and checking completed uploads.")
        process = subprocess.Popen(args, env=env)
        while process.poll() is None:
            await asyncio.sleep(0.5)
        if process.returncode:
            raise VaultError("rclone mount failed. Check WinFsp installation and drive letter.")
    finally:
        if process and process.poll() is None:
            # Ctrl+C normally reaches rclone as well; allow it to unmount and
            # preserve its dirty cache before resorting to process termination.
            try:
                await asyncio.to_thread(process.wait, 10)
            except subprocess.TimeoutExpired:
                if writable:
                    print("Mount stopped with possible pending local writes; remount in writable mode and verify them.")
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
                print("Cloud write did not finish before timeout. Verify the vault after reconnecting.")
            server.server_close()
            if thread and thread.is_alive():
                thread.join(timeout=2)
            server.cache_data = None
        if writable and process:
            print("Verify copied files in the vault before deleting originals. Pending cache writes may remain.")
        await client.disconnect()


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
