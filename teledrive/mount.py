"""Experimental, optional Windows Explorer read-only mount via rclone + WinFsp."""
import asyncio
import os
import re
import secrets
import shutil
import subprocess
import threading

from .backend import open_account
from .config import load_config, InstanceLock, LocalCheckpoint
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
    config = load_config()
    secret = secure_prompt("Vault passphrase: ")
    client, backend = await open_account(config)
    process = server = thread = None
    try:
        vault = await Vault.open(backend, secret, LocalCheckpoint(config["user_id"], config["channel_id"]))
        del secret
        token = secrets.token_urlsafe(32)
        server = DAVServer(vault, asyncio.get_running_loop(), token)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        # Only the child receives the temporary local token; nothing written to config.
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith("RCLONE_")
               and k.upper() not in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}}
        env.update(RCLONE_WEBDAV_URL=f"http://127.0.0.1:{server.server_port}/",
                   RCLONE_WEBDAV_VENDOR="other", RCLONE_WEBDAV_BEARER_TOKEN=token,
                   NO_PROXY="127.0.0.1")
        print(f"Mounting {drive} read-only. Keep this window open. Ctrl+C to unmount.")
        print("Close the mount and open the desktop app when you need to upload or edit files.")
        process = subprocess.Popen([rclone, "mount", ":webdav:", drive,
                                    "--config", "NUL", "--read-only", "--network-mode",
                                    "--vfs-cache-mode", "off", "--volname", "TeleDrive"],
                                   env=env)
        while process.poll() is None:
            await asyncio.sleep(0.5)
        if process.returncode:
            raise VaultError("rclone mount failed. Check WinFsp installation and drive letter.")
    finally:
        if process and process.poll() is None:
            process.terminate()
            try:
                await asyncio.to_thread(process.wait, 5)
            except subprocess.TimeoutExpired:
                process.kill()
                await asyncio.to_thread(process.wait)
        if server:
            server.shutdown()
            server.server_close()
            if thread:
                thread.join(timeout=2)
            server.cache_data = None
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
