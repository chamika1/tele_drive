"""Interactive setup. Codes, passwords and API keys are entered locally only."""
import asyncio
import getpass
import warnings
import re
from .backend import make_client, TelegramBackend
from .config import config_path, save_config, InstanceLock, LocalCheckpoint
from .crypto import VaultError
from .vault import Vault


def secure_prompt(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt)
        except getpass.GetPassWarning as exc:
            raise VaultError("Secure terminal input is unavailable. Use a local interactive console.") from exc


def passphrase_new():
    print("Choose a unique random vault passphrase (at least 16 characters; preferably 24+).")
    print("Keep it in a safe password manager. Without it, files cannot be recovered.")
    first = secure_prompt("Vault passphrase: ")
    if len(first) < 16:
        raise VaultError("Passphrase must be at least 16 characters.")
    if first != secure_prompt("Repeat vault passphrase: "):
        raise VaultError("Passphrases do not match.")
    return first


async def setup():
    from telethon.tl.functions.channels import CreateChannelRequest
    print("\nTeleDrive — secure local setup")
    print("Get your personal API credentials at https://my.telegram.org/")
    print("Enter them here only. Never share your login code or session.")
    print("1. Create a new private vault")
    print("2. Recover/reconnect an existing TeleDrive vault")
    mode = input("Choice [1/2]: ").strip()
    if mode not in {"1", "2"}:
        raise VaultError("Cancelled.")
    if config_path().exists():
        if mode != "2":
            raise VaultError("A local vault is already configured. Use recovery to reconnect.")
        if input("Replace this PC's saved connection? Type RECONNECT: ") != "RECONNECT":
            raise VaultError("Cancelled.")
    try:
        api_id = int(input("API ID: ").strip())
    except ValueError as exc:
        raise VaultError("API ID must be a number.") from exc
    api_hash = secure_prompt("API hash: ").strip()
    if not 1 <= api_id < 2**31 or not re.fullmatch(r"[0-9a-fA-F]{32}", api_hash):
        raise VaultError("Invalid Telegram API credentials.")
    client = make_client(api_id, api_hash)
    try:
        await client.start(
            phone=lambda: input("Your phone number with country code (+94...): ").strip(),
            code_callback=lambda: secure_prompt("Telegram login code: ").strip(),
            password=lambda: secure_prompt("Telegram two-step password (if enabled): "),
        )
        user = await client.get_me()
        if not user or getattr(user, "bot", False):
            raise VaultError("A personal Telegram account is required.")
        if mode == "1":
            secret = passphrase_new()
            if input("Create one private Telegram channel for your encrypted vault? [y/N]: ").lower() != "y":
                raise VaultError("Cancelled.")
            result = await client(CreateChannelRequest(
                title="TeleDrive Vault", about="Encrypted personal TeleDrive storage. Do not delete messages.",
                broadcast=True, megagroup=False))
            entity = next((c for c in result.chats if getattr(c, "broadcast", False)), None)
            if entity is None:
                raise VaultError("Channel creation could not be confirmed.")
            backend = await TelegramBackend.connect(client, entity.id, entity.access_hash)
            print(f"Vault channel ID: {entity.id} (keep for recovery)")
            await Vault.create(backend, secret, LocalCheckpoint(user.id, entity.id))
        else:
            print("Private broadcast channels you own:")
            choices = {}
            async for dialog in client.iter_dialogs():
                e = dialog.entity
                if (getattr(e, "broadcast", False) and getattr(e, "creator", False)
                        and not getattr(e, "username", None)
                        and not any(getattr(u, "active", False) for u in (getattr(e, "usernames", None) or []))):
                    choices[e.id] = e
                    print(f"  {e.id}  {dialog.name}")
            try:
                entity = choices[int(input("Enter the exact vault channel ID: ").strip())]
            except (KeyError, ValueError) as exc:
                raise VaultError("No matching private channel.") from exc
            secret = secure_prompt("Existing vault passphrase: ")
            backend = await TelegramBackend.connect(client, entity.id, entity.access_hash)
            await Vault.open(backend, secret, LocalCheckpoint(user.id, entity.id))  # verify before changing local configuration
        save_config({
            "version": 1, "api_id": api_id, "api_hash": api_hash,
            "session": client.session.save(), "user_id": user.id,
            "channel_id": entity.id, "access_hash": entity.access_hash,
        })
        print("Setup complete. Run start.bat to open TeleDrive.")
    finally:
        if client.is_connected():
            await client.disconnect()


def main():
    try:
        with InstanceLock():
            asyncio.run(setup())
    except (KeyboardInterrupt, EOFError):
        print("\nCancelled.")
        raise SystemExit(1)
    except Exception as exc:
        # Do not log requests, credentials or tracebacks to disk.
        print(f"Setup failed: {exc if isinstance(exc, VaultError) else type(exc).__name__}")
        print("If channel creation already succeeded, choose recovery rather than creating more channels.")
        raise SystemExit(1)


if __name__ == "__main__":
    main()
