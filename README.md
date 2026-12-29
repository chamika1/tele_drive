# TeleDrive — Encrypted Telegram Cloud Drive for Windows

![TeleDrive project banner: encrypted Telegram cloud drive for Windows](docs/assets/social-preview.png)

[![GitHub stars](https://img.shields.io/github/stars/chamika1/tele_drive?style=social)](https://github.com/chamika1/tele_drive/stargazers) [![GitHub forks](https://img.shields.io/github/forks/chamika1/tele_drive?style=social)](https://github.com/chamika1/tele_drive/forks) [![Follow developer](https://img.shields.io/github/followers/chamika1?style=social)](https://github.com/chamika1)

**Turn your private Telegram channel into an encrypted personal cloud drive on Windows 10/11.**

[Download source](https://github.com/chamika1/tele_drive/archive/refs/heads/main.zip) · [Installation](#1-install) · [Explorer drive](#3-optional-experimental-explorer-mount-readwrite-or-read-only) · [Report an issue](https://github.com/chamika1/tele_drive/issues) · [Troubleshooting](docs/TROUBLESHOOTING.md) · [Contribute](CONTRIBUTING.md) · [Security](SECURITY.md) · [Changelog](CHANGELOG.md)

TeleDrive v0.3.3 is a developer preview of a Python desktop file manager and experimental virtual drive. Use your own Telegram account, client-side encryption, and optional rclone/WinFsp integration without hosting a VPS.

If TeleDrive is useful to you, consider starring the repository or [following the developer](https://github.com/chamika1) for future updates.

## 30-second demo

[![TeleDrive desktop demo — sample files and reversible trash](docs/assets/demo-preview-linux.gif)](docs/assets/demo-preview-linux.mp4)

[Watch the full-resolution 30-second MP4](docs/assets/demo-preview-linux.mp4). Silent Linux desktop UI demonstration with sample data; not a live Telegram or Windows Explorer performance test.

### Quick overview

| Capability | Support |
| --- | --- |
| Encrypted Telegram file storage | AES-256-GCM |
| Windows File Explorer integration | Experimental WebDAV drive |
| Background operation | Optional tray controller |
| Startup | Interactive unlock |
| Recovery | Existing account and vault passphrase |

TeleDrive is a standalone Python desktop client. It stores encrypted files and an encrypted, recoverable catalog in a dedicated private Telegram channel that you own. No VPS, external database or Telegram bot is required.

**Not an official Telegram product.** This is a developer preview, not a guaranteed backup service or a promise of unlimited capacity. Use small non-sensitive test files first, keep independent backups, and follow Telegram's API terms and rate limits.

## Features

- Windows desktop file manager: folders, upload multiple files, download, rename, move, filter, and reversible trash.
- AES-256-GCM authenticated encryption; new TDV2 vaults use stronger Scrypt and separate catalog/block keys. Existing TDV1 vaults remain compatible. Plaintext file names, contents and catalog are not uploaded.
- DPAPI-protected local trusted-head receipts detect observed catalog rollback or modification across restarts.
- Version-pinned, hash-verified runtime and build dependency locks. See [Security policy](SECURITY.md) and [security review](SECURITY_REVIEW.md).
- Large files are split into 32 MiB authenticated blocks. A downloaded file is checked against its SHA-256 digest before it is published to the destination.
- The cloud catalog is append-only and encrypted; recover from another PC with your Telegram account and vault passphrase.
- API credentials and Telegram session protected locally using the current Windows user's DPAPI. The vault passphrase is not stored.
- Optional Windows-login launcher and notification-area controller with interactive unlock, bounded reconnect, transfer activity, and no visible PowerShell window.
- An experimental Windows Explorer drive through local WebDAV + rclone + WinFsp: opt-in read/write mode supports copy/paste, new folders, rename, move, overwrite and reversible deletion. Read-only remains the default.

## 1. Install

Requirements: Windows 10/11, Python 3.12 (including Tcl/Tk), internet, personal Telegram account. The desktop manager needs only Telethon and cryptography.

1. Download/install [Python 3.12](https://www.python.org/downloads/windows/) with the Python launcher.
2. Download this repo as ZIP and extract it, or clone:

   ```powershell
   git clone https://github.com/chamika1/tele_drive.git
   cd tele_drive
   ```

3. Visit [my.telegram.org](https://my.telegram.org/) → API development tools. Create a Desktop application and keep the API ID and API hash private.
4. Double-click **setup.bat**. It creates an isolated Python virtual environment, installs pinned and hash-verified dependencies and launches the interactive setup.
5. Choose **1** for a new vault. Enter your API ID/hash, phone number, Telegram login code and two-step verification password (if enabled) **only in your local terminal**.
6. Create a long, unique vault passphrase (16+ characters, preferably a password-manager-generated passphrase). Save it somewhere secure. Confirm creating a dedicated private channel called TeleDrive Vault.
7. Double-click **start.bat** and unlock with your vault passphrase.

Keep the vault channel ID and passphrase for recovery. **Never send your API hash, Telegram login code, password, session, or vault passphrase in GitHub issues, logs, or chat.**

To run manually from the extracted repository:

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip --isolated install --require-hashes --no-deps --only-binary=:all: -r requirements-build.txt
.\.venv\Scripts\python.exe -m pip --isolated install --require-hashes --no-deps --no-build-isolation -r requirements.txt
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m teledrive.setup
.\.venv\Scripts\python.exe -m teledrive
```

## 2. Use the desktop app

- **Upload:** choose one or more files. Original local files are not deleted.
- **New folder:** create a folder in the current location. Double-click a folder to enter it; Up returns to the parent.
- **Download:** select a file, choose a new local filename, then wait for integrity verification. Existing destinations are not overwritten.
- **Rename / Move:** changes the encrypted catalog without re-uploading file blocks.
- **Trash / Restore:** reversible catalog operations. No Telegram messages are permanently deleted in v0.1.
- **Refresh:** reload the latest catalog. Required if another writer changed it or an index upload has an uncertain outcome.
- The displayed usage is logical visible file size, not a Telegram quota or total channel space.

Transfers are sequential. If a batch fails, previously successful files remain saved. A failed upload may leave unreferenced encrypted blocks; v0.1 intentionally does not purge them automatically.

## 3. Optional experimental Explorer mount (read/write or read-only)

The core app works without rclone or WinFsp. For a mapped drive in File Explorer:

1. Install [WinFsp](https://winfsp.dev/rel/).
2. Download [rclone](https://rclone.org/downloads/) from the official site and add its directory to your user PATH; open a new terminal and check `rclone version`.
3. Close the desktop app. Double-click **mount.bat**.
4. Enter a free drive letter (default T:). Type **y** at the writable-mode prompt if you need to upload or edit files; otherwise press Enter for read-only. Enter your existing vault passphrase.
5. Open This PC in Explorer and look for TeleDrive (T:). In writable mode, create folders, copy/paste files in either direction, rename, move, edit, replace or delete files. Deleted/replaced items go to the desktop app’s Trash.
6. After closing files, wait until the VFS queue is empty, check cloud commit messages and verify uploads. Press Ctrl+C in the mount console to unmount. Wait for it to finish before opening the desktop app.

The WebDAV server binds to 127.0.0.1, requires a new random bearer token per mount and serializes mutations. Uploads are encrypted in blocks and published only after a successful catalog commit. Read-only mode rejects mutations and disables rclone VFS disk caching.

**Writable mode safety and limitations**

- Rclone stores writable-mode read ranges and pending writes in a **plaintext local cache** under `%LOCALAPPDATA%\TeleDrive\mount-cache`, scoped to the vault. Use disk encryption (e.g. BitLocker) and sufficient free local disk space. The 8 GiB eviction target is soft: open files and pending uploads can exceed it. Read ranges are retained for up to the configured one-hour idle age. Never delete this cache if uploads might be pending. Unfinished writes may survive a crash locally, but replay is not guaranteed.
- Explorer can finish copying before the data reaches Telegram. Close open files, check the queue and `Encrypted cloud change committed.` messages, and confirm the uploaded files in the vault. Prefer copy over cut from a local disk; retain originals until verified.
- Overwriting creates a new encrypted file version and moves the previous one to Trash; restoring a conflicting name may require renaming or trashing the visible version first. Failed uploads can leave unreferenced ciphertext blocks.
- Single HTTP uploads are bounded to 64 GiB; server-side recursive copies to 1,000 items per operation. Telegram rate limits, catalog capacity and local disk space may constrain this further.
- Not a full NTFS filesystem, distributed sync service or backup guarantee. No symlinks, hardlinks, file locking, Windows ACLs or arbitrary timestamp changes. Use one writer at a time; close the mount before opening the desktop app.

The real rclone client has been tested against the local WebDAV adapter and synthetic cloud storage on Linux. The new writable mode has **not yet been tested with Windows Explorer/WinFsp and a live Telegram account**. Start with disposable test files and keep independent backups.


### Background controller and Windows startup (v0.3.0)

1. Close the desktop app and unmount any console mount before switching.
2. Run `tray.bat` (or double-click it). A small TeleDrive control window opens, without a persistent console.
3. Select your drive letter. Tick **Allow file changes** if you need writable mode, acknowledge the plaintext local-cache warning, and click **Unlock & connect**. Enter the existing vault passphrase.
4. Click **Open drive** when connected. **Minimize to tray** or close the window to keep the mount running. Click the notification-area icon to reopen controls (it may be under the hidden-icons arrow).
5. Tick **Start with Windows (ask to unlock)** to opt into the current user's Windows startup entry; uncheck to remove it. This does not save credentials or unlock the vault automatically. Each Windows login starts a visible locked controller.
6. Close open files and verify uploads before selecting **Disconnect** or **Quit TeleDrive**. A disconnected controller does not block the desktop file manager.

Automatic reconnect is limited to three retries for a lost mount or transient connection exceptions while unlocked. Telethon also reconnects its transport. Integrity, account, or uncertain-commit errors stop the mount and require manual verification. The passphrase is kept in process memory only while connecting/retrying, never persisted in a registry value or file. The startup entry contains only the Python GUI launcher path and is user-controlled; disable it before deleting/moving the installation.

The controller and console show rclone's pending/active/error queue counts and Telegram transport byte progress mapped to payload bytes, with estimated average MiB/s and remaining transfer time (partial progress updates at most twice per second, plus block confirmations). The final 100% requires confirmation of the final encrypted block; a distinct catalog commit is still required. A queue-empty indication is not a guarantee: Explorer may still have an open file, and queue monitoring can become unavailable. Keep original files until verified.

Writable mode now uses rclone full VFS caching with 32 MiB disk read-ahead, 8 MiB memory buffering per open file and a bounded chunk-read window. A three-second write-back delay lets rclone retain recently closed files locally before starting background uploads. In a Linux test with real rclone VFS and a deliberately paused synthetic cloud upload, cached bytes remained readable while the upload was pending. This is not a guarantee for Windows Explorer/WinFsp or every media player.

After a successful cloud commit, TeleDrive retains the first and last uploaded block in its bounded two-block memory read cache (at most 64 MiB; staging can temporarily retain another 64 MiB during the transfer, in addition to normal encryption buffers). This avoids re-downloading freshly uploaded video headers/tails when rclone requests them. Failed or uncertain commits do not seed the readable cache. Existing authenticated downloads also reuse the two-block cache. First playback and seeks into uncached data depend on Telegram and network speed. Read-only continues to disable disk caching.

Rclone retries failed cached uploads using its existing backoff; the app does not blindly retry uncertain encrypted catalog commits, and Telegram rate limits still apply. The existing per-vault cache path remains the same. Queue monitoring uses a transient password-protected rclone remote-control listener on loopback only; no filenames or credentials are exposed in controller status. If monitoring is unavailable, the controller reports unknown status instead of assuming success. Close open files, verify cloud commits, and keep pending local cache data after failures.

The tray controller uses Windows system APIs and Tk, with no new package dependencies. Tests simulate reconnect policies and actual rclone WebDAV writes on Linux. **Windows notification-area icon, startup, hidden console shutdown, WinFsp and live-account reconnect are not yet verified on Windows.** If the tray icon is not available, the window minimizes to the taskbar instead. For troubleshooting, use the existing `mount.bat` console launcher.

## Troubleshooting

Copy error **0x8007016A** or an online-only source? See [safe source-file recovery](docs/TROUBLESHOOTING.md). TeleDrive cannot repair a source provider that fails before Explorer delivers the file. The desktop uploader now checks local file availability and reports this error without publishing incomplete files.

## 4. Recovery or reconnect

If changing PCs or the Telegram session expires, run setup again and choose **2**. Select the exact existing private vault channel ID, then enter its original passphrase. The setup verifies the encrypted catalog before replacing your local connection. Use the original Telegram account that owns the channel.

The local trusted-head receipt is saved as a separate DPAPI-protected file and retained on reconnect. Keep it in place; it detects previously observed rollback and edited/forked heads on this PC.

The local credential file is at `%LOCALAPPDATA%\TeleDrive\credentials.dpapi`. It is bound to the current Windows user. Do not copy or publish it; use recovery on a different computer. You can revoke a compromised Telegram session in Telegram Settings → Devices. The vault passphrase is independent of Telegram's password; loss of the passphrase means loss of access to the encrypted files.

If the channel or its messages are deleted, access is lost. Do not manually delete/edit the catalog or encrypted block messages. Private channel encryption alone is not end-to-end encryption; application encryption is performed before upload. Telegram can still observe account/channel membership, upload sizes, object count and timing. This software has not undergone an external security audit.

## 5. Design

```text
Desktop GUI (Tkinter)       File Explorer (optional, read/write)
         |                            |
         |                   WinFsp / rclone
         |                   Loopback WebDAV
         +------------+---------------+
                      |
              Vault engine (async)
                      |
        AES-256-GCM + encrypted catalog
                      |
            Telethon / Telegram API
                      |
             Dedicated private channel
```

- `teledrive/vault.py`: catalog, transactional snapshots, file/folder operations.
- `teledrive/crypto.py`: versioned envelope, Scrypt, HKDF, authenticated AES-GCM.
- `teledrive/checkpoint.py`: trusted catalog head receipts and rollback detection.
- `teledrive/backend.py`: Telegram transport, private channel verification.
- `teledrive/config.py`: Windows DPAPI and local single-instance lock.
- `teledrive/setup.py`: account login, channel creation, recovery.
- `teledrive/app.py`: lightweight desktop UI and background worker.
- `teledrive/webdav.py`, `mount.py`: experimental authenticated Explorer adapter.
- `teledrive/tray.py`, `tray_native.py`, `console_stop.py`: optional Windows controller, notification icon and controlled child-console shutdown.
- `tests/`: in-memory cloud simulation, integrity and HTTP tests.

The catalog is authoritative on Telegram, not a local SQLite database. All changes append a new authenticated catalog after blocks are uploaded. The latest valid index must authenticate; the app does not silently fall back after corruption. A stale writer is detected before commit; this is **not** a distributed lock, so use one writer/PC at a time. Old index snapshots and trashed data consume storage. A local trusted-head receipt detects previously observed rollback across restarts, but fresh-PC recovery or a deleted/compromised checkpoint cannot prove freshness. The catalog is limited to 128 folder nesting levels. The first catalog format has an 8 MiB metadata ceiling.

## Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Unit tests use an in-memory transport and local HTTP requests. When rclone is installed, an integration test also exercises its real WebDAV list, full/partial read, mkdir, upload, copy, move and delete commands. They cover encryption/recovery, multiple blocks, tampering, wrong passphrase, no overwrite, folder lifecycle, catalog conflicts and uncertain commits, HTTP auth/ranges, read-only access, writable operations, failed writes and recovery. They do not require access to Telegram.

## Upgrading to v0.3.3

Unmount and close TeleDrive before pulling the update. Use the existing credentials and vault passphrase; no migration is needed. Writable mode caches both reads and writes as plaintext locally. Use disk encryption; read-only mode is unchanged.

## Upgrading from v0.3.0 to v0.3.1

Close the tray, mount and desktop application; run `git pull origin main` and reopen `tray.bat` or `start.bat`. Keep the existing account and passphrase. No new setup or vault migration is required.

## Upgrading from v0.2.0 to v0.3.0

Unmount the old drive and close the desktop app. From the cloned repository:

```powershell
git pull origin main
.\tray.bat
```

Use the existing account, vault and passphrase. Existing encrypted data and dependency locks are unchanged. The original console launcher still works.

## Upgrading from v0.1.1 to v0.2.0

Close the desktop app and unmount the old drive before updating. In the cloned repository run:

```powershell
git pull origin main
.\mount.bat
```

Choose writable mode with **y** and enter your existing vault passphrase. Your existing channel, credentials, data and cryptographic format are unchanged. No setup or dependency reinstall is needed when upgrading a working v0.1.1 installation.

## Upgrading from v0.1.0

Close TeleDrive and download the updated source. Run `setup.bat --dependencies-only` to install the updated hash-locked dependencies without changing account settings. Then run `start.bat` (use setup recovery option 2 only if reconnecting). Keep the existing DPAPI files and vault passphrase. Your old TDV1 vault remains readable/writable; its cryptographic format is not silently migrated. New vaults use TDV2, which older app versions cannot open. Update every client and use a single writer. The first successful v0.1.1 open enrolls the current authenticated catalog as the local trusted head.

## Contributing

Help improve Windows compatibility, tests and documentation. Read the [contributor guide](CONTRIBUTING.md), use [issues](https://github.com/chamika1/tele_drive/issues) for non-security feedback, and follow the [security policy](SECURITY.md) for vulnerabilities.

## Roadmap

- Windows/live Telegram integration and real-device mount tests.
- Improve writable virtual drive reliability, streaming block cache, and safe transfer cancellation/resume.
- Optional duplicate detection and automatic encrypted orphan cleanup, after reliable retention and recovery design.
- Better UI workflow and signed Windows installer.

## References

- [Telethon stable documentation](https://docs.telethon.dev/en/stable/)
- [Telegram API terms](https://core.telegram.org/api/terms)
- [rclone mount documentation](https://rclone.org/commands/rclone_mount/)
- [rclone WebDAV backend](https://rclone.org/webdav/)
