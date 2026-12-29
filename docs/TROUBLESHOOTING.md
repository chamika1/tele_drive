# Troubleshooting TeleDrive on Windows

## Error 0x8007016A: The cloud file provider is not running

If Explorer reports this while copying a file marked **Available when online**, the source may belong to OneDrive or another Files On-Demand provider. Explorer can fail before the source bytes reach rclone or TeleDrive. This does not prove the Telegram vault is broken.

1. Cancel the interrupted copy. Do not cut or delete the original.
2. Start the source provider, sign in with your own account, resume sync if paused, and make sure you have enough local disk space.
3. In the source folder, right-click the file and select **Always keep on this device** (or the provider's equivalent). Wait for the provider's locally available status.
4. Copy the file to a normal local folder outside cloud sync, such as a new folder under your user profile. Open that copy to confirm it is readable.
5. Try copying a small locally created test file to the mounted TeleDrive. Then copy the downloaded source file. Close open files, wait for encrypted cloud commits, and verify the copy after reconnecting. Retain originals until verified.
6. If only the source provider fails, consult [Microsoft's error-code guidance](https://support.microsoft.com/en-gb/onedrive/what-do-the-onedrive-error-codes-mean) for OneDrive or the relevant provider's support. Do not reset/unlink an account or delete cache files as a first step.

Optional metadata-only check (run from the TeleDrive project directory; replace the example path):

```powershell
.\.venv\Scripts\python.exe -m teledrive.diagnostics "C:\Users\USER\Downloads\example.txt"
```

The check does not read file contents, hydrate cloud placeholders, contact Telegram, change settings, or guarantee that later reads succeed. The desktop uploader detects common offline/recall attributes and the specific Windows provider error during metadata lookup, open or read. It stops without adding an incomplete catalog entry. Already uploaded encrypted blocks may remain unreferenced. The Explorer source-side copy is outside the app's control.

## If a normal local test file also fails

- Verify that the drive is mounted in writable mode and the console/tray is running.
- Check free disk space and connectivity. Review the cloud commit status. Closing an Explorer copy dialog does not guarantee that Telegram has received the file.
- Close open files before disconnecting. If necessary, use `mount.bat` for console diagnostics, after closing the tray mount.
- Never delete the local write cache or Telegram channel messages when writes could be pending. If a commit is uncertain, reopen and verify with the desktop app before trying again.
- Report Windows version, TeleDrive version, the operation, and redacted error code. Do not share session strings, API credentials, passphrases, channel IDs, private paths, or real vault data.

See [Security policy](../SECURITY.md).
