# TeleDrive security policy

TeleDrive is a personal, experimental Windows application, not an independently audited backup service. The current developer preview is v0.3.0. Use a separate test channel and files first.

## Security model

- Client-side AES-256-GCM authenticates every encrypted block and the catalog; SHA-256 verifies complete file downloads.
- New TDV2 vaults use Scrypt N=2^17, r=8, p=1 (approximately 128 MiB), a random 128-bit salt, and HKDF-SHA256 domain separation for catalog and block keys. Existing TDV1 vaults retain their original compatible encryption format.
- The local DPAPI-protected trusted-head receipt detects replaced, edited or rolled-back catalog history on an enrolled Windows installation. It is retained during reconnect.
- Credentials are protected by Windows user-scope DPAPI, and vault passphrases are not intentionally persisted. Python does not guarantee secure zeroization of all in-memory copies.
- The backend verifies the selected channel's identity, ownership and private status before catalog access and each upload.
- WebDAV is optional, loopback-only, read-only by default, authenticated by a random per-mount token, with bounded concurrency, request size, path and range validation. Writable mode requires explicit opt-in, serializes mutations, validates destination paths and commits authenticated catalogs after encrypted uploads complete. No request XML is parsed.
- The optional visible tray controller can be started at Windows login through an explicit per-user startup checkbox. It contains no secrets in the registry, does not auto-unlock, and only retries limited transient connection failures. No network control API or additional dependency is introduced.
- Runtime and build dependencies are version-pinned and SHA-256 hash-locked. Review Dependabot proposals; never merge dependency updates without regenerating locks and testing.

## What this cannot protect against

- Malware, keyloggers, an attacker controlling your unlocked Windows account, or a compromised executable or OS. DPAPI does not make secrets safe from processes running as the same user.
- Offline guessing of a weak passphrase, or an attacker who already knows your passphrase.
- Telegram deletion, account suspension, denial of service, or metadata exposure (timing, sizes, channel/membership information). A private channel is not itself end-to-end encrypted.
- A removed or replaced local checkpoint, fresh-PC recovery without a prior checkpoint, or a malicious writer possessing the vault secret and publishing a newer authenticated catalog. Trusted receipts are not a distributed consensus protocol.
- Simultaneous writers on separate PCs, which remain unsupported. Only use a single writer.
- Plaintext local files, OS thumbnail caches, memory paging (including a two-block decrypted RAM read cache and two temporarily staged blocks during an upload), incomplete temporary downloads and the opt-in writable-mode rclone plaintext read/write disk cache. Pending local writes are not cloud backups and are not guaranteed to replay after a crash. Enable Windows device/disk encryption and keep the machine secured.

## Recommended operational controls

1. Enable Telegram two-step verification and monitor Settings → Devices. Revoke unknown sessions. Never share a login code, API hash, vault phrase or session.
2. Keep the vault channel private. Do not add administrators or members to the channel. Do not edit/delete its stored objects.
3. Use a password-manager-generated unique vault passphrase (preferably 24+ random characters or several randomly selected words) and retain its recovery information offline.
4. Use supported, patched Windows and Python; enable BitLocker/device encryption if available, Windows Defender, firewall and standard-user execution. Never run TeleDrive as administrator.
5. Install WinFsp/rclone only from their official releases, verify vendor signatures or published checksums when available and keep them updated. The optional mount should not be forwarded or exposed to the network. The writable-mode queue monitor uses an ephemeral, randomly password-protected rclone RC endpoint bound only to 127.0.0.1. The credential is passed via the child process environment, not command-line arguments or persisted configuration. Local processes running as the same user remain within the local trust boundary; never expose the RC port. Use read-only unless writing is necessary; in writable mode, retain originals until confirmed in the vault and never delete dirty cache files.
6. Maintain independent backups and periodically verify a small restore on a test copy. Treat TeleDrive as additional storage, not your only copy.

## Run repeatable security checks

Install the regular application dependencies using the locked setup. For audit tooling, make a **separate** environment without personal credentials:

```powershell
py -3.12 -m venv .audit-venv
.\.audit-venv\Scripts\python.exe -m pip --isolated install --index-url https://pypi.org/simple pip-audit==2.10.1 bandit==1.9.4
```

Scanner dependencies are separate from the application lock. Review them before installing; do not run third-party scanner tools in a process with live credentials.

Run `audit.bat`, or independently:

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.audit-venv\Scripts\python.exe -m pip_audit --strict --path ".venv\Lib\site-packages"
.\.audit-venv\Scripts\python.exe -m bandit -r teledrive
```

The batch checker gates medium/high static findings; the full Bandit command also displays low-severity warnings for manual review. These tests use synthetic data and loopback connections. A Windows DPAPI test runs only on Windows. The real rclone-client test runs if rclone is installed.

### Maintaining the dependency lock

Review upstream advisories and update direct pins in `requirements.in` / `requirements-build.in`. Use a fresh developer environment with pip-tools to regenerate **both** locks:

```powershell
pip-compile --generate-hashes --strip-extras --no-emit-index-url --no-emit-trusted-host --no-header --output-file requirements.txt requirements.in
pip-compile --generate-hashes --allow-unsafe --strip-extras --no-emit-index-url --no-emit-trusted-host --no-header --output-file requirements-build.txt requirements-build.in
```

Reinstall into a clean application environment, audit the actual resolved packages, run tests, and review the diffs. Never bypass hash verification or install an unverified replacement package to make setup succeed.

## Reporting a security issue

Contact the repository owner privately (use GitHub private vulnerability reporting if enabled). Include affected release, impact, and a minimal non-sensitive description. Do not attach live vault data, sessions, secrets, personal information, or attack tooling to a public issue. See [SECURITY_REVIEW.md](SECURITY_REVIEW.md) for the historical v0.1.1 review scope and limitations; v0.2.0/v0.3.0 add writable-mount and background-controller behavior and regression tests, not an independent security audit. Windows tray/startup/shutdown integration remains unverified.
