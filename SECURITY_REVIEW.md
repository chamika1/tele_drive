# TeleDrive v0.1.1 — defensive security review

**Review date:** 2026-12-29  
**Scope:** source code and dependency review, non-destructive unit tests, synthetic in-memory Telegram backend, authenticated loopback HTTP checks and actual rclone WebDAV reads. No live Telegram account or third-party system was tested. This is a developer review, not an independent penetration test or security certification.

## Result

| Check | Result |
|---|---|
| Automated test suite | 51 total; 50 passed, 1 skipped (Windows-only DPAPI roundtrip); 0 failures |
| Real rclone WebDAV client | List, complete and partial file reads passed |
| Telethon 1.46.0 constructor | Offline client construction and disconnect passed |
| Clean Python 3.12 installation | Runtime/build SHA-256 lock verified; pip check passed |
| pip-audit 2.10.1 | 11 installed Python packages audited against known advisories; no known vulnerabilities reported |
| Bandit 1.9.4 | 0 high, 0 medium, 3 low warnings, manually reviewed |
| Live Windows Explorer/WinFsp and Telegram authorization | Not tested |

The prior release had 26 tests. The review added 25 tests, including one platform-specific Windows test. The test run used cryptography 51.0.1 and Telethon 1.46.0 installed from the new locks. A clean audit result does not establish the absence of unknown vulnerabilities.

## Findings and mitigations

The priorities below describe defensive engineering concerns, not formal CVSS scores or confirmed real-world attacks.

| Priority | Reviewed concern | Mitigation in v0.1.1 | Residual risk |
|---|---|---|---|
| High | Previously observed catalog rollback or an altered current catalog across restarts | DPAPI-protected, per-account/channel trusted-head receipt binds vault salt, generation, message ID and SHA-256 of encrypted catalog. Refresh/commit/open fail closed on stale or conflicting history. | Cannot establish freshness on a new PC or after checkpoint loss; no distributed consensus. |
| High | Guessing a vault passphrase from encrypted cloud objects | New TDV2 vaults use Scrypt N=131072, r=8, p=1 and HKDF-SHA256 domain-separated catalog/file keys. | Weak passphrases remain guessable. TDV1 vaults retain their older cost and encryption format for compatibility. |
| High | Supply-chain drift or unexpected package contents | Runtime and source-build dependencies pinned with SHA-256 hashes. Installer requires hashes, limits automatic dependency resolution, and checks the installed dependency graph. Build tooling pinned; separate audit environment. | Package releases and published hashes can themselves be compromised; Windows/rclone/WinFsp not covered by pip-audit. |
| Medium | Channel ownership or privacy changes after login | Identity, owner and private broadcast status revalidated before catalog access and each upload. | Telegram account takeover, service-side deletion and invited-member metadata exposure remain possible. |
| Medium | Local HTTP resource use, ambiguous request headers and unexpected paths/ranges | Authenticated loopback-only server caps workers at 8, bounds the request size, checks Host/auth/framing and validates URL segments/ranges. Read-only mode enforced server-side. | Local denial of service and same-user malware are not eliminated. |
| Medium | Untrusted/malformed encrypted catalogue and unexpected file input | Strict JSON duplicate/type checks, Windows filename checks, bounded ancestry and counters, block sizes checked before decryption, symbolic-link uploads refused. | No universal prevention of OS-level file races or already compromised keys. |
| Medium | Credential mishandling and local executable selection | DPAPI credential validation and bounded files, secure prompt fails rather than echoing secrets, token stays in child environment, proxy env removed, project-local rclone executable rejected. | Windows DPAPI test pending; same-user processes may still access secrets in memory. |

## Reviewed static analysis results

Bandit scanned 1,535 source lines and emitted three low-severity, high-confidence warnings. None were hidden with suppression annotations:

- **B404, B603 (mount.py):** subprocess use is required for the optional rclone mount. The command uses an absolute resolved executable outside the project directory, fixed arguments, checked drive letter, no shell and a stripped proxy/rclone environment. Users must install and verify the trusted rclone binary.
- **B405 (webdav.py):** the standard ElementTree module is used solely to construct/serialize response XML. No untrusted request XML is parsed.

## Installed Python packages audited

cffi 2.1.1; cryptography 51.0.1; packaging 26.4; pip 26.3; pyaes 1.6.1; pyasn1 0.6.5; pycparser 3.12; rsa 4.9.1; setuptools 84.2.1; Telethon 1.46.0; wheel 0.48.0. The clean environment scan found no known advisories at review time. Repeat the scan regularly; this is a dated snapshot, not a guarantee.

## Before production use

1. Run `audit.bat` on Windows with the scanner environment documented in [SECURITY.md](SECURITY.md). Confirm the DPAPI roundtrip test executes rather than skips.
2. Use a **separate test Telegram channel** and disposable test files. Verify login/reconnect, upload/download, wrong passphrase handling, restore, and checkpoint persistence across restart.
3. Verify actual Windows File Explorer/WinFsp mount, unmount, read-only behavior and safe recovery after network interruption. Keep the mount optional until this passes.
4. Review Windows ACLs, code signing, release integrity and user-controlled backup/recovery workflows before distributing a production executable. Do not store your only copy of critical files here.

References: [OWASP Cryptographic Storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html), [OWASP Password Storage guidance](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html), [pip secure installs](https://pip.pypa.io/en/stable/topics/secure-installs/).
