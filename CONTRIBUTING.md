# Contributing to TeleDrive

Thanks for helping make this experimental Windows Telegram cloud drive more reliable.

## Where to help

- Test Windows 10/11 tray, WinFsp mounting and recovery with disposable files in a separate private test vault.
- Improve accessibility, documentation and setup messages.
- Add synthetic tests for interrupted transfers, catalog conflicts and recovery.
- Discuss changes to the encrypted storage format before writing code; preserve compatibility with TDV1 and TDV2.

## Development

Fork the repository and work on a focused branch. Install Python 3.12 with Tk and use the existing hash-locked setup:

```powershell
.\setup.bat --dependencies-only
.\test.bat
```

Tests use synthetic data. Real rclone tests run when rclone is available; Windows DPAPI tests require Windows. Describe what you actually ran and what remains unverified. Do not use production credentials or private data in tests.

Open a pull request explaining the problem, implementation, test results, and any security or compatibility implications. For UI changes, include screenshots made using dummy data. Keep dependency changes separately reviewable.

## Security and privacy

Report suspected vulnerabilities privately using the [security policy](SECURITY.md). Never post real Telegram sessions, login codes, API hashes, vault passphrases or unredacted logs. Do not test against other people's accounts or infrastructure.

Be respectful, welcome newcomers and keep discussion focused on the project. Software is a developer preview, not an independently audited backup service.

If you find TeleDrive valuable, a genuine star, feedback or contribution is appreciated. No paid stars or follow exchanges.
