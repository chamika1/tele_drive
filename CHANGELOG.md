# Changelog

## 0.3.3 — Developer preview

- Telethon byte-level transport progress with throttled updates, estimated transfer rate and ETA; block acknowledgment and catalog commit remain separate.
- Three-second VFS write-back delay permits the local cached file to remain readable during a pending upload in a real rclone Linux regression test.
- Two-block in-memory authenticated read cache, seeded with the first and last blocks of successfully committed uploads; failed commits never publish partial files or seed the readable cache.
- No changes to encrypted formats, account settings, dependencies or the persistent per-vault cache path.

## 0.3.2 — Developer preview

- Writable mount uses full VFS caching and bounded read-ahead for video playback and repeated reads. Read-only mode continues without disk caching.
- Authenticated local rclone queue monitoring shows queued, active and errored uploads; cloud block progress has estimated rate and ETA.
- Existing rclone retry/backoff and encrypted catalog commit safety are preserved; no encrypted vault migration.
- Silent desktop demo MP4 and animated README preview.

## 0.3.1 — Developer preview

- Source-file availability preflight and targeted Windows cloud-provider error handling for desktop uploads.
- Metadata-only diagnostic command and safe recovery guide for error 0x8007016A.
- Contributor guide, issue templates and improved project discovery documentation.
- Existing TDV1/TDV2 encrypted catalogs, key derivation, credentials, and dependency locks remain unchanged.

## 0.3.0

- Optional background tray controller, per-user startup with interactive unlock, bounded reconnect and cloud commit activity.

## 0.2.0

- Experimental opt-in read/write Explorer drive, folders, copy/move and recoverable deletion.

## 0.1.1

- Security hardening, trusted local catalog checkpoints, TDV2 key separation and hash-locked dependencies.
