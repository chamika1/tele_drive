# Changelog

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
