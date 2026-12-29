"""Writable WebDAV tests: synthetic cloud, local authenticated HTTP and real rclone."""
import asyncio
import json
import os
import shutil
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request, urlopen

from teledrive.crypto import VaultError
from teledrive.vault import Vault, ROOT
from teledrive.webdav import DAVServer, MAX_UPLOAD_BYTES
from test_vault import MemoryBackend, PASSPHRASE


class WritableDAVTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.backend = MemoryBackend()
        self.vault = await Vault.create(self.backend, PASSPHRASE)
        self.temp = tempfile.TemporaryDirectory()
        self.block_patch = patch("teledrive.vault.CHUNK_SIZE", 8)
        self.dav_patch = patch("teledrive.webdav.CHUNK_SIZE", 8)
        self.block_patch.start()
        self.dav_patch.start()
        self.server = DAVServer(self.vault, asyncio.get_running_loop(), "test-token", writable=True)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.base = f"http://127.0.0.1:{self.server.server_port}"

    async def asyncTearDown(self):
        await asyncio.to_thread(self.server.shutdown)
        self.server.server_close()
        self.thread.join()
        self.block_patch.stop()
        self.dav_patch.stop()
        self.temp.cleanup()

    async def request(self, method, path, data=None, headers=None, auth=True):
        headers = dict(headers or {})
        if auth:
            headers["Authorization"] = "Bearer test-token"
        def go():
            try:
                with urlopen(Request(self.base + path, data=data, method=method, headers=headers), timeout=10) as response:
                    return response.status, response.headers, response.read()
            except HTTPError as exc:
                return exc.code, exc.headers, exc.read()
        return await asyncio.to_thread(go)

    async def test_mkdir_put_get_overwrite_and_trash(self):
        self.assertEqual(201, (await self.request("MKCOL", "/My%20Folder"))[0])
        path = "/My%20Folder/picture.bin"
        first = b"first version sixteen bytes"
        second = b"second version with more blocks"
        self.assertEqual(201, (await self.request("PUT", path, first))[0])
        self.assertEqual(first, (await self.request("GET", path))[2])
        old = self.server.find(path)
        self.assertEqual(204, (await self.request("PUT", path, second))[0])
        new = self.server.find(path)
        self.assertNotEqual(old, new)
        self.assertTrue(self.vault.item(old)["trashed"])
        self.assertEqual(second, (await self.request("GET", path))[2])
        self.assertEqual(204, (await self.request("DELETE", path))[0])
        self.assertEqual(404, (await self.request("GET", path))[0])
        self.assertTrue(self.vault.item(new)["trashed"])
        # Verify a deleted version is recoverable without re-upload.
        await self.vault.restore(new)
        self.assertEqual(second, (await self.request("GET", path))[2])

    async def test_copy_and_rename_nested_folder(self):
        self.assertEqual(201, (await self.request("MKCOL", "/Snow"))[0])
        self.assertEqual(201, (await self.request("MKCOL", "/Snow/Nested"))[0])
        payload = b"nested photo data"
        self.assertEqual(201, (await self.request("PUT", "/Snow/Nested/file.bin", payload))[0])
        old_file = self.server.find("/Snow/Nested/file.bin")
        self.assertEqual(201, (await self.request("COPY", "/Snow", headers={
            "Destination": self.base + "/Backup", "Overwrite": "F", "Depth": "infinity"}))[0])
        copy_file = self.server.find("/Backup/Nested/file.bin")
        self.assertNotEqual(old_file, copy_file)
        self.assertNotEqual(self.vault.item(old_file)["blocks"], self.vault.item(copy_file)["blocks"])
        self.assertEqual(payload, (await self.request("GET", "/Backup/Nested/file.bin"))[2])
        self.assertEqual(201, (await self.request("MOVE", "/Backup/Nested/file.bin", headers={
            "Destination": self.base + "/Snow/renamed.bin", "Overwrite": "F"}))[0])
        self.assertEqual(copy_file, self.server.find("/Snow/renamed.bin"))
        self.assertEqual(payload, (await self.request("GET", "/Snow/renamed.bin"))[2])

    async def test_reject_write_without_auth_or_invalid_destination(self):
        self.assertEqual(401, (await self.request("PUT", "/private.txt", b"data", auth=False))[0])
        self.assertEqual(401, (await self.request("MKCOL", "/private", auth=False))[0])
        self.assertEqual(201, (await self.request("PUT", "/valid.txt", b"data"))[0])
        for target in ("http://example.invalid/renamed", "/%2e%2e/bad", "/NUL.txt"):
            self.assertEqual(400, (await self.request("MOVE", "/valid.txt",
                           headers={"Destination": target}))[0])
        self.assertEqual(403, (await self.request("DELETE", "/"))[0])
        self.assertEqual(b"data", (await self.request("GET", "/valid.txt"))[2])

    async def test_do_not_overwrite_when_precondition_fails(self):
        self.assertEqual(201, (await self.request("PUT", "/keep.txt", b"old"))[0])
        self.assertEqual(412, (await self.request("PUT", "/keep.txt", b"new",
                            {"If-None-Match": "*"}))[0])
        self.assertEqual(412, (await self.request("PUT", "/keep.txt", b"new",
                            {"If-Match": '"invalid"'}))[0])
        self.assertEqual(201, (await self.request("PUT", "/other.txt", b"other"))[0])
        self.assertEqual(412, (await self.request("MOVE", "/other.txt",
                            headers={"Destination": "/keep.txt", "Overwrite": "F"}))[0])
        self.assertEqual(b"old", (await self.request("GET", "/keep.txt"))[2])
        self.assertEqual(b"other", (await self.request("GET", "/other.txt"))[2])

    async def test_failed_upload_keeps_original(self):
        self.assertEqual(201, (await self.request("PUT", "/keep.txt", b"original"))[0])
        old = self.server.find("/keep.txt")
        self.backend.fail_block = True
        self.assertEqual(503, (await self.request("PUT", "/keep.txt", b"replacement"))[0])
        self.assertEqual(old, self.server.find("/keep.txt"))
        self.assertFalse(self.vault.item(old)["trashed"])
        self.assertEqual(b"original", (await self.request("GET", "/keep.txt"))[2])

    async def test_stream_truncation_never_publishes(self):
        await self.vault.upload_stream(ROOT, "old.txt", 3, lambda _: asyncio.sleep(0, result=b"old"))
        old_id = self.vault.lookup_child(ROOT, "old.txt")
        count = 0
        async def short_read(n):
            nonlocal count
            count += 1
            return b"x" * n if count == 1 else b""
        with self.assertRaises(VaultError):
            await self.vault.upload_stream(ROOT, "old.txt", 12, short_read, overwrite=True)
        self.assertEqual(old_id, self.vault.lookup_child(ROOT, "old.txt"))
        self.assertFalse(self.vault.item(old_id)["trashed"])

    async def test_progress_reports_uploaded_encrypted_blocks_then_commit(self):
        events = []
        self.server.on_progress = lambda done, total: events.append(("progress", done, total))
        self.server.on_commit = lambda: events.append(("commit",))
        self.server.on_write_error = lambda: events.append(("error",))
        self.assertEqual(201, (await self.request("PUT", "/progress.bin", b"123456789"))[0])
        self.assertEqual([("progress", 0, 9), ("progress", 8, 9), ("progress", 9, 9),
                          ("commit",)], events)
        events.clear()
        self.backend.fail_block = True
        self.assertEqual(503, (await self.request("PUT", "/fail.bin", b"fail"))[0])
        self.assertEqual([("progress", 0, 4), ("error",)], events)

    async def test_empty_file_and_oversize(self):
        self.assertEqual(201, (await self.request("PUT", "/empty.txt", b""))[0])
        self.assertEqual(b"", (await self.request("GET", "/empty.txt"))[2])
        self.assertEqual(413, (await self.request("PUT", "/huge.txt", b"",
                            {"Content-Length": str(MAX_UPLOAD_BYTES + 1)}))[0])

    async def test_concurrent_puts_preserve_both(self):
        replies = await asyncio.gather(
            self.request("PUT", "/one.bin", b"one file"),
            self.request("PUT", "/two.bin", b"two files"),
        )
        self.assertEqual([201, 201], [r[0] for r in replies])
        self.assertEqual(b"one file", (await self.request("GET", "/one.bin"))[2])
        self.assertEqual(b"two files", (await self.request("GET", "/two.bin"))[2])

    async def test_folder_move_cycle_rejected(self):
        self.assertEqual(201, (await self.request("MKCOL", "/a"))[0])
        self.assertEqual(201, (await self.request("MKCOL", "/a/b"))[0])
        self.assertEqual(409, (await self.request("MOVE", "/a",
                            headers={"Destination": "/a/b/a"}))[0])
        self.assertEqual(409, (await self.request("COPY", "/a",
                            headers={"Destination": "/a/b/a"}))[0])
        self.assertEqual(207, (await self.request("PROPFIND", "/a/b", headers={"Depth": "0"}))[0])

    @unittest.skipUnless(shutil.which("rclone"), "rclone not installed")
    async def test_actual_rclone_writes(self):
        # Same stable environment-defined remote format as the mount launcher.
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
        env.update(RCLONE_CONFIG_TELEDRIVE_TYPE="webdav",
                   RCLONE_CONFIG_TELEDRIVE_URL=self.base + "/",
                   RCLONE_CONFIG_TELEDRIVE_VENDOR="other",
                   RCLONE_CONFIG_TELEDRIVE_BEARER_TOKEN="test-token", NO_PROXY="127.0.0.1")
        def run(*args):
            result = subprocess.run(["rclone", "--config", os.devnull, "--retries", "1",
                                     "--low-level-retries", "1", *args],
                                    env=env, capture_output=True, timeout=25)
            if result.returncode:
                raise AssertionError(f"{args}: {result.stderr.decode(errors='replace')}")
            return result.stdout
        source = Path(self.temp.name) / "document.bin"
        source.write_bytes(b"rclone local copy data")
        await asyncio.to_thread(run, "mkdir", "TELEDRIVE:Folder")
        await asyncio.to_thread(run, "copyto", str(source), "TELEDRIVE:Folder/document.bin")
        self.assertEqual(source.read_bytes(), await asyncio.to_thread(run, "cat", "TELEDRIVE:Folder/document.bin"))
        # Server-side copy and rename/move across directories.
        await asyncio.to_thread(run, "copyto", "TELEDRIVE:Folder/document.bin", "TELEDRIVE:copy.bin")
        await asyncio.to_thread(run, "moveto", "TELEDRIVE:copy.bin", "TELEDRIVE:renamed.bin")
        self.assertEqual(source.read_bytes(), await asyncio.to_thread(run, "cat", "TELEDRIVE:renamed.bin"))
        await asyncio.to_thread(run, "deletefile", "TELEDRIVE:renamed.bin")
        await asyncio.to_thread(run, "moveto", "TELEDRIVE:Folder", "TELEDRIVE:Renamed Folder")
        await asyncio.to_thread(run, "mkdir", "TELEDRIVE:Renamed Folder/Empty")
        source.write_bytes(b"updated content")
        await asyncio.to_thread(run, "copyto", "--ignore-times", str(source), "TELEDRIVE:Renamed Folder/document.bin")
        self.assertEqual(source.read_bytes(), await asyncio.to_thread(run, "cat", "TELEDRIVE:Renamed Folder/document.bin"))
        reopened = await Vault.open(self.backend, PASSPHRASE)
        folder = reopened.lookup_child(ROOT, "Renamed Folder")
        self.assertIsNotNone(reopened.lookup_child(folder, "Empty"))
        self.assertTrue(any(node["trashed"] for node in reopened.index["nodes"].values()))
        listing = json.loads(await asyncio.to_thread(run, "lsjson", "TELEDRIVE:"))
        self.assertEqual(["Renamed Folder"], [item["Name"] for item in listing])
