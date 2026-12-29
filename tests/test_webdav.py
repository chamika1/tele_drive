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

from teledrive.vault import Vault, ROOT
from teledrive.webdav import DAVServer, byte_range, MAX_CLIENTS
from test_vault import MemoryBackend, PASSPHRASE


class DAVTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.backend = MemoryBackend()
        self.vault = await Vault.create(self.backend, PASSPHRASE)
        self.temp = tempfile.TemporaryDirectory()
        self.data = b"abcdefghijklmnopqrstuvwxyz"
        path = Path(self.temp.name) / "example file.txt"
        path.write_bytes(self.data)
        self.block_patch = patch("teledrive.vault.CHUNK_SIZE", 8)
        self.dav_patch = patch("teledrive.webdav.CHUNK_SIZE", 8)
        self.block_patch.start()
        self.dav_patch.start()
        try:
            await self.vault.upload(ROOT, path)
            self.server = DAVServer(self.vault, asyncio.get_running_loop(), "test-token")
            self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
            self.thread.start()
        except Exception:
            self.block_patch.stop()
            self.dav_patch.stop()
            self.temp.cleanup()
            raise

    async def asyncTearDown(self):
        await asyncio.to_thread(self.server.shutdown)
        self.server.server_close()
        self.thread.join()
        self.block_patch.stop()
        self.dav_patch.stop()
        self.temp.cleanup()

    async def request(self, method, path, headers=None, auth=True):
        url = f"http://127.0.0.1:{self.server.server_port}{path}"
        headers = headers or {}
        if auth:
            headers["Authorization"] = "Bearer test-token"
        def go():
            try:
                with urlopen(Request(url, method=method, headers=headers), timeout=5) as response:
                    return response.status, response.headers, response.read()
            except HTTPError as exc:
                return exc.code, exc.headers, exc.read()
        return await asyncio.to_thread(go)

    async def test_requires_auth(self):
        status, _, _ = await self.request("GET", "/example%20file.txt", auth=False)
        self.assertEqual(401, status)

    async def test_wrong_token_and_host(self):
        status, _, _ = await self.request("GET", "/example%20file.txt", {"Authorization": "Bearer invalid"}, auth=False)
        self.assertEqual(401, status)
        status, _, _ = await self.request("OPTIONS", "/", {"Host": "not-loopback"})
        self.assertEqual(400, status)

    async def test_bounded_worker_capacity(self):
        # Exercise overload handling deterministically without flooding sockets.
        for _ in range(MAX_CLIENTS):
            self.assertTrue(self.server.slots.acquire(blocking=False))
        try:
            status, _, _ = await self.request("OPTIONS", "/")
            self.assertEqual(503, status)
        finally:
            for _ in range(MAX_CLIENTS):
                self.server.slots.release()
        status, _, _ = await self.request("OPTIONS", "/")
        self.assertEqual(200, status)

    async def test_oversize_request_metadata(self):
        status, _, _ = await self.request("PROPFIND", "/", {"Content-Length": "100000"})
        self.assertEqual(413, status)

    async def test_depth_one_lists_file(self):
        status, _, data = await self.request("PROPFIND", "/", {"Depth": "1"})
        self.assertEqual(207, status)
        self.assertIn(b"/example%20file.txt", data)
        self.assertIn(b"<d:getcontentlength>26", data)

    async def test_get_full_and_partial(self):
        status, _, data = await self.request("GET", "/example%20file.txt")
        self.assertEqual((200, self.data), (status, data))
        status, headers, data = await self.request("GET", "/example%20file.txt", {"Range": "bytes=6-17"})
        self.assertEqual(206, status)
        self.assertEqual("bytes 6-17/26", headers["Content-Range"])
        self.assertEqual(self.data[6:18], data)

    async def test_head_and_invalid_range(self):
        status, headers, data = await self.request("HEAD", "/example%20file.txt")
        self.assertEqual((200, "26", b""), (status, headers["Content-Length"], data))
        status, _, _ = await self.request("GET", "/example%20file.txt", {"Range": "bytes=99-100"})
        self.assertEqual(416, status)

    @unittest.skipUnless(shutil.which("rclone"), "rclone is not installed")
    async def test_rclone_backend_integration(self):
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
        env.update(RCLONE_WEBDAV_URL=f"http://127.0.0.1:{self.server.server_port}/",
                   RCLONE_WEBDAV_VENDOR="other", RCLONE_WEBDAV_BEARER_TOKEN="test-token",
                   NO_PROXY="127.0.0.1")
        def run(*args):
            result = subprocess.run(["rclone", "--config", os.devnull, *args],
                                    env=env, capture_output=True, timeout=15)
            if result.returncode:
                raise AssertionError(result.stderr.decode(errors="replace"))
            return result.stdout
        listed = json.loads(await asyncio.to_thread(run, "lsjson", ":webdav:"))
        self.assertEqual(["example file.txt"], [entry["Name"] for entry in listed])
        actual = await asyncio.to_thread(run, "cat", ":webdav:example file.txt")
        self.assertEqual(self.data, actual)
        partial = await asyncio.to_thread(run, "cat", ":webdav:example file.txt", "--offset", "6", "--count", "12")
        self.assertEqual(self.data[6:18], partial)

    async def test_no_write(self):
        for method in ("PUT", "DELETE", "MOVE", "MKCOL"):
            status, _, _ = await self.request(method, "/example%20file.txt")
            self.assertEqual(405, status)

    async def test_no_traversal_or_missing_path(self):
        for path in ("/%2e%2e/example%20file.txt", "/missing.txt", "/example%20file.txt/sub"):
            status, _, _ = await self.request("GET", path)
            self.assertEqual(404, status)


class RangeTests(unittest.TestCase):
    def test_ranges(self):
        self.assertEqual((5, 9), byte_range("bytes=5-", 10))
        self.assertEqual((7, 9), byte_range("bytes=-3", 10))
        self.assertEqual((0, 9), byte_range("bytes=0-99", 10))
        for header in ("bytes=-0", "bytes=10-", "bytes=5-2", "bytes=0-2,4-5"):
            with self.assertRaises(ValueError):
                byte_range(header, 10)
