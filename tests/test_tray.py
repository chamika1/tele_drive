"""Controller policies tested without Windows, live credentials or a real mount."""
import asyncio
import os
import threading
import unittest
from unittest.mock import AsyncMock, patch

from teledrive.crypto import VaultError
from teledrive.mount import MountLost, rclone_environment, validate_drive
from teledrive.tray import supervise


class MountPolicyTests(unittest.TestCase):
    def test_drive_validation(self):
        self.assertEqual("T:", validate_drive(""))
        self.assertEqual("Z:", validate_drive("z:"))
        for value in ("C:", "T:/", "T: command", "a", "Z:foo"):
            with self.assertRaises(VaultError):
                validate_drive(value)

    def test_environment_is_local_and_isolated(self):
        with patch.dict(os.environ, {"RCLONE_RC": "true", "RCLONE_CONFIG_OTHER_TYPE": "ftp",
                                     "HTTP_PROXY": "http://example.invalid", "https_proxy": "bad"}):
            env = rclone_environment(23456, "ephemeral")
        self.assertEqual("http://127.0.0.1:23456/", env["RCLONE_CONFIG_TELEDRIVE_URL"])
        self.assertEqual("ephemeral", env["RCLONE_CONFIG_TELEDRIVE_BEARER_TOKEN"])
        self.assertNotIn("RCLONE_RC", env)
        self.assertNotIn("RCLONE_CONFIG_OTHER_TYPE", env)
        self.assertNotIn("HTTP_PROXY", env)
        self.assertNotIn("https_proxy", env)


class ReconnectTests(unittest.IsolatedAsyncioTestCase):
    async def test_reconnect_bounded(self):
        runner = AsyncMock(side_effect=[MountLost("lost"), ConnectionError("offline"), None])
        events = []
        with patch("teledrive.tray.asyncio.sleep", new_callable=AsyncMock):
            await supervise("T:", True, "dummy", threading.Event(),
                            lambda *event: events.append(event), runner=runner)
        self.assertEqual(runner.await_count, 3)
        self.assertEqual(len(events), 2)
        self.assertTrue(all(event[0] == "state" for event in events))

    async def test_integrity_and_auth_errors_not_retried(self):
        runner = AsyncMock(side_effect=VaultError("Wrong passphrase or damaged catalog."))
        with self.assertRaises(VaultError):
            await supervise("T:", True, "dummy", threading.Event(), lambda *_: None, runner=runner)
        runner.assert_awaited_once()

    async def test_user_stop_prevents_retry(self):
        stop = threading.Event()
        async def runner(*args, **kwargs):
            stop.set()
            raise MountLost("lost")
        await supervise("T:", True, "dummy", stop, lambda *_: self.fail("Unexpected retry"), runner=runner)

    async def test_retry_disabled(self):
        runner = AsyncMock(side_effect=MountLost("lost"))
        with self.assertRaises(MountLost):
            await supervise("T:", True, "dummy", threading.Event(), lambda *_: None, retry=False, runner=runner)
        runner.assert_awaited_once()

    async def test_retry_exhausted(self):
        runner = AsyncMock(side_effect=MountLost("lost"))
        with patch("teledrive.tray.asyncio.sleep", new_callable=AsyncMock):
            with self.assertRaises(MountLost):
                await supervise("T:", True, "dummy", threading.Event(), lambda *_: None, runner=runner)
        self.assertEqual(4, runner.await_count)
