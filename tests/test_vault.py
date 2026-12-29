import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from teledrive.crypto import VaultError, index_salt, index_version, derive_key, open_index, seal_index
from teledrive.vault import ROOT, Vault, validate_name, check_index

PASSPHRASE = "test-only passphrase for unittest"


class MemoryBackend:
    channel_id = 123456
    def __init__(self):
        self.messages = []
        self.fail_block = False
        self.lose_ack = False

    async def latest_index(self):
        for n, (kind, data) in reversed(list(enumerate(self.messages, 1))):
            if kind == "index":
                return n, data
        return None

    async def put_index(self, data):
        self.messages.append(("index", data))
        if self.lose_ack:
            self.lose_ack = False
            raise OSError("lost acknowledgment")
        return len(self.messages)

    async def put_block(self, data):
        if self.fail_block:
            raise OSError("network error")
        self.messages.append(("block", data))
        return len(self.messages)

    async def get_block(self, message_id):
        kind, data = self.messages[message_id - 1]
        if kind != "block":
            raise VaultError("wrong message")
        return data


class VaultTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.backend = MemoryBackend()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.vault = await Vault.create(self.backend, PASSPHRASE)

    async def asyncTearDown(self):
        self.tmp.cleanup()

    def file(self, name="report.txt", payload=b"private information"):
        path = self.dir / name
        path.write_bytes(payload)
        return path

    async def test_encrypted_upload_and_recovery_multiblock(self):
        with patch("teledrive.vault.CHUNK_SIZE", 8):
            source = self.file(payload=b"secret payload in many blocks")
            folder = await self.vault.mkdir(ROOT, "Confidential Folder")
            ident = await self.vault.upload(folder, source)
            node = self.vault.item(ident)
            self.assertEqual(4, len(node["blocks"]))
            for _, encrypted in self.backend.messages:
                for value in (b"secret payload", b"report.txt", b"Confidential Folder"):
                    self.assertNotIn(value, encrypted)
            reopened = await Vault.open(self.backend, PASSPHRASE)
            self.assertEqual("/Confidential Folder/report.txt", reopened.path(ident))
            result = self.dir / "recovered.txt"
            await reopened.download(ident, result)
            self.assertEqual(source.read_bytes(), result.read_bytes())

    async def test_empty_file(self):
        ident = await self.vault.upload(ROOT, self.file(payload=b""))
        self.assertEqual([], self.vault.item(ident)["blocks"])
        output = self.dir / "empty-copy"
        await self.vault.download(ident, output)
        self.assertEqual(b"", output.read_bytes())

    async def test_tamper_does_not_publish_partial_file(self):
        ident = await self.vault.upload(ROOT, self.file())
        block = self.vault.item(ident)["blocks"][0] - 1
        data = self.backend.messages[block][1]
        self.backend.messages[block] = ("block", data[:-1] + bytes([data[-1] ^ 1]))
        out = self.dir / "output.txt"
        with self.assertRaises(VaultError):
            await self.vault.download(ident, out)
        self.assertFalse(out.exists())
        self.assertFalse(list(self.dir.glob(".teledrive-*")))

    async def test_swapped_valid_ciphertext_fails_binding(self):
        first = await self.vault.upload(ROOT, self.file("first.txt", b"AAAA"))
        second = await self.vault.upload(ROOT, self.file("second.txt", b"BBBB"))
        a = self.vault.item(first)["blocks"][0] - 1
        b = self.vault.item(second)["blocks"][0] - 1
        self.backend.messages[a] = self.backend.messages[b]
        with self.assertRaises(VaultError):
            await self.vault.download(first, self.dir / "out")

    async def test_wrong_passphrase(self):
        with self.assertRaises(VaultError):
            await Vault.open(self.backend, "wrong password")

    async def test_existing_destination_not_overwritten(self):
        ident = await self.vault.upload(ROOT, self.file())
        out = self.file("other.txt", b"existing")
        with self.assertRaises(VaultError):
            await self.vault.download(ident, out)
        self.assertEqual(b"existing", out.read_bytes())

    async def test_folder_lifecycle(self):
        first = await self.vault.mkdir(ROOT, "First")
        second = await self.vault.mkdir(ROOT, "Second")
        ident = await self.vault.upload(first, self.file())
        await self.vault.rename(ident, "renamed.txt")
        await self.vault.move(ident, second)
        self.assertEqual("/Second/renamed.txt", self.vault.path(ident))
        await self.vault.trash(second)
        self.assertFalse(self.vault.visible(ident))
        await self.vault.restore(second)
        self.assertTrue(self.vault.visible(ident))
        self.assertEqual("renamed.txt", self.vault.children(second)[0][1]["name"])

    async def test_duplicates_and_cycle(self):
        first = await self.vault.mkdir(ROOT, "First")
        second = await self.vault.mkdir(first, "Second")
        with self.assertRaises(VaultError):
            await self.vault.mkdir(ROOT, "first")
        with self.assertRaises(VaultError):
            await self.vault.move(first, second)
        with self.assertRaises(VaultError):
            await self.vault.mkdir(first, "CON.txt")
        with self.assertRaises(VaultError):
            await self.vault.rename(second, "..")

    async def test_restore_name_collision(self):
        first = await self.vault.mkdir(ROOT, "Folder")
        await self.vault.trash(first)
        await self.vault.mkdir(ROOT, "folder")
        with self.assertRaises(VaultError):
            await self.vault.restore(first)

    async def test_interrupted_upload_does_not_catalog_file(self):
        self.backend.fail_block = True
        with self.assertRaises(OSError):
            await self.vault.upload(ROOT, self.file())
        self.assertEqual([], self.vault.children())

    async def test_uncertain_commit_must_refresh(self):
        self.backend.lose_ack = True
        with self.assertRaises(OSError):
            await self.vault.mkdir(ROOT, "maybe saved")
        self.assertTrue(self.vault.stale)
        with self.assertRaises(VaultError):
            await self.vault.mkdir(ROOT, "blocked")
        await self.vault.refresh()
        self.assertEqual("maybe saved", self.vault.children()[0][1]["name"])

    async def test_conflict_requires_refresh(self):
        other = await Vault.open(self.backend, PASSPHRASE)
        await other.mkdir(ROOT, "other")
        with self.assertRaises(VaultError):
            await self.vault.mkdir(ROOT, "mine")
        await self.vault.refresh()
        await self.vault.mkdir(ROOT, "mine")
        self.assertEqual({"other", "mine"}, {n["name"] for _, n in self.vault.children()})

    async def test_corrupt_newest_index_no_silent_fallback(self):
        await self.vault.mkdir(ROOT, "latest")
        data = self.backend.messages[-1][1]
        self.backend.messages[-1] = ("index", data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaises(VaultError):
            await Vault.open(self.backend, PASSPHRASE)

    async def test_create_refuses_existing(self):
        with self.assertRaises(VaultError):
            await Vault.create(self.backend, PASSPHRASE)

    async def test_cloud_rollback_detection_during_session(self):
        await self.vault.mkdir(ROOT, "folder")
        self.backend.messages.pop()
        with self.assertRaises(VaultError):
            await self.vault.refresh()

    async def test_manifest_bound_to_channel(self):
        _, data = await self.backend.latest_index()
        salt = index_salt(data)
        key = derive_key(PASSPHRASE, salt, index_version(data))
        self.assertTrue(open_index(key, salt, self.backend.channel_id, data))
        with self.assertRaises(VaultError):
            open_index(key, salt, 99999, data)

    async def test_malformed_catalog(self):
        folder = await self.vault.mkdir(ROOT, "folder")
        bad = copy.deepcopy(self.vault.index)
        bad["nodes"][folder]["parent"] = folder
        with self.assertRaises(VaultError):
            check_index(bad)


class NameTests(unittest.TestCase):
    def test_names(self):
        for invalid in ("", ".", "..", "file/one", "a\\b", "a:b", "NUL", "COM1.txt", "x. ", "bad\n"):
            with self.subTest(invalid=invalid), self.assertRaises(VaultError):
                validate_name(invalid)
        self.assertEqual("සිංහල.txt", validate_name("සිංහල.txt"))
        self.assertEqual("photo 1.jpg", validate_name("photo 1.jpg"))


if __name__ == "__main__":
    unittest.main()
