"""Defensive regressions using only in-memory data and local temporary files."""
import copy
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import warnings

from teledrive.backend import TelegramBackend, BLOCK_TAG, make_client
from teledrive.checkpoint import Head, require_forward
from teledrive.config import LocalCheckpoint, dpapi, validate_config, MAX_PROTECTED_FILE
from teledrive.crypto import VaultError, seal_index, derive_key, domain_key, index_version, seal, block_aad
from teledrive.setup import secure_prompt
from teledrive.vault import ROOT, Vault, check_index, validate_name, MAX_DEPTH
from test_vault import MemoryBackend, PASSPHRASE


class MemoryCheckpoint:
    def __init__(self):
        self.head = None
        self.failure = False

    def load(self):
        return self.head

    def save(self, head):
        if self.failure:
            raise OSError("simulated checkpoint disk error")
        require_forward(self.head, head)
        self.head = head


class CatalogSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.backend = MemoryBackend()
        self.checkpoint = MemoryCheckpoint()
        self.vault = await Vault.create(self.backend, PASSPHRASE, self.checkpoint)

    async def test_legacy_v1_vault_read_and_write_compatibility(self):
        legacy = MemoryBackend()
        salt = b"\x01" * 16  # deterministic local test fixture
        key = derive_key(PASSPHRASE, salt, 1)
        ident = "a" * 32
        payload = b"legacy vault file"
        block = await legacy.put_block(seal(key, payload, block_aad(legacy.channel_id, ident, 0, 1)))
        index = {"version": 1, "generation": 1, "nodes": {ident: {
            "kind": "file", "parent": ROOT, "name": "legacy.txt",
            "modified": 1, "trashed": False, "size": len(payload),
            "blocks": [block], "sha256": hashlib.sha256(payload).hexdigest()
        }}}
        await legacy.put_index(seal_index(key, salt, legacy.channel_id,
                                           json.dumps(index).encode(), 1))
        reopened = await Vault.open(legacy, PASSPHRASE)
        self.assertEqual(1, reopened.format_version)
        with tempfile.TemporaryDirectory() as tmp:
            destination = Path(tmp) / "recovered"
            await reopened.download(ident, destination)
            self.assertEqual(payload, destination.read_bytes())
        await reopened.rename(ident, "renamed.txt")
        _, latest = await legacy.latest_index()
        self.assertEqual(1, index_version(latest))

    async def test_new_vault_uses_independent_encryption_domains(self):
        _, blob = await self.backend.latest_index()
        self.assertEqual(2, index_version(blob))
        self.assertEqual(2, self.vault.format_version)
        self.assertNotEqual(domain_key(self.vault.key, 2, b"catalog"), self.vault.block_key)
        self.assertNotEqual(self.vault.key, self.vault.block_key)

    async def test_reopened_vault_rejects_rollback(self):
        await self.vault.mkdir(ROOT, "Latest")
        previous = self.checkpoint.head
        self.backend.messages.pop()
        with self.assertRaises(VaultError):
            await Vault.open(self.backend, PASSPHRASE, self.checkpoint)
        self.assertEqual(previous, self.checkpoint.head)

    async def test_same_generation_different_head_rejected(self):
        await self.vault.mkdir(ROOT, "Latest")
        blob = self.backend.messages[-1][1]
        await self.backend.put_index(blob)
        with self.assertRaises(VaultError):
            await Vault.open(self.backend, PASSPHRASE, self.checkpoint)

    async def test_edited_current_index_blocks_new_writes(self):
        index = copy.deepcopy(self.vault.index)
        changed_blob = seal_index(self.vault.key, self.vault.salt, self.backend.channel_id,
                                  json.dumps(index).encode(), self.vault.format_version)
        self.backend.messages[-1] = ("index", changed_blob)
        count = len(self.backend.messages)
        with self.assertRaises(VaultError):
            await self.vault.mkdir(ROOT, "unsafe")
        self.assertTrue(self.vault.stale)
        self.assertEqual(count, len(self.backend.messages))

    async def test_checkpoint_loss_during_commit_fails_closed(self):
        self.checkpoint.failure = True
        with self.assertRaises(OSError):
            await self.vault.mkdir(ROOT, "May be committed")
        self.assertTrue(self.vault.stale)
        self.checkpoint.failure = False
        await self.vault.refresh()
        self.assertEqual("May be committed", self.vault.children()[0][1]["name"])
        self.assertEqual(self.vault.head, self.checkpoint.head)

    async def test_checkpoint_refuses_recreate_after_catalog_deleted(self):
        self.backend.messages.clear()
        with self.assertRaises(VaultError):
            await Vault.create(self.backend, PASSPHRASE, self.checkpoint)
        self.assertEqual([], self.backend.messages)

    async def test_wrong_passphrase_does_not_change_receipt(self):
        previous = self.checkpoint.head
        with self.assertRaises(VaultError):
            await Vault.open(self.backend, "not the passphrase", self.checkpoint)
        self.assertEqual(previous, self.checkpoint.head)

    async def test_duplicate_json_keys_are_rejected(self):
        wire = seal_index(self.vault.key, self.vault.salt, self.backend.channel_id,
                          b'{"version":1,"generation":2,"generation":3,"nodes":{}}', self.vault.format_version)
        await self.backend.put_index(wire)
        with self.assertRaises(VaultError):
            await self.vault.refresh()

    async def test_same_generation_modified_data_rejected_after_restart(self):
        index = copy.deepcopy(self.vault.index)
        blob = seal_index(self.vault.key, self.vault.salt, self.backend.channel_id,
                          json.dumps(index).encode(), self.vault.format_version)
        self.backend.messages[-1] = ("index", blob)
        with self.assertRaises(VaultError):
            await Vault.open(self.backend, PASSPHRASE, self.checkpoint)

    async def test_symlink_upload_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            source = base / "original.txt"
            source.write_bytes(b"example")
            link = base / "shortcut.txt"
            try:
                link.symlink_to(source)
            except (OSError, NotImplementedError):
                self.skipTest("Symlink creation not available.")
            with self.assertRaises(VaultError):
                await self.vault.upload(ROOT, link)
            self.assertEqual([], self.vault.children())


class InputSecurityTests(unittest.TestCase):
    def test_invalid_names(self):
        for name in ("CON .txt", "bad\u202e.txt", "bad\u2066", "\ud800", "x" * 256):
            with self.subTest(name=repr(name)), self.assertRaises(VaultError):
                validate_name(name)
        self.assertEqual("සිංහල.txt", validate_name("සිංහල.txt"))

    def test_invalid_metadata_types_and_timestamp(self):
        for index in (
            {"version": True, "generation": 1, "nodes": {}},
            {"version": 1, "generation": 2**63, "nodes": {}},
            {"version": 1, "generation": 1, "nodes": {"a"*32: {
                "parent": ROOT, "kind": "folder", "name": "x",
                "trashed": False, "modified": 10**100}}},
        ):
            with self.assertRaises(VaultError):
                check_index(index)

    def test_catalog_depth_limit(self):
        nodes = {}
        parent = ROOT
        for i in range(MAX_DEPTH + 1):
            ident = f"{i:032x}"
            nodes[ident] = {"name": "subfolder", "kind": "folder", "parent": parent,
                            "modified": 1, "trashed": False}
            parent = ident
        with self.assertRaises(VaultError):
            check_index({"version": 1, "generation": 1, "nodes": nodes})

    def test_config_strict_validation(self):
        good = {"version": 1, "api_id": 123, "api_hash": "a"*32,
                "user_id": 100, "channel_id": 200, "access_hash": -234,
                "session": "1" + "A"*350}
        self.assertEqual(good, validate_config(good))
        for key, value in (("api_id", 0), ("api_hash", "bad"), ("user_id", True),
                           ("channel_id", -1), ("session", "a\nb"), ("session", "A"*4097)):
            with self.subTest(key=key), self.assertRaises(VaultError):
                validate_config(good | {key: value})

    def test_getpass_rejects_echo_fallback(self):
        import getpass
        def echo_fallback(*_):
            warnings.warn("no secure prompt", getpass.GetPassWarning)
            return "should never return"
        with patch("teledrive.setup.getpass.getpass", side_effect=echo_fallback):
            with self.assertRaises(VaultError):
                secure_prompt("test:")

    def test_checkpoint_persists_and_rejects_older_head(self):
        with tempfile.TemporaryDirectory() as tmp:
            # This checks the file adapter, NOT actual Windows DPAPI security.
            with patch("teledrive.config.data_dir", return_value=Path(tmp)), patch(
                    "teledrive.config.dpapi", side_effect=lambda data, decrypt=False: data):
                first = Head(1, 1, "a"*32, "b"*64)
                second = Head(2, 2, "a"*32, "c"*64)
                store = LocalCheckpoint(12, 34)
                store.save(first)
                store.save(second)
                reopened = LocalCheckpoint(12, 34)
                self.assertEqual(second, reopened.load())
                with self.assertRaises(VaultError):
                    reopened.save(first)
                reopened.path.write_bytes(b"x" * (MAX_PROTECTED_FILE + 1))
                with self.assertRaises(VaultError):
                    reopened.load()

    @unittest.skipUnless(os.name == "nt", "Windows DPAPI integration requires Windows")
    def test_windows_dpapi_roundtrip(self):
        plaintext = b"temporary test data"
        encrypted = dpapi(plaintext)
        self.assertNotEqual(plaintext, encrypted)
        self.assertEqual(plaintext, dpapi(encrypted, decrypt=True))


class FakeClient:
    def __init__(self):
        self.channel = SimpleNamespace(id=42, broadcast=True, creator=True, username=None, usernames=[])
        self.sent = 0
        self.downloaded = 0

    async def get_entity(self, peer):
        return self.channel

    async def send_file(self, *args, **kwargs):
        self.sent += 1
        return SimpleNamespace(id=1)

    async def download_media(self, *args, **kwargs):
        self.downloaded += 1
        return b"test"


class TransportSecurityTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = FakeClient()
        self.backend = TelegramBackend(self.client, SimpleNamespace(channel_id=42))

    async def test_real_telethon_constructor_offline(self):
        try:
            import telethon
        except ImportError:
            self.skipTest("Telethon not installed")
        client = make_client(12345, "a" * 32)
        self.assertFalse(client.is_connected())
        self.assertIsInstance(client.session, telethon.sessions.StringSession)
        await client.disconnect()

    async def test_transport_passes_byte_progress_callback(self):
        events = []
        async def send(*args, **kwargs):
            callback = kwargs["progress_callback"]
            callback(3, 6)
            callback(6, 6)
            return SimpleNamespace(id=17)
        with patch.object(self.client, "send_file", side_effect=send):
            self.assertEqual(17, await self.backend.put_block_with_progress(
                b"cipher", lambda a, b: events.append((a, b))))
        self.assertEqual([(3, 6), (6, 6)], events)

    async def test_channel_change_blocks_upload(self):
        await self.backend.ensure_private()
        self.client.channel.username = "public"
        with self.assertRaises(VaultError):
            await self.backend.put_block(b"encrypted")
        self.assertEqual(0, self.client.sent)

    async def test_channel_identity_and_ownership_checked(self):
        for changes in ({"creator": False}, {"id": 43}, {"broadcast": False},
                        {"usernames": [SimpleNamespace(active=True)]}):
            self.client.channel = SimpleNamespace(
                **({"id": 42, "creator": True, "broadcast": True, "username": None, "usernames": []}
                   | changes))
            with self.assertRaises(VaultError):
                await self.backend.ensure_private()

    async def test_document_size_checked_before_download(self):
        msg = SimpleNamespace(message=BLOCK_TAG, document=SimpleNamespace(size=100))
        with self.assertRaises(VaultError):
            await self.backend._get_document(msg, BLOCK_TAG, 10)
        self.assertEqual(0, self.client.downloaded)
