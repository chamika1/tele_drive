import stat
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from teledrive.crypto import VaultError
from teledrive.source_files import (
    check_source, check_source_stat, source_call, CloudSourceUnavailable,
    OFFLINE, RECALL_ON_DATA_ACCESS, RECALL_ON_OPEN, REPARSE_POINT,
)
from teledrive.diagnostics import main
from teledrive.vault import Vault, ROOT
from test_vault import MemoryBackend, PASSPHRASE


def provider_error():
    exc = OSError("source unavailable")
    exc.winerror = 362
    return exc


class SourceTests(unittest.TestCase):
    def test_flags(self):
        for flags in (OFFLINE, RECALL_ON_DATA_ACCESS, REPARSE_POINT | RECALL_ON_OPEN):
            with self.assertRaises(CloudSourceUnavailable):
                check_source_stat(SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=flags))
        check_source_stat(SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=REPARSE_POINT))
        with self.assertRaises(VaultError):
            check_source_stat(SimpleNamespace(st_mode=stat.S_IFLNK, st_file_attributes=0))

    def test_precise_error(self):
        with self.assertRaises(CloudSourceUnavailable):
            source_call(lambda: (_ for _ in ()).throw(provider_error()))
        original = OSError("unrelated")
        with self.assertRaises(OSError) as raised:
            source_call(lambda: (_ for _ in ()).throw(original))
        self.assertIs(raised.exception, original)

    def test_readonly_diagnostics(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.txt"
            path.write_bytes(b"example")
            self.assertEqual(7, check_source(path).st_size)
            with patch("builtins.print"):
                self.assertEqual(0, main([str(path)]))
                self.assertEqual(1, main([str(path.parent / "missing")]))
            self.assertEqual(b"example", path.read_bytes())


class SourceUploadTests(unittest.IsolatedAsyncioTestCase):
    async def test_offline_source_never_publishes_and_retry_works(self):
        backend = MemoryBackend()
        vault = await Vault.create(backend, PASSPHRASE)
        previous = await backend.latest_index()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "data.txt"
            path.write_bytes(b"example")
            with patch("teledrive.vault.check_source", side_effect=CloudSourceUnavailable("offline")):
                with self.assertRaises(CloudSourceUnavailable):
                    await vault.upload(ROOT, path)
            self.assertEqual(previous, await backend.latest_index())
            self.assertEqual(1, len(backend.messages))
            with patch("pathlib.Path.open", side_effect=provider_error()):
                with self.assertRaises(CloudSourceUnavailable):
                    await vault.upload(ROOT, path)
            self.assertEqual(previous, await backend.latest_index())
            ident = await vault.upload(ROOT, path)
            self.assertEqual(ident, (await Vault.open(backend, PASSPHRASE)).lookup_child(ROOT, "data.txt"))
            self.assertEqual(b"example", path.read_bytes())

    async def test_mid_read_failure_does_not_publish(self):
        backend = MemoryBackend()
        vault = await Vault.create(backend, PASSPHRASE)
        prior = await backend.latest_index()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "source.bin"
            path.write_bytes(b"12345678more")
            real_call = source_call
            def call(operation, *args):
                if getattr(operation, "__name__", "") == "read" and len(backend.messages) > 1:
                    return real_call(lambda: (_ for _ in ()).throw(provider_error()))
                return real_call(operation, *args)
            with patch("teledrive.vault.CHUNK_SIZE", 8), patch("teledrive.vault.source_call", side_effect=call):
                with self.assertRaises(CloudSourceUnavailable):
                    await vault.upload(ROOT, path)
            self.assertEqual(prior, await backend.latest_index())
            self.assertIsNone(vault.lookup_child(ROOT, "source.bin"))
            self.assertEqual(b"12345678more", path.read_bytes())
