"""Cloud-authoritative file catalog. Single-writer, append-only MVP."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable, Protocol

from .crypto import (
    CHUNK_SIZE, SALT_SIZE, VaultError, derive_key, index_salt,
    open_index, seal_index, seal, unseal, block_aad,
)

ROOT = "root"
Progress = Callable[[int, int, str], None]
ID_PATTERN = re.compile(r"[0-9a-f]{32}\Z")
HASH_PATTERN = re.compile(r"[0-9a-f]{64}\Z")
RESERVED = {"CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
            *(f"COM{i}" for i in "123456789¹²³"),
            *(f"LPT{i}" for i in "123456789¹²³")}


class Backend(Protocol):
    channel_id: int

    async def latest_index(self) -> tuple[int, bytes] | None: ...
    async def put_index(self, data: bytes) -> int: ...
    async def put_block(self, data: bytes) -> int: ...
    async def get_block(self, message_id: int) -> bytes: ...


def validate_name(name: str) -> str:
    if (not isinstance(name, str) or not name or name in {".", ".."}
            or name.endswith((" ", ".")) or len(name.encode("utf-16-le")) > 510
            or any(ord(c) < 32 or c in '/\\:*?"<>|' for c in name)
            or name.split(".")[0].upper() in RESERVED):
        raise VaultError("Choose a valid Windows file or folder name.")
    return name


def validate_id(value):
    return isinstance(value, str) and ID_PATTERN.fullmatch(value) is not None


def check_index(index: dict) -> None:
    """Validate decrypted data before trusting paths, IDs, or file lengths."""
    if (not isinstance(index, dict) or index.get("version") != 1
            or type(index.get("generation")) is not int or index["generation"] < 0
            or not isinstance(index.get("nodes"), dict)):
        raise VaultError("Invalid catalog format.")
    nodes = index["nodes"]
    if len(nodes) > 100_000:
        raise VaultError("Catalog has too many items.")
    siblings = set()
    for ident, node in nodes.items():
        if not validate_id(ident) or not isinstance(node, dict):
            raise VaultError("Invalid catalog item.")
        validate_name(node.get("name"))
        if node.get("kind") not in {"file", "folder"} or type(node.get("trashed")) is not bool:
            raise VaultError("Invalid catalog item type.")
        parent = node.get("parent")
        if not isinstance(parent, str) or (parent != ROOT and
                (parent not in nodes or not isinstance(nodes[parent], dict)
                 or nodes[parent].get("kind") != "folder")):
            raise VaultError("Invalid catalog parent.")
        if type(node.get("modified")) is not int or node["modified"] < 0:
            raise VaultError("Invalid catalog timestamp.")
        if not node["trashed"]:
            unique = (parent, node["name"].casefold())
            if unique in siblings:
                raise VaultError("Duplicate catalog item.")
            siblings.add(unique)
        if node["kind"] == "file":
            size = node.get("size")
            blocks = node.get("blocks")
            digest = node.get("sha256")
            if (type(size) is not int or size < 0
                    or not isinstance(blocks, list)
                    or len(blocks) != (size + CHUNK_SIZE - 1) // CHUNK_SIZE
                    or any(type(i) is not int or i <= 0 for i in blocks)
                    or len(set(blocks)) != len(blocks)
                    or not isinstance(digest, str) or not HASH_PATTERN.fullmatch(digest)):
                raise VaultError("Invalid file metadata.")
    # Detect parent cycles in linear time.
    complete = {ROOT}
    for ident in nodes:
        path = set()
        while ident not in complete:
            if ident in path:
                raise VaultError("Folder cycle in catalog.")
            path.add(ident)
            ident = nodes[ident]["parent"]
        complete.update(path)


def empty_index():
    return {"version": 1, "generation": 0, "nodes": {}}


class Vault:
    def __init__(self, backend: Backend, key: bytes, salt: bytes,
                 index: dict, head_id: int | None):
        self.backend = backend
        self.key = key
        self.salt = salt
        self.index = index
        self.head_id = head_id
        self.stale = False

    @classmethod
    async def create(cls, backend: Backend, passphrase: str):
        if await backend.latest_index() is not None:
            raise VaultError("This channel already contains a vault. Use recovery.")
        salt = os.urandom(SALT_SIZE)
        vault = cls(backend, derive_key(passphrase, salt), salt, empty_index(), None)
        await vault._commit(vault.index)
        return vault

    @classmethod
    async def open(cls, backend: Backend, passphrase: str):
        latest = await backend.latest_index()
        if latest is None:
            raise VaultError("No TeleDrive index found in this channel.")
        message_id, blob = latest
        salt = index_salt(blob)
        key = derive_key(passphrase, salt)
        index = cls._decode(backend, key, salt, blob)
        return cls(backend, key, salt, index, message_id)

    @staticmethod
    def _decode(backend, key, salt, blob):
        try:
            index = json.loads(open_index(key, salt, backend.channel_id, blob))
        except (UnicodeError, ValueError, RecursionError) as exc:
            raise VaultError("Invalid encrypted catalog.") from exc
        check_index(index)
        return index

    async def refresh(self):
        self.stale = True
        latest = await self.backend.latest_index()
        if latest is None:
            raise VaultError("The cloud index is missing.")
        message_id, blob = latest
        decoded = self._decode(self.backend, self.key, self.salt, blob)
        if decoded["generation"] < self.index["generation"]:
            raise VaultError("The cloud index appears to have rolled back.")
        self.index, self.head_id = decoded, message_id
        self.stale = False

    def _require_current(self):
        if self.stale:
            raise VaultError("Refresh the vault before making another change.")

    async def _commit(self, candidate):
        self._require_current()
        candidate = copy.deepcopy(candidate)
        candidate["generation"] = self.index["generation"] + 1
        check_index(candidate)
        payload = json.dumps(candidate, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        encrypted = seal_index(self.key, self.salt, self.backend.channel_id, payload)
        try:
            latest = await self.backend.latest_index()
            actual = latest[0] if latest else None
            if actual != self.head_id:
                raise VaultError("The vault changed elsewhere. Refresh before writing.")
            new_head = await self.backend.put_index(encrypted)
        except BaseException:
            # A transfer error can mean Telegram accepted a commit but reply was lost.
            self.stale = True
            raise
        self.index, self.head_id = candidate, new_head

    def _nodes(self):
        return self.index["nodes"]

    def item(self, ident):
        try:
            return self._nodes()[ident]
        except KeyError as exc:
            raise VaultError("Item no longer exists.") from exc

    def visible(self, ident):
        while ident != ROOT:
            node = self.item(ident)
            if node["trashed"]:
                return False
            ident = node["parent"]
        return True

    def folder(self, ident):
        if ident != ROOT and (self.item(ident)["kind"] != "folder" or not self.visible(ident)):
            raise VaultError("Folder is not available.")

    def children(self, parent=ROOT):
        self.folder(parent)
        items = [(i, n) for i, n in self._nodes().items()
                 if n["parent"] == parent and not n["trashed"]]
        return sorted(items, key=lambda pair: (pair[1]["kind"] != "folder", pair[1]["name"].casefold()))

    def trash_items(self):
        return sorted(((i, n) for i, n in self._nodes().items() if n["trashed"]),
                      key=lambda p: p[1]["name"].casefold())

    def path(self, ident):
        names = []
        while ident != ROOT:
            node = self.item(ident)
            names.append(node["name"])
            ident = node["parent"]
        return "/" + "/".join(reversed(names))

    def _available(self, parent, name, excluding=None):
        self.folder(parent)
        validate_name(name)
        if any(i != excluding and n["name"].casefold() == name.casefold()
               for i, n in self.children(parent)):
            raise VaultError("An item with that name already exists.")

    @staticmethod
    def _new_node(kind, parent, name):
        return {"kind": kind, "parent": parent, "name": name,
                "modified": int(time.time()), "trashed": False}

    async def mkdir(self, parent, name):
        self._require_current()
        self._available(parent, name)
        ident = uuid.uuid4().hex
        candidate = copy.deepcopy(self.index)
        candidate["nodes"][ident] = self._new_node("folder", parent, name)
        await self._commit(candidate)
        return ident

    async def rename(self, ident, name):
        self._require_current()
        node = self.item(ident)
        if not self.visible(ident):
            raise VaultError("Restore this item before renaming.")
        self._available(node["parent"], name, ident)
        candidate = copy.deepcopy(self.index)
        candidate["nodes"][ident].update(name=name, modified=int(time.time()))
        await self._commit(candidate)

    async def move(self, ident, parent):
        self._require_current()
        node = self.item(ident)
        if not self.visible(ident):
            raise VaultError("Restore this item before moving.")
        self._available(parent, node["name"], ident)
        ancestor = parent
        while ancestor != ROOT:
            if ancestor == ident:
                raise VaultError("Cannot move a folder into itself.")
            ancestor = self.item(ancestor)["parent"]
        candidate = copy.deepcopy(self.index)
        candidate["nodes"][ident].update(parent=parent, modified=int(time.time()))
        await self._commit(candidate)

    async def trash(self, ident):
        self._require_current()
        if not self.visible(ident):
            raise VaultError("Item is already in trash.")
        candidate = copy.deepcopy(self.index)
        candidate["nodes"][ident]["trashed"] = True
        await self._commit(candidate)

    async def restore(self, ident):
        self._require_current()
        node = self.item(ident)
        if not node["trashed"]:
            raise VaultError("Item is not in trash.")
        self._available(node["parent"], node["name"], ident)
        candidate = copy.deepcopy(self.index)
        candidate["nodes"][ident]["trashed"] = False
        await self._commit(candidate)

    async def upload(self, parent, path: Path, progress: Progress = lambda *_: None):
        self._require_current()
        path = Path(path)
        self._available(parent, path.name)
        if not path.is_file():
            raise VaultError("Select an existing regular file.")
        ident = uuid.uuid4().hex
        blocks = []
        digest = hashlib.sha256()
        done = 0
        with path.open("rb") as source:
            before = os.fstat(source.fileno())
            progress(0, before.st_size, "Uploading encrypted blocks")
            while data := source.read(CHUNK_SIZE):
                digest.update(data)
                blob = seal(self.key, data, block_aad(self.backend.channel_id, ident, len(blocks)))
                blocks.append(await self.backend.put_block(blob))
                done += len(data)
                progress(done, before.st_size, "Uploading encrypted blocks")
            after = os.fstat(source.fileno())
        if done != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns:
            raise VaultError("Source changed during upload; no file was added to the catalog.")
        candidate = copy.deepcopy(self.index)
        candidate["nodes"][ident] = self._new_node("file", parent, path.name) | {
            "size": done, "blocks": blocks, "sha256": digest.hexdigest()}
        progress(done, done, "Saving encrypted index")
        await self._commit(candidate)
        return ident

    async def download(self, ident, destination: Path, progress: Progress = lambda *_: None):
        node = self.item(ident)
        if node["kind"] != "file":
            raise VaultError("Select a file to download.")
        destination = Path(destination)
        if destination.exists() or destination.is_symlink():
            raise VaultError("Destination exists. Choose a new name to avoid overwriting.")
        fd, tmp_name = tempfile.mkstemp(prefix=".teledrive-", suffix=".part", dir=destination.parent)
        tmp = Path(tmp_name)
        digest = hashlib.sha256()
        done = 0
        try:
            with os.fdopen(fd, "wb") as target:
                progress(0, node["size"], "Downloading and verifying")
                for number, message_id in enumerate(node["blocks"]):
                    blob = await self.backend.get_block(message_id)
                    data = unseal(self.key, blob, block_aad(self.backend.channel_id, ident, number))
                    expected = min(CHUNK_SIZE, node["size"] - done)
                    if len(data) != expected:
                        raise VaultError("Unexpected block length.")
                    target.write(data)
                    digest.update(data)
                    done += len(data)
                    progress(done, node["size"], "Downloading and verifying")
                target.flush()
                os.fsync(target.fileno())
            if done != node["size"] or digest.hexdigest() != node["sha256"]:
                raise VaultError("Integrity check failed. No output file was published.")
            # Windows rename is non-overwriting; POSIX link provides the same property.
            if os.name == "nt":
                os.rename(tmp, destination)
            else:
                os.link(tmp, destination)
        finally:
            tmp.unlink(missing_ok=True)
        return destination
