"""Cloud-authoritative file catalog. Single-writer, append-only MVP."""
from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
import tempfile
import time
import uuid
from pathlib import Path
from typing import Callable, Protocol

from .crypto import (
    CHUNK_SIZE, SALT_SIZE, AEAD_OVERHEAD, CURRENT_FORMAT, VaultError, derive_key, domain_key,
    index_salt, index_version, open_index, seal_index, seal, unseal, block_aad,
)

from .checkpoint import Checkpoint, Head, MAX_COUNTER, require_forward
from .source_files import check_source, check_source_stat, source_call

ROOT = "root"
MAX_TIMESTAMP = 4102444800  # 2100-01-01 UTC; supported by Windows datetime
MAX_DEPTH = 128
BIDI_CONTROLS = frozenset("\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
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
    try:
        valid_length = isinstance(name, str) and len(name.encode("utf-16-le")) <= 510
    except UnicodeError:
        valid_length = False
    if (not valid_length or not name or name in {".", ".."}
            or name.endswith((" ", "."))
            or any(ord(c) < 32 or c in '/\\:*?"<>|' or c in BIDI_CONTROLS for c in name)
            or name.split(".")[0].rstrip(" ").upper() in RESERVED):
        raise VaultError("Choose a valid Windows file or folder name.")
    return name


def validate_id(value):
    return isinstance(value, str) and ID_PATTERN.fullmatch(value) is not None


def check_index(index: dict) -> None:
    """Validate decrypted data before trusting paths, IDs, or file lengths."""
    if (not isinstance(index, dict) or type(index.get("version")) is not int or index["version"] != 1
            or type(index.get("generation")) is not int or not 0 <= index["generation"] <= MAX_COUNTER
            or not isinstance(index.get("nodes"), dict)):
        raise VaultError("Invalid catalog format.")
    nodes = index["nodes"]
    if len(nodes) > 100_000:
        raise VaultError("Catalog has too many items.")
    siblings = set()
    all_blocks = set()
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
        if type(node.get("modified")) is not int or not 0 <= node["modified"] <= MAX_TIMESTAMP:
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
                    or any(type(i) is not int or not 1 <= i <= MAX_COUNTER for i in blocks)
                    or len(set(blocks)) != len(blocks) or any(i in all_blocks for i in blocks)
                    or not isinstance(digest, str) or not HASH_PATTERN.fullmatch(digest)):
                raise VaultError("Invalid file metadata.")
            all_blocks.update(blocks)
    # Linear-time ancestry validation with a bound on expensive nested lookups.
    depths = {ROOT: 0}
    for ident in nodes:
        path = []
        seen = set()
        while ident not in depths:
            if ident in seen:
                raise VaultError("Folder cycle in catalog.")
            path.append(ident)
            seen.add(ident)
            if len(path) > MAX_DEPTH:
                raise VaultError("Folder depth exceeds the security limit.")
            ident = nodes[ident]["parent"]
        depth = depths[ident]
        for child in reversed(path):
            depth += 1
            if depth > MAX_DEPTH:
                raise VaultError("Folder depth exceeds the security limit.")
            depths[child] = depth


def empty_index():
    return {"version": 1, "generation": 0, "nodes": {}}


def _unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key")
        obj[key] = value
    return obj


def _reject_constant(_):
    raise ValueError("invalid JSON constant")


class Vault:
    def __init__(self, backend: Backend, key: bytes, salt: bytes,
                 index: dict, head: Head | None, checkpoint: Checkpoint | None = None,
                 format_version: int = CURRENT_FORMAT):
        self.backend = backend
        self.key = key
        self.format_version = format_version
        self.block_key = domain_key(key, format_version, b"blocks")
        self.salt = salt
        self.index = index
        self.head = head
        self.checkpoint = checkpoint
        self.stale = False

    @property
    def head_id(self):
        return self.head.message_id if self.head is not None else None

    @staticmethod
    def _receipt(index, message_id, salt, blob):
        return Head(index["generation"], message_id, salt.hex(), hashlib.sha256(blob).hexdigest())

    def _remember(self, head):
        require_forward(self.head, head)
        if self.checkpoint is not None:
            require_forward(self.checkpoint.load(), head)
            self.checkpoint.save(head)

    @classmethod
    async def create(cls, backend: Backend, passphrase: str, checkpoint: Checkpoint | None = None):
        if checkpoint is not None and checkpoint.load() is not None:
            raise VaultError("A trusted vault already exists here. Refusing to overwrite history.")
        if await backend.latest_index() is not None:
            raise VaultError("This channel already contains a vault. Use recovery.")
        salt = os.urandom(SALT_SIZE)
        vault = cls(backend, derive_key(passphrase, salt, CURRENT_FORMAT), salt,
                    empty_index(), None, checkpoint, CURRENT_FORMAT)
        await vault._commit(vault.index)
        return vault

    @classmethod
    async def open(cls, backend: Backend, passphrase: str, checkpoint: Checkpoint | None = None):
        latest = await backend.latest_index()
        if latest is None:
            raise VaultError("No TeleDrive index found in this channel.")
        message_id, blob = latest
        salt = index_salt(blob)
        version = index_version(blob)
        key = derive_key(passphrase, salt, version)
        index = cls._decode(backend, key, salt, blob)
        head = cls._receipt(index, message_id, salt, blob)
        vault = cls(backend, key, salt, index, None, checkpoint, version)
        vault._remember(head)
        vault.head = head
        return vault

    @staticmethod
    def _decode(backend, key, salt, blob):
        try:
            index = json.loads(open_index(key, salt, backend.channel_id, blob),
                               object_pairs_hook=_unique_object, parse_constant=_reject_constant)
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
        if index_version(blob) != self.format_version:
            raise VaultError("Vault encryption format changed unexpectedly.")
        decoded = self._decode(self.backend, self.key, self.salt, blob)
        head = self._receipt(decoded, message_id, self.salt, blob)
        self._remember(head)
        self.index, self.head = decoded, head
        self.stale = False

    def _require_current(self):
        if self.stale:
            raise VaultError("Refresh the vault before making another change.")

    async def _verify_cloud_head(self):
        latest = await self.backend.latest_index()
        if self.head is None:
            if latest is not None:
                self.stale = True
                raise VaultError("A cloud index appeared; refusing to overwrite history.")
        elif (latest is None or latest[0] != self.head_id
                or hashlib.sha256(latest[1]).hexdigest() != self.head.digest):
            self.stale = True
            raise VaultError("Cloud index changed or was edited. Refresh before writing.")
        if self.checkpoint is not None:
            saved = self.checkpoint.load()
            if saved is not None and saved != self.head:
                self.stale = True
                raise VaultError("Trusted checkpoint changed. Reopen or refresh the vault.")

    async def _commit(self, candidate):
        self._require_current()
        candidate = copy.deepcopy(candidate)
        candidate["generation"] = self.index["generation"] + 1
        check_index(candidate)
        payload = json.dumps(candidate, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
        encrypted = seal_index(self.key, self.salt, self.backend.channel_id, payload, self.format_version)
        try:
            await self._verify_cloud_head()
            new_head = await self.backend.put_index(encrypted)
            receipt = self._receipt(candidate, new_head, self.salt, encrypted)
            self._remember(receipt)
        except BaseException:
            # A transfer or checkpoint error can mean Telegram accepted the commit.
            self.stale = True
            raise
        self.index, self.head = candidate, receipt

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

    def lookup_child(self, parent, name):
        """Find a visible child using the same case-insensitive rules as Windows."""
        self.folder(parent)
        validate_name(name)
        return next((i for i, n in self.children(parent)
                     if n["name"].casefold() == name.casefold()), None)

    def _is_ancestor(self, ancestor, ident):
        while ident != ROOT:
            if ancestor == ident:
                return True
            ident = self.item(ident)["parent"]
        return ancestor == ROOT

    def _destination(self, parent, name, kind, overwrite, source=None):
        existing = self.lookup_child(parent, name)
        if existing is None or existing == source:
            return existing
        if not overwrite:
            raise VaultError("Destination already exists.")
        if self.item(existing)["kind"] != kind:
            raise VaultError("Cannot replace a file with a folder or vice versa.")
        if source is not None and self._is_ancestor(existing, source):
            raise VaultError("Cannot replace an ancestor of the source.")
        return existing

    async def relocate(self, ident, parent, name, overwrite=False):
        """Rename and/or move in one catalog transaction; retain replaced data in Trash."""
        self._require_current()
        if ident == ROOT or not self.visible(ident):
            raise VaultError("Source is not available.")
        node = self.item(ident)
        existing = self._destination(parent, name, node["kind"], overwrite, source=ident)
        if node["kind"] == "folder" and self._is_ancestor(ident, parent):
            raise VaultError("Cannot move a folder into itself.")
        if existing == ident and node["parent"] == parent and node["name"] == name:
            return False
        candidate = copy.deepcopy(self.index)
        replaced = existing is not None and existing != ident
        if replaced:
            candidate["nodes"][existing]["trashed"] = True
        candidate["nodes"][ident].update(parent=parent, name=name, modified=int(time.time()))
        await self._commit(candidate)
        return replaced

    async def _send_block(self, blob, expected, offset, total, progress):
        """Report transport bytes without treating a sent block as a confirmed message."""
        send = getattr(self.backend, "put_block_with_progress", None)
        if progress is None or not callable(send):
            return await self.backend.put_block(blob)
        last_time, last_bytes = time.monotonic(), 0

        def sent(wire_done, wire_total):
            nonlocal last_time, last_bytes
            # Map ciphertext bytes to payload progress; leave completion to the
            # actual message acknowledgment, not the transport callback.
            if type(wire_done) is not int or wire_total != len(blob) or wire_done < 0:
                return
            count = min(expected - 1, wire_done * expected // len(blob))
            now = time.monotonic()
            if count <= last_bytes or now - last_time < 0.5:
                return
            last_time, last_bytes = now, count
            try:
                progress(min(total, offset + count), total)
            except Exception:
                pass

        return await send(blob, sent)

    async def _encrypt_stream(self, ident, length, reader, progress=None, on_block=None):
        """Read exactly the declared bytes, encrypt each block, and authenticate a digest."""
        if type(length) is not int or length < 0:
            raise VaultError("Invalid upload length.")
        blocks, digest, remaining = [], hashlib.sha256(), length
        while remaining:
            expected = min(CHUNK_SIZE, remaining)
            data = await reader(expected)
            if not isinstance(data, bytes) or len(data) != expected:
                raise VaultError("Incomplete upload. No new catalog entry was committed.")
            digest.update(data)
            blob = seal(self.block_key, data, block_aad(
                self.backend.channel_id, ident, len(blocks), self.format_version))
            message_id = await self._send_block(blob, expected, length - remaining, length, progress)
            blocks.append(message_id)
            if on_block is not None:
                try:
                    on_block(ident, len(blocks) - 1, message_id, data)
                except Exception:
                    pass
            remaining -= expected
            if progress is not None:
                try:
                    progress(length - remaining, length)
                except Exception:
                    pass
        return {"size": length, "blocks": blocks, "sha256": digest.hexdigest()}

    async def upload_stream(self, parent, name, length, reader, overwrite=False, progress=None, on_block=None):
        """Publish only after every declared byte and the encrypted catalog are committed."""
        self._require_current()
        existing = self._destination(parent, name, "file", overwrite)
        await self._verify_cloud_head()
        ident = uuid.uuid4().hex
        candidate = copy.deepcopy(self.index)
        if existing is not None:
            candidate["nodes"][existing]["trashed"] = True
        candidate["nodes"][ident] = self._new_node("file", parent, name) | {
            "size": 0, "blocks": [], "sha256": hashlib.sha256(b"").hexdigest()}
        check_index(candidate)
        metadata = await self._encrypt_stream(ident, length, reader, progress, on_block)
        candidate["nodes"][ident].update(metadata)
        await self._commit(candidate)
        return ident, existing is not None

    async def copy_item(self, ident, parent, name, overwrite=False, recursive=True):
        """Copy files/folders with new UUID-bound encrypted blocks, then one atomic commit."""
        self._require_current()
        if ident == ROOT or not self.visible(ident):
            raise VaultError("Source is not available.")
        source = self.item(ident)
        existing = self._destination(parent, name, source["kind"], overwrite, source=ident)
        if existing == ident or self._is_ancestor(ident, parent):
            raise VaultError("Cannot copy an item onto or into itself.")
        # Collect a bounded plan before transferring. No folder is visible until commit.
        plan = [(ident, parent, name, uuid.uuid4().hex)]
        for original, _, _, fresh in plan:
            if self.item(original)["kind"] == "folder" and recursive:
                for child, node in self.children(original):
                    plan.append((child, fresh, node["name"], uuid.uuid4().hex))
                    if len(plan) > 1000:
                        raise VaultError("Server-side copy is limited to 1000 items per operation.")
        await self._verify_cloud_head()
        candidate = copy.deepcopy(self.index)
        if existing is not None:
            candidate["nodes"][existing]["trashed"] = True
        # Validate topology and index limits before uploading any new block.
        for original, target_parent, target_name, fresh in plan:
            src = self.item(original)
            node = self._new_node(src["kind"], target_parent, target_name)
            if src["kind"] == "file":
                node.update(size=0, blocks=[], sha256=hashlib.sha256(b"").hexdigest())
            candidate["nodes"][fresh] = node
        check_index(candidate)
        for original, _, _, fresh in plan:
            src = self.item(original)
            if src["kind"] != "file":
                continue
            number = 0
            async def reader(expected):
                nonlocal number
                encrypted = await self.backend.get_block(src["blocks"][number])
                if not isinstance(encrypted, bytes) or len(encrypted) != expected + AEAD_OVERHEAD:
                    raise VaultError("Unexpected encrypted block length.")
                data = unseal(self.block_key, encrypted, block_aad(
                    self.backend.channel_id, original, number, self.format_version))
                number += 1
                return data
            metadata = await self._encrypt_stream(fresh, src["size"], reader)
            if metadata["sha256"] != src["sha256"]:
                raise VaultError("Copy integrity check failed.")
            candidate["nodes"][fresh].update(metadata)
        await self._commit(candidate)
        return plan[0][3], existing is not None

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
        check_source(path)
        await self._verify_cloud_head()
        ident = uuid.uuid4().hex
        blocks = []
        digest = hashlib.sha256()
        done = 0
        with source_call(path.open, "rb") as source:
            before = check_source_stat(source_call(os.fstat, source.fileno()))
            progress(0, before.st_size, "Uploading encrypted blocks")
            while data := source_call(source.read, CHUNK_SIZE):
                digest.update(data)
                blob = seal(self.block_key, data, block_aad(self.backend.channel_id, ident, len(blocks), self.format_version))
                blocks.append(await self._send_block(
                    blob, len(data), done, before.st_size,
                    lambda sent, total: progress(sent, total, "Uploading encrypted blocks")))
                done += len(data)
                progress(done, before.st_size, "Uploading encrypted blocks")
            after = source_call(os.fstat, source.fileno())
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
                    expected = min(CHUNK_SIZE, node["size"] - done)
                    if not isinstance(blob, bytes) or len(blob) != expected + AEAD_OVERHEAD:
                        raise VaultError("Unexpected encrypted block length.")
                    data = unseal(self.block_key, blob, block_aad(self.backend.channel_id, ident, number, self.format_version))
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
