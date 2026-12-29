"""Authenticated loopback WebDAV adapter for rclone (explicit read/write opt-in).

No plaintext files are cached by this server. PUT streams bounded chunks,
publishes only a complete authenticated catalog and preserves replacements in
Trash. The optional rclone VFS write cache lives on the user's PC.
"""
from __future__ import annotations
import asyncio
import copy
from collections import OrderedDict
from email.utils import formatdate
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import threading
from urllib.parse import quote, unquote, urlsplit
import xml.etree.ElementTree as ET

from .crypto import CHUNK_SIZE, AEAD_OVERHEAD, VaultError, block_aad, unseal
from .vault import ROOT, validate_name

DAV = "{DAV:}"
MAX_CLIENTS = 8
MAX_REQUEST_BODY = 64 * 1024
MAX_UPLOAD_BYTES = 64 * 1024**3
READ_METHODS = "OPTIONS, PROPFIND, GET, HEAD"
WRITE_METHODS = READ_METHODS + ", PUT, MKCOL, MOVE, COPY, DELETE"
MAX_PATH_LENGTH = 8192
ET.register_namespace("d", "DAV:")


def byte_range(value, size):
    """Return inclusive start/end, or raise ValueError for unsupported ranges."""
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", value or "")
    if not match or size == 0 or len(value) > 80:
        raise ValueError()
    start, end = match.groups()
    if not start:
        if not end or int(end) <= 0:
            raise ValueError()
        return max(0, size - int(end)), size - 1
    low = int(start)
    high = min(int(end), size - 1) if end else size - 1
    if low >= size or high < low:
        raise ValueError()
    return low, high


class DAVServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, vault, loop, token, writable=False, on_commit=None, on_progress=None, on_write_error=None):
        self.writable = writable
        self.on_commit = on_commit
        self.on_progress = on_progress
        self.on_write_error = on_write_error
        self.write_lock = threading.Lock()
        self.writes_idle = threading.Event()
        self.writes_idle.set()
        self.closing = threading.Event()
        self.vault = vault
        self.loop = loop
        self.token = "Bearer " + token
        self.read_lock = threading.Lock()
        # Two authenticated 32 MiB blocks maximum. Use a separate short-held
        # lock; the reader's I/O lock must never block the asyncio event loop.
        self.cache_lock = threading.Lock()
        self.cache = OrderedDict()
        self.cache_closed = False
        self.slots = threading.BoundedSemaphore(MAX_CLIENTS)
        super().__init__(("127.0.0.1", 0), DAVHandler)

    def process_request(self, request, client_address):
        # Do not allocate an unbounded number of request threads on loopback.
        if not self.slots.acquire(blocking=False):
            try:
                request.settimeout(1)
                request.sendall(b"HTTP/1.0 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            finally:
                self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.slots.release()

    def snapshot(self):
        # Vault commits replace the entire catalog; a shallow snapshot holds the
        # previous immutable index while a reader lists or resolves a path.
        return copy.copy(self.vault)

    def segments(self, request_path):
        if len(request_path) > MAX_PATH_LENGTH:
            raise ValueError()
        parsed = urlsplit(request_path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError()
        path = parsed.path
        if not path.startswith("/") or "//" in path or re.search(r"%(?![0-9a-fA-F]{2})", path):
            raise ValueError()
        names = []
        for raw_segment in path.strip("/").split("/") if path.strip("/") else []:
            name = unquote(raw_segment, errors="strict")
            try:
                validate_name(name)
            except VaultError as exc:
                raise ValueError() from exc
            names.append(name)
        return names

    def resolve(self, names, vault):
        ident = ROOT
        for name in names:
            if ident != ROOT and vault.item(ident)["kind"] != "folder":
                raise KeyError()
            found = vault.lookup_child(ident, name)
            if found is None:
                raise KeyError()
            ident = found
        return ident

    def find(self, request_path, vault=None):
        return self.resolve(self.segments(request_path), vault or self.snapshot())

    def target(self, request_path):
        names = self.segments(request_path)
        if not names:
            raise PermissionError("Root is not writable.")
        parent = self.resolve(names[:-1], self.vault)
        self.vault.folder(parent)
        return parent, names[-1], self.vault.lookup_child(parent, names[-1])

    def destination_path(self, header):
        if not header or len(header) > MAX_PATH_LENGTH:
            raise ValueError()
        parsed = urlsplit(header)
        if parsed.scheme or parsed.netloc:
            if (parsed.scheme != "http" or parsed.netloc != f"127.0.0.1:{self.server_port}"
                    or parsed.query or parsed.fragment):
                raise ValueError()
            header = parsed.path
        self.segments(header)
        return header

    def notify(self, callback, *args):
        if callback is not None:
            try:
                callback(*args)
            except Exception:
                pass

    def commit(self, coroutine):
        future = asyncio.run_coroutine_threadsafe(coroutine, self.loop)
        try:
            result = future.result()
        except BaseException:
            future.cancel()
            self.notify(self.on_write_error)
            raise
        self.notify(self.on_commit)
        return result

    async def decrypted_block(self, ident, number, message_id, expected):
        encrypted = await self.vault.backend.get_block(message_id)
        if not isinstance(encrypted, bytes) or len(encrypted) != expected + AEAD_OVERHEAD:
            raise VaultError("Unexpected encrypted block length.")
        data = unseal(self.vault.block_key, encrypted,
                      block_aad(self.vault.backend.channel_id, ident, number, self.vault.format_version))
        if len(data) != expected:
            raise VaultError("Cloud block length is incorrect.")
        return data

    def remember(self, key, data):
        with self.cache_lock:
            if self.cache_closed:
                return
            self.cache[key] = data
            self.cache.move_to_end(key)
            while len(self.cache) > 2:
                self.cache.popitem(last=False)

    def clear_cache(self):
        with self.cache_lock:
            self.cache_closed = True
            self.cache.clear()

    def block(self, ident, number, node):
        message_id = node["blocks"][number]
        key = (ident, number, message_id)
        with self.cache_lock:
            data = self.cache.get(key)
            if data is not None:
                self.cache.move_to_end(key)
                return data
        expected = min(CHUNK_SIZE, node["size"] - number * CHUNK_SIZE)
        future = asyncio.run_coroutine_threadsafe(
            self.decrypted_block(ident, number, message_id, expected), self.loop)
        try:
            data = future.result(timeout=120)
        except BaseException:
            future.cancel()
            raise
        self.remember(key, data)
        return data

    def document(self, ident, depth, vault=None):
        multi = ET.Element(DAV + "multistatus")
        v = vault or self.snapshot()
        def add(i):
            node = v.item(i) if i != ROOT else {
                "kind": "folder", "name": "", "modified": 0
            }
            folder = node["kind"] == "folder"
            path = v.path(i)
            href = quote(path, safe="/") + ("/" if folder and path != "/" else "")
            response = ET.SubElement(multi, DAV + "response")
            ET.SubElement(response, DAV + "href").text = href
            propstat = ET.SubElement(response, DAV + "propstat")
            prop = ET.SubElement(propstat, DAV + "prop")
            ET.SubElement(prop, DAV + "displayname").text = node["name"]
            rt = ET.SubElement(prop, DAV + "resourcetype")
            ET.SubElement(prop, DAV + "getlastmodified").text = formatdate(node["modified"], usegmt=True)
            if folder:
                ET.SubElement(rt, DAV + "collection")
            else:
                ET.SubElement(prop, DAV + "getcontentlength").text = str(node["size"])
                ET.SubElement(prop, DAV + "getcontenttype").text = "application/octet-stream"
                ET.SubElement(prop, DAV + "getetag").text = '"' + node["sha256"] + '"'
            ET.SubElement(propstat, DAV + "status").text = "HTTP/1.1 200 OK"
        add(ident)
        if depth == 1 and (ident == ROOT or v.item(ident)["kind"] == "folder"):
            for i, _ in v.children(ident):
                add(i)
        return ET.tostring(multi, encoding="utf-8", xml_declaration=True)


class DAVHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def setup(self):
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, *_):
        # No logging of local filenames or the ephemeral token.
        pass

    def reply(self, status, headers=None, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def authorize(self):
        # Reject ambiguous framing; never parse request XML. Writable PUT accepts
        # only a known Content-Length (rclone VFS sends stat-sized files).
        for header in ("Host", "Authorization", "Range", "Depth", "Content-Length",
                       "Destination", "Overwrite", "If-Match", "If-None-Match", "Expect", "If"):
            if len(self.headers.get_all(header, [])) > 1:
                self.reply(400)
                return False
        expect = self.headers.get("Expect")
        put = self.server.writable and self.command == "PUT"
        if self.headers.get_all("Transfer-Encoding") or (expect and (
                not put or expect.lower() != "100-continue")):
            self.reply(400)
            return False
        if len(self.path) > MAX_PATH_LENGTH:
            self.reply(414)
            return False
        host = self.headers.get("Host")
        if host != f"127.0.0.1:{self.server.server_port}":
            self.reply(400)
            return False
        candidate = self.headers.get("Authorization", "")
        if not hmac.compare_digest(candidate.encode("utf-8"), self.server.token.encode("utf-8")):
            self.reply(401, {"WWW-Authenticate": 'Bearer realm="TeleDrive"'})
            return False
        length = self.headers.get("Content-Length", "0")
        maximum = MAX_UPLOAD_BYTES if put else MAX_REQUEST_BODY
        if not re.fullmatch(r"[0-9]{1,14}", length) or int(length) > maximum:
            self.reply(413)
            return False
        if put and self.headers.get("Content-Length") is None:
            self.reply(411)
            return False
        if not put and self.command != "PROPFIND" and int(length):
            self.reply(400)
            return False
        self.body_length = int(length)
        return True

    def locate(self, vault=None):
        try:
            return self.server.find(self.path, vault)
        except (ValueError, KeyError, UnicodeError, VaultError):
            self.reply(404)
            return None

    def version_string(self):
        return "TeleDrive"

    def do_OPTIONS(self):
        if self.authorize():
            self.reply(200, {"DAV": "1", "Allow": WRITE_METHODS if self.server.writable else READ_METHODS})

    def do_PROPFIND(self):
        if not self.authorize():
            return
        depth = self.headers.get("Depth", "1")
        if depth not in {"0", "1"}:
            self.reply(403)
            return
        snapshot = self.server.snapshot()
        ident = self.locate(snapshot)
        if ident is not None:
            self.reply(207, {"Content-Type": "application/xml; charset=utf-8"},
                       self.server.document(ident, int(depth), snapshot))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.authorize():
            return
        snapshot = self.server.snapshot()
        ident = self.locate(snapshot)
        if ident is None:
            return
        if ident == ROOT or snapshot.item(ident)["kind"] != "file":
            self.reply(405)
            return
        node = snapshot.item(ident)
        size = node["size"]
        range_header = self.headers.get("Range")
        if range_header:
            try:
                start, end = byte_range(range_header, size)
            except ValueError:
                self.reply(416, {"Content-Range": f"bytes */{size}"})
                return
        else:
            start, end = 0, size - 1
        self.send_response(206 if range_header else 200)
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(end - start + 1))
        self.send_header("Last-Modified", formatdate(node["modified"], usegmt=True))
        self.send_header("ETag", '"' + node["sha256"] + '"')
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        if range_header:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if self.command == "HEAD" or size == 0:
            return
        # Keep memory bounded when Explorer issues parallel reads.
        try:
            for number in range(start // CHUNK_SIZE, end // CHUNK_SIZE + 1):
                with self.server.read_lock:
                    block = self.server.block(ident, number, node)
                    low = max(0, start - number * CHUNK_SIZE)
                    high = min(len(block), end - number * CHUNK_SIZE + 1)
                    self.wfile.write(block[low:high])
        except Exception:
            # A short response forces the client to detect a failed transfer.
            self.close_connection = True

    def read_only(self):
        if self.authorize():
            self.reply(405, {"Allow": WRITE_METHODS if self.server.writable else READ_METHODS})

    def _mutation(self, operation):
        if not self.authorize():
            return
        if not self.server.writable:
            self.reply(405, {"Allow": READ_METHODS})
            return
        # Single writer across all HTTP request threads; readers use snapshots.
        with self.server.write_lock:
            if self.server.closing.is_set() or self.server.vault.stale:
                self.reply(503)
                return
            self.server.writes_idle.clear()
            try:
                operation()
            except HTTPStatus as exc:
                self.reply(exc.status)
            except PermissionError:
                self.reply(403)
            except (ValueError, UnicodeError):
                self.reply(400)
            except KeyError:
                self.reply(409)
            except VaultError:
                self.reply(503 if self.server.vault.stale else 409)
            except (BrokenPipeError, ConnectionResetError):
                self.close_connection = True
            except OSError:
                self.reply(503)
            except Exception:
                self.reply(503)
            finally:
                self.server.writes_idle.set()

    def _conditions(self, existing):
        # Only simple ETag preconditions are supported. Do not silently ignore
        # WebDAV lock conditions or unsupported compound requests.
        if self.headers.get("If"):
            raise HTTPStatus(412)
        node = self.server.vault.item(existing) if existing is not None and existing != ROOT else None
        tag = '"' + node["sha256"] + '"' if node and node["kind"] == "file" else None
        if_match = self.headers.get("If-Match")
        if_none = self.headers.get("If-None-Match")
        if if_match and not (existing is not None and (if_match == "*" or if_match == tag)):
            raise HTTPStatus(412)
        if if_none and (if_none == "*" and existing is not None or if_none == tag):
            raise HTTPStatus(412)

    def _source(self):
        try:
            return self.server.find(self.path, self.server.vault)
        except KeyError as exc:
            raise HTTPStatus(404) from exc

    def _put(self):
        parent, name, existing = self.server.target(self.path)
        self._conditions(existing)
        if existing is not None and self.server.vault.item(existing)["kind"] != "file":
            raise HTTPStatus(409)
        if self.headers.get("Expect"):
            self.wfile.write(b"HTTP/1.1 100 Continue\r\n\r\n")
            self.wfile.flush()
        async def reader(length):
            # The HTTP socket is read only by the delegated thread while the
            # request thread waits for the cloud commit. No local staging file.
            return await asyncio.to_thread(self.rfile.read, length)
        self.server.notify(self.server.on_progress, 0, self.body_length)
        # Retain only the first and most recent plaintext blocks while uploading.
        # They cannot enter the readable cache before the encrypted index commits.
        staged = {}
        def stage(ident, number, message_id, data):
            staged[0 if number == 0 else 1] = ((ident, number, message_id), data)

        ident, replaced = self.server.commit(self.server.vault.upload_stream(
            parent, name, self.body_length, reader, overwrite=True,
            progress=lambda done, total: self.server.notify(self.server.on_progress, done, total),
            on_block=stage))
        for key, data in staged.values():
            self.server.remember(key, data)
        staged.clear()
        self.reply(204 if replaced else 201, {"ETag": '"' + self.server.vault.item(ident)["sha256"] + '"'})

    def do_PUT(self):
        self._mutation(self._put)

    def _mkdir(self):
        parent, name, existing = self.server.target(self.path)
        self._conditions(existing)
        if existing is not None:
            raise HTTPStatus(405)
        self.server.commit(self.server.vault.mkdir(parent, name))
        self.reply(201)

    def do_MKCOL(self):
        self._mutation(self._mkdir)

    def _delete(self):
        ident = self._source()
        if ident == ROOT:
            raise HTTPStatus(403)
        self._conditions(ident)
        self.server.commit(self.server.vault.trash(ident))
        self.reply(204)

    def do_DELETE(self):
        self._mutation(self._delete)

    def _move_or_copy(self, copying):
        ident = self._source()
        if ident == ROOT:
            raise HTTPStatus(403)
        self._conditions(ident)
        destination = self.server.destination_path(self.headers.get("Destination"))
        parent, name, exists = self.server.target(destination)
        overwrite = self.headers.get("Overwrite", "T")
        if overwrite not in {"T", "F"}:
            raise HTTPStatus(400)
        if exists is not None and exists != ident and overwrite == "F":
            raise HTTPStatus(412)
        depth = self.headers.get("Depth", "infinity")
        if copying:
            if depth not in {"0", "infinity"}:
                raise HTTPStatus(400)
            _, replaced = self.server.commit(self.server.vault.copy_item(
                ident, parent, name, overwrite == "T", recursive=depth == "infinity"))
        else:
            if depth != "infinity":
                raise HTTPStatus(400)
            replaced = self.server.commit(self.server.vault.relocate(
                ident, parent, name, overwrite == "T"))
        self.reply(204 if replaced or exists == ident else 201)

    def do_MOVE(self):
        self._mutation(lambda: self._move_or_copy(False))

    def do_COPY(self):
        self._mutation(lambda: self._move_or_copy(True))

    do_PROPPATCH = do_LOCK = do_UNLOCK = read_only


class HTTPStatus(Exception):
    def __init__(self, status):
        self.status = status
