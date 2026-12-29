"""Small read-only, authenticated loopback WebDAV adapter for rclone.

No plaintext files are cached by this server. Range reads authenticate each
Telegram block before serving it. The desktop app performs full-file SHA-256
verification when saving a copy.
"""
from __future__ import annotations
import asyncio
from email.utils import formatdate
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import re
import threading
from urllib.parse import quote, unquote, urlsplit
import xml.etree.ElementTree as ET

from .crypto import CHUNK_SIZE, VaultError, block_aad, unseal
from .vault import ROOT

DAV = "{DAV:}"
ET.register_namespace("d", "DAV:")


def byte_range(value, size):
    """Return inclusive start/end, or raise ValueError for unsupported ranges."""
    match = re.fullmatch(r"bytes=(\d*)-(\d*)", value or "")
    if not match or size == 0:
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

    def __init__(self, vault, loop, token):
        self.vault = vault
        self.loop = loop
        self.token = "Bearer " + token
        self.read_lock = threading.Lock()
        self.cache_key = None
        self.cache_data = None
        super().__init__(("127.0.0.1", 0), DAVHandler)

    def find(self, request_path):
        parsed = urlsplit(request_path)
        if parsed.scheme or parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError()
        path = unquote(parsed.path, errors="strict")
        if not path.startswith("/") or "\\" in path:
            raise ValueError()
        ident = ROOT
        for name in path.strip("/").split("/") if path.strip("/") else []:
            if name in {"", ".", ".."}:
                raise ValueError()
            if ident != ROOT and self.vault.item(ident)["kind"] != "folder":
                raise KeyError()
            matches = [i for i, n in self.vault.children(ident) if n["name"].casefold() == name.casefold()]
            if not matches:
                raise KeyError()
            ident = matches[0]
        return ident

    async def decrypted_block(self, ident, number):
        node = self.vault.item(ident)
        encrypted = await self.vault.backend.get_block(node["blocks"][number])
        data = unseal(self.vault.key, encrypted,
                      block_aad(self.vault.backend.channel_id, ident, number))
        if len(data) != min(CHUNK_SIZE, node["size"] - number * CHUNK_SIZE):
            raise VaultError("Cloud block length is incorrect.")
        return data

    def block(self, ident, number):
        key = (ident, number)
        if self.cache_key != key:
            future = asyncio.run_coroutine_threadsafe(self.decrypted_block(ident, number), self.loop)
            try:
                data = future.result(timeout=120)
            except BaseException:
                future.cancel()
                raise
            self.cache_key, self.cache_data = key, data
        return self.cache_data

    def document(self, ident, depth):
        multi = ET.Element(DAV + "multistatus")
        v = self.vault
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
        self.connection.settimeout(60)

    def log_message(self, *_):
        # No logging of local filenames or the ephemeral token.
        pass

    def reply(self, status, headers=None, body=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD" and body:
            self.wfile.write(body)

    def authorize(self):
        host = self.headers.get("Host")
        if host != f"127.0.0.1:{self.server.server_port}":
            self.reply(400)
            return False
        candidate = self.headers.get("Authorization", "")
        if not hmac.compare_digest(candidate.encode("utf-8"), self.server.token.encode("utf-8")):
            self.reply(401, {"WWW-Authenticate": 'Bearer realm="TeleDrive"'})
            return False
        return True

    def locate(self):
        try:
            return self.server.find(self.path)
        except (ValueError, KeyError, UnicodeError):
            self.reply(404)
            return None

    def do_OPTIONS(self):
        if self.authorize():
            self.reply(200, {"DAV": "1", "Allow": "OPTIONS, PROPFIND, GET, HEAD"})

    def do_PROPFIND(self):
        if not self.authorize():
            return
        depth = self.headers.get("Depth", "1")
        if depth not in {"0", "1"}:
            self.reply(403)
            return
        ident = self.locate()
        if ident is not None:
            self.reply(207, {"Content-Type": "application/xml; charset=utf-8"},
                       self.server.document(ident, int(depth)))

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        if not self.authorize():
            return
        ident = self.locate()
        if ident is None:
            return
        if ident == ROOT or self.server.vault.item(ident)["kind"] != "file":
            self.reply(405)
            return
        node = self.server.vault.item(ident)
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
        if range_header:
            self.send_header("Content-Range", f"bytes {start}-{end}/{size}")
        self.end_headers()
        if self.command == "HEAD" or size == 0:
            return
        # Keep memory bounded when Explorer issues parallel reads.
        try:
            for number in range(start // CHUNK_SIZE, end // CHUNK_SIZE + 1):
                with self.server.read_lock:
                    block = self.server.block(ident, number)
                    low = max(0, start - number * CHUNK_SIZE)
                    high = min(len(block), end - number * CHUNK_SIZE + 1)
                    self.wfile.write(block[low:high])
        except Exception:
            # A short response forces the client to detect a failed transfer.
            self.close_connection = True

    def read_only(self):
        if self.authorize():
            self.reply(405, {"Allow": "OPTIONS, PROPFIND, GET, HEAD"})

    do_PUT = do_DELETE = do_MOVE = do_COPY = do_MKCOL = do_PROPPATCH = do_LOCK = do_UNLOCK = read_only
