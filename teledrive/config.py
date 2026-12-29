"""Windows-local credentials, protected with the current user's DPAPI."""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import json
from dataclasses import asdict
import re
import os
from pathlib import Path
import tempfile

from .crypto import VaultError
from .checkpoint import Head, MAX_COUNTER, require_forward


def data_dir():
    if os.name != "nt":
        raise VaultError("The desktop application currently supports Windows only.")
    base = os.environ.get("LOCALAPPDATA")
    if not base or not Path(base).is_absolute():
        raise VaultError("LOCALAPPDATA is not available.")
    path = Path(base) / "TeleDrive"
    path.mkdir(parents=True, exist_ok=True)
    return path


def config_path():
    return data_dir() / "credentials.dpapi"


class Blob(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_ubyte))]


def dpapi(data: bytes, decrypt=False):
    if os.name != "nt":
        raise VaultError("DPAPI requires Windows.")
    raw = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source = Blob(len(data), ctypes.cast(raw, ctypes.POINTER(ctypes.c_ubyte)))
    output = Blob()
    library = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    kernel.LocalFree.restype = ctypes.c_void_p
    if decrypt:
        function = library.CryptUnprotectData
        function.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        args = (ctypes.byref(source), None, None, None, None, 1, ctypes.byref(output))
    else:
        function = library.CryptProtectData
        function.argtypes = [ctypes.POINTER(Blob), wintypes.LPCWSTR, ctypes.c_void_p,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
        args = (ctypes.byref(source), "TeleDrive credentials", None, None, None, 1, ctypes.byref(output))
    function.restype = wintypes.BOOL
    try:
        if not function(*args):
            raise VaultError("Windows credential protection failed.") from ctypes.WinError(ctypes.get_last_error())
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        ctypes.memset(raw, 0, len(data))
        if output.pbData:
            ctypes.memset(output.pbData, 0, output.cbData)
            kernel.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))


MAX_PROTECTED_FILE = 64 * 1024


def read_protected_json(path):
    try:
        with path.open("rb") as file:
            payload = file.read(MAX_PROTECTED_FILE + 1)
        if not payload or len(payload) > MAX_PROTECTED_FILE:
            raise VaultError("Local protected file has an invalid size.")
        return json.loads(dpapi(payload, decrypt=True))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise VaultError("Local protected file is invalid.") from exc


def write_protected_json(target, value):
    ciphertext = dpapi(json.dumps(value, separators=(",", ":"), allow_nan=False).encode("utf-8"))
    if len(ciphertext) > MAX_PROTECTED_FILE:
        raise VaultError("Local protected file is too large.")
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=target.stem + "-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(ciphertext)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, target)
    finally:
        Path(name).unlink(missing_ok=True)


def validate_config(result):
    try:
        if not isinstance(result, dict) or type(result.get("version")) is not int or result["version"] != 1:
            raise ValueError()
        if type(result["api_id"]) is not int or not 1 <= result["api_id"] < 2**31:
            raise ValueError()
        for field in ("user_id", "channel_id"):
            if type(result[field]) is not int or not 1 <= result[field] <= MAX_COUNTER:
                raise ValueError()
        if type(result["access_hash"]) is not int or not -(2**63) <= result["access_hash"] <= MAX_COUNTER:
            raise ValueError()
        if not isinstance(result["api_hash"], str) or not re.fullmatch(r"[0-9a-fA-F]{32}", result["api_hash"]):
            raise ValueError()
        # The precise Telethon encoding is library-owned. Bound length and accept
        # only its URL-safe printable session alphabet.
        if (not isinstance(result["session"], str)
                or not re.fullmatch(r"[A-Za-z0-9_=-]{40,4096}", result["session"])):
            raise ValueError()
        return result
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise VaultError("Local configuration is invalid. Use setup recovery.") from exc


def load_config():
    path = config_path()
    if not path.exists():
        raise VaultError("Run setup.bat first to connect your Telegram account.")
    return validate_config(read_protected_json(path))


def save_config(config):
    write_protected_json(config_path(), validate_config(config))


class LocalCheckpoint:
    """Per-account/channel DPAPI checkpoint retained during setup recovery."""
    def __init__(self, user_id, channel_id):
        if any(type(i) is not int or not 1 <= i <= MAX_COUNTER for i in (user_id, channel_id)):
            raise VaultError("Invalid checkpoint account or channel.")
        self.path = data_dir() / f"head-{user_id}-{channel_id}.dpapi"

    def load(self):
        try:
            result = read_protected_json(self.path)
        except FileNotFoundError:
            return None
        try:
            return Head(**result)
        except (TypeError, ValueError) as exc:
            raise VaultError("The local trusted catalog checkpoint is invalid.") from exc

    def save(self, head):
        previous = self.load()
        require_forward(previous, head)
        if previous != head:
            write_protected_json(self.path, asdict(head))


class InstanceLock:
    """Prevents concurrent operations from multiple instances on one Windows PC."""
    def __init__(self, *, tray=False):
        self.filename = "tray.lock" if tray else "instance.lock"

    def __enter__(self):
        import msvcrt
        self.file = (data_dir() / self.filename).open("a+b")
        self.file.seek(0, os.SEEK_END)
        if self.file.tell() == 0:
            self.file.write(b"0")
            self.file.flush()
        self.file.seek(0)
        try:
            msvcrt.locking(self.file.fileno(), msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            self.file.close()
            raise VaultError("Another TeleDrive or setup instance is running.") from exc
        return self

    def __exit__(self, *_):
        import msvcrt
        try:
            self.file.seek(0)
            msvcrt.locking(self.file.fileno(), msvcrt.LK_UNLCK, 1)
        finally:
            self.file.close()
