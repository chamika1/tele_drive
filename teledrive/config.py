"""Windows-local credentials, protected with the current user's DPAPI."""
from __future__ import annotations
import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import tempfile

from .crypto import VaultError


def data_dir():
    if os.name != "nt":
        raise VaultError("The desktop application currently supports Windows only.")
    base = os.environ.get("LOCALAPPDATA")
    if not base:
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
    if not function(*args):
        raise VaultError("Windows credential protection failed.") from ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        if output.pbData:
            ctypes.memset(output.pbData, 0, output.cbData)
            kernel.LocalFree(ctypes.cast(output.pbData, ctypes.c_void_p))


def load_config():
    path = config_path()
    if not path.exists():
        raise VaultError("Run setup.bat first to connect your Telegram account.")
    try:
        result = json.loads(dpapi(path.read_bytes(), decrypt=True))
        if result.get("version") != 1:
            raise ValueError()
        for field in ("api_id", "user_id", "channel_id", "access_hash"):
            if type(result[field]) is not int:
                raise ValueError()
        for field in ("api_hash", "session"):
            if not isinstance(result[field], str) or not result[field]:
                raise ValueError()
        return result
    except (KeyError, ValueError, TypeError, AttributeError) as exc:
        raise VaultError("Local configuration is invalid. Use setup recovery.") from exc


def save_config(config):
    target = config_path()
    ciphertext = dpapi(json.dumps(config, separators=(",", ":")).encode("utf-8"))
    fd, name = tempfile.mkstemp(dir=target.parent, prefix="credentials-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as file:
            file.write(ciphertext)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, target)
    finally:
        Path(name).unlink(missing_ok=True)


class InstanceLock:
    """Prevents concurrent operations from multiple instances on one Windows PC."""
    def __enter__(self):
        import msvcrt
        self.file = (data_dir() / "instance.lock").open("a+b")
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
