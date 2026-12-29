"""Versioned authenticated encryption for cloud objects (no plaintext names)."""
import os
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

MAGIC = b"TDV1"
SALT_SIZE = 16
NONCE_SIZE = 12
MAX_INDEX = 8 * 1024 * 1024
CHUNK_SIZE = 32 * 1024 * 1024
MAX_BLOCK = CHUNK_SIZE + NONCE_SIZE + 16


class VaultError(Exception):
    """An operation cannot safely complete."""


def derive_key(passphrase: str, salt: bytes) -> bytes:
    if len(salt) != SALT_SIZE:
        raise VaultError("Invalid vault salt.")
    if not passphrase:
        raise VaultError("A vault passphrase is required.")
    return Scrypt(salt=salt, length=32, n=2**16, r=8, p=1).derive(
        passphrase.encode("utf-8")
    )


def seal(key: bytes, data: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def unseal(key: bytes, data: bytes, aad: bytes) -> bytes:
    if len(data) < NONCE_SIZE + 16:
        raise VaultError("Encrypted object is truncated.")
    try:
        return AESGCM(key).decrypt(data[:NONCE_SIZE], data[NONCE_SIZE:], aad)
    except InvalidTag as exc:
        raise VaultError("Wrong passphrase, damaged data, or incorrect vault.") from exc


def index_salt(data: bytes) -> bytes:
    if (len(data) < len(MAGIC) + SALT_SIZE + NONCE_SIZE + 16
            or len(data) > MAX_INDEX + len(MAGIC) + SALT_SIZE + NONCE_SIZE + 16
            or data[:len(MAGIC)] != MAGIC):
        raise VaultError("Unsupported or damaged vault index.")
    return data[len(MAGIC):len(MAGIC) + SALT_SIZE]


def index_aad(channel_id: int, header: bytes) -> bytes:
    return b"teledrive:index:" + str(channel_id).encode("ascii") + b":" + header


def seal_index(key: bytes, salt: bytes, channel_id: int, data: bytes) -> bytes:
    if len(data) > MAX_INDEX:
        raise VaultError("Vault index exceeds the v0.1 size limit.")
    header = MAGIC + salt
    return header + seal(key, data, index_aad(channel_id, header))


def open_index(key: bytes, salt: bytes, channel_id: int, data: bytes) -> bytes:
    if index_salt(data) != salt:
        raise VaultError("Vault salt changed. Reopen the vault.")
    n = len(MAGIC) + SALT_SIZE
    return unseal(key, data[n:], index_aad(channel_id, data[:n]))


def block_aad(channel_id: int, file_id: str, number: int) -> bytes:
    return f"teledrive:block:v1:{channel_id}:{file_id}:{number}".encode("ascii")
