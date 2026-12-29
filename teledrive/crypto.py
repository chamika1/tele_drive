"""Versioned authenticated encryption for cloud objects (no plaintext names)."""
import os
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

# TDV1 is retained for existing vaults. TDV2 raises the KDF cost and separates keys.
MAGICS = {1: b"TDV1", 2: b"TDV2"}
CURRENT_FORMAT = 2
SALT_SIZE = 16
NONCE_SIZE = 12
AEAD_OVERHEAD = NONCE_SIZE + 16
MAX_INDEX = 8 * 1024 * 1024
CHUNK_SIZE = 32 * 1024 * 1024
MAX_BLOCK = CHUNK_SIZE + AEAD_OVERHEAD


class VaultError(Exception):
    """An operation cannot safely complete."""


def derive_key(passphrase: str, salt: bytes, version: int = 1) -> bytes:
    if not isinstance(salt, bytes) or len(salt) != SALT_SIZE or version not in MAGICS:
        raise VaultError("Invalid vault format or salt.")
    if not isinstance(passphrase, str) or not passphrase:
        raise VaultError("A vault passphrase is required.")
    # Parameter selection is fixed by authenticated format, never arbitrary remote input.
    return Scrypt(salt=salt, length=32, n=2**(16 if version == 1 else 17), r=8, p=1).derive(
        passphrase.encode("utf-8")
    )


def domain_key(master: bytes, version: int, purpose: bytes) -> bytes:
    if version == 1:
        return master  # compatibility with the original wire format
    if version != 2 or purpose not in {b"catalog", b"blocks"}:
        raise VaultError("Invalid encryption domain.")
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"teledrive:v2:" + purpose).derive(master)


def seal(key: bytes, data: bytes, aad: bytes) -> bytes:
    nonce = os.urandom(NONCE_SIZE)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def unseal(key: bytes, data: bytes, aad: bytes) -> bytes:
    if not isinstance(data, bytes) or len(data) < AEAD_OVERHEAD:
        raise VaultError("Encrypted object is truncated.")
    try:
        return AESGCM(key).decrypt(data[:NONCE_SIZE], data[NONCE_SIZE:], aad)
    except InvalidTag as exc:
        raise VaultError("Wrong passphrase, damaged data, or incorrect vault.") from exc


def index_version(data: bytes) -> int:
    if (not isinstance(data, bytes)
            or len(data) < 4 + SALT_SIZE + AEAD_OVERHEAD
            or len(data) > MAX_INDEX + 4 + SALT_SIZE + AEAD_OVERHEAD):
        raise VaultError("Unsupported or damaged vault index.")
    for version, magic in MAGICS.items():
        if data[:4] == magic:
            return version
    raise VaultError("Unsupported or damaged vault index.")


def index_salt(data: bytes) -> bytes:
    index_version(data)
    return data[4:4 + SALT_SIZE]


def index_aad(channel_id: int, header: bytes) -> bytes:
    return b"teledrive:index:" + str(channel_id).encode("ascii") + b":" + header


def seal_index(key: bytes, salt: bytes, channel_id: int, data: bytes, version: int = 1) -> bytes:
    if len(data) > MAX_INDEX or len(salt) != SALT_SIZE or version not in MAGICS:
        raise VaultError("Unsupported vault header or oversized catalog.")
    header = MAGICS[version] + salt
    return header + seal(domain_key(key, version, b"catalog"), data, index_aad(channel_id, header))


def open_index(key: bytes, salt: bytes, channel_id: int, data: bytes) -> bytes:
    version = index_version(data)
    if index_salt(data) != salt:
        raise VaultError("Vault salt changed. Reopen the vault.")
    n = 4 + SALT_SIZE
    return unseal(domain_key(key, version, b"catalog"), data[n:], index_aad(channel_id, data[:n]))


def block_aad(channel_id: int, file_id: str, number: int, version: int = 1) -> bytes:
    return f"teledrive:block:v{version}:{channel_id}:{file_id}:{number}".encode("ascii")
