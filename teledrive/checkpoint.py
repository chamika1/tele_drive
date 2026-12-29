"""Trusted catalog head receipts. The Windows adapter stores these using DPAPI."""
from dataclasses import dataclass
import re
from typing import Protocol

from .crypto import VaultError

MAX_COUNTER = 2**63 - 1


@dataclass(frozen=True)
class Head:
    generation: int
    message_id: int
    salt: str
    digest: str

    def __post_init__(self):
        if (type(self.generation) is not int or not 1 <= self.generation <= MAX_COUNTER
                or type(self.message_id) is not int or not 1 <= self.message_id <= MAX_COUNTER
                or not isinstance(self.salt, str) or not re.fullmatch(r"[a-f0-9]{32}", self.salt)
                or not isinstance(self.digest, str) or not re.fullmatch(r"[a-f0-9]{64}", self.digest)):
            raise VaultError("Invalid trusted catalog checkpoint.")


class Checkpoint(Protocol):
    def load(self) -> Head | None: ...
    def save(self, head: Head) -> None: ...


def require_forward(previous: Head | None, current: Head):
    """Reject old, edited, forked or replaced catalog heads."""
    if previous is None:
        return
    if previous.salt != current.salt:
        raise VaultError("The trusted vault identity has changed.")
    if current == previous:
        return
    if current.generation <= previous.generation or current.message_id <= previous.message_id:
        raise VaultError("Cloud catalog rollback or conflicting history detected. No changes were made.")
