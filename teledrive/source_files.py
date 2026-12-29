"""Read-only checks for local upload sources, including Windows cloud placeholders."""
from pathlib import Path
import stat

from .crypto import VaultError

# HRESULT_FROM_WIN32(ERROR_CLOUD_FILE_PROVIDER_NOT_RUNNING).
CLOUD_PROVIDER_NOT_RUNNING = 362
OFFLINE = 0x1000
RECALL_ON_DATA_ACCESS = 0x400000
REPARSE_POINT = 0x400
RECALL_ON_OPEN = 0x40000

RECOVERY = (
    "Source file is not available locally (Windows cloud provider / 0x8007016A). "
    "Start and sign in to the source cloud app (e.g. OneDrive), choose "
    "'Always keep on this device' for the source, wait for download, and copy "
    "it to a normal local folder before retrying. Keep the original. "
    "TeleDrive does not reset your cloud provider or delete its files."
)


class CloudSourceUnavailable(VaultError):
    """A source must become locally available before upload."""


def is_provider_unavailable(exc):
    # Only Windows's specific error, not unrelated failures or text matching.
    code = getattr(exc, "winerror", None)
    return isinstance(exc, OSError) and code in (
        CLOUD_PROVIDER_NOT_RUNNING, 0x8007016A, -2147024534)


def source_call(operation, *args):
    try:
        return operation(*args)
    except OSError as exc:
        if is_provider_unavailable(exc):
            raise CloudSourceUnavailable(RECOVERY) from None
        raise


def check_source_stat(info):
    if not stat.S_ISREG(info.st_mode):
        raise VaultError("Select an existing regular file, not a symbolic link.")
    attr = getattr(info, "st_file_attributes", 0)
    # RECALL_ON_OPEN shares a numerical value with an extended-attribute bit.
    # Only treat it as a placeholder indication on a reparse point.
    if attr & (OFFLINE | RECALL_ON_DATA_ACCESS) or (
            attr & REPARSE_POINT and attr & RECALL_ON_OPEN):
        raise CloudSourceUnavailable(RECOVERY)
    return info


def check_source(path):
    """Inspect metadata only; do not hydrate, alter or open the source."""
    try:
        return check_source_stat(source_call(Path(path).lstat))
    except FileNotFoundError:
        raise VaultError("Select an existing regular file, not a symbolic link.") from None
