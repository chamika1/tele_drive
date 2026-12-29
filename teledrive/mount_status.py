"""Private rclone queue observations and cloud transfer estimates."""
from __future__ import annotations

import base64
import http.client
import json
import secrets
import socket
import time
from dataclasses import dataclass


@dataclass(frozen=True)
class QueueStatus:
    queued: int
    uploading: int
    errors: int
    disk_full: bool

    @classmethod
    def parse(cls, payload):
        cache = payload["diskCache"]
        counts = [cache[k] for k in ("uploadsQueued", "uploadsInProgress", "erroredFiles")]
        if any(type(n) is not int or n < 0 for n in counts):
            raise ValueError("Invalid queue counts")
        full = cache["outOfSpace"]
        if type(full) is not bool:
            raise ValueError("Invalid disk status")
        return cls(*counts, full)

    def describe(self):
        if self.disk_full:
            return "Failed / waiting • local cache disk full. Free unrelated disk space."
        if self.errors:
            return f"Retrying / failed • {self.errors} cache errors; {self.queued} queued"
        if self.uploading or self.queued:
            return f"Pending: {self.queued} • Uploading: {self.uploading}"
        return "Queue empty • verify cloud files before removing originals."


class QueueMonitor:
    """Fixed loopback endpoint, per-process auth; never logs paths or credentials."""

    def __init__(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.password = secrets.token_urlsafe(32)

    def configure(self, args, env):
        args.extend(["--rc", "--rc-addr", f"127.0.0.1:{self.port}"])
        env.update(RCLONE_RC_USER="teledrive", RCLONE_RC_PASS=self.password)

    def read(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=1.5)
        auth = base64.b64encode(f"teledrive:{self.password}".encode()).decode()
        try:
            connection.request("POST", "/vfs/stats", body=b"{}",
                               headers={"Authorization": "Basic " + auth,
                                        "Content-Type": "application/json"})
            response = connection.getresponse()
            if response.status != 200:
                return None
            payload = response.read(64 * 1024 + 1)
            if len(payload) > 64 * 1024:
                return None
            return QueueStatus.parse(json.loads(payload))
        except (OSError, ValueError, KeyError, TypeError, http.client.HTTPException):
            return None
        finally:
            connection.close()


class TransferMeter:
    """Estimated payload rate from Telegram transport bytes, not Explorer copy speed."""

    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.started = None

    def update(self, done, total):
        now = self.clock()
        if done == 0 or self.started is None:
            self.started = now
        if done == total:
            return (100, "Encrypted blocks: 100% • saving cloud catalog…")
        percent = 100 * done / total if total else 0
        elapsed = now - self.started
        status = f"Uploading encrypted blocks • {min(percent, 99.9):.1f}% ({done:,}/{total:,} bytes)"
        if done > 0 and elapsed >= 0.1:
            speed = done / elapsed
            eta = max(1, round((total - done) / speed))
            status += f" • ~{speed / 1024**2:.2f} MiB/s • ~{eta}s left (transfer)"
        return percent, status
