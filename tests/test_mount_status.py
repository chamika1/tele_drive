"""Transfer status, cached playback policy and authenticated local rclone RC."""
import http.client
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

from teledrive.mount import cache_arguments, rclone_environment
from teledrive.mount_status import QueueMonitor, QueueStatus, TransferMeter


class QueueTests(unittest.TestCase):
    def test_counts_and_errors(self):
        data = dict(diskCache=dict(uploadsQueued=3, uploadsInProgress=1, erroredFiles=0, outOfSpace=False))
        status = QueueStatus.parse(data)
        self.assertEqual("Pending: 3 • Uploading: 1", status.describe())
        data["diskCache"]["erroredFiles"] = 1
        self.assertIn("Retrying / failed", QueueStatus.parse(data).describe())
        data["diskCache"]["outOfSpace"] = True
        self.assertIn("disk full", QueueStatus.parse(data).describe())
        self.assertIn("verify", QueueStatus(0, 0, 0, False).describe())

    def test_invalid_stats_never_report_synced(self):
        for invalid in (-1, None, True, "0"):
            data = dict(diskCache=dict(uploadsQueued=invalid, uploadsInProgress=0, erroredFiles=0, outOfSpace=False))
            with self.assertRaises(ValueError):
                QueueStatus.parse(data)
        with self.assertRaises(KeyError):
            QueueStatus.parse({"diskCache": {}})
        monitor = QueueMonitor()
        self.assertIsNone(monitor.read())

    def test_cache_policy_and_private_rc(self):
        args = cache_arguments("existing-cache")
        for flag, expected in (("--vfs-cache-mode", "full"), ("--cache-dir", "existing-cache"),
                               ("--vfs-write-back", "0s"), ("--vfs-cache-max-size", "8G"),
                               ("--vfs-read-ahead", "32M"), ("--transfers", "1")):
            self.assertEqual(expected, args[args.index(flag) + 1])
        monitor = QueueMonitor()
        env = rclone_environment(12345, "dav-token")
        monitor.configure(args, env)
        self.assertEqual("127.0.0.1:" + str(monitor.port), args[args.index("--rc-addr") + 1])
        self.assertNotIn("--rc-no-auth", args)
        self.assertEqual(monitor.password, env["RCLONE_RC_PASS"])
        self.assertNotIn(monitor.password, args)

    def test_actual_block_rate_not_copy_rate(self):
        meter = TransferMeter(clock=iter([0, 2, 3, 4]).__next__)
        self.assertEqual(0, meter.update(0, 4 * 1024**2)[0])
        percent, label = meter.update(2 * 1024**2, 4 * 1024**2)
        self.assertEqual(50, percent)
        self.assertIn("~1.00 MiB/s", label)
        self.assertIn("~2s left", label)
        self.assertIn("saving cloud catalog", meter.update(4 * 1024**2, 4 * 1024**2)[1])
        self.assertIn("saving cloud catalog", meter.update(0, 0)[1])

    @unittest.skipUnless(shutil.which("rclone"), "rclone is not installed")
    def test_real_rc_queue_and_full_cache(self):
        # Exercise actual VFS buffering without requiring FUSE, WinFsp or Telegram.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "remote"
            root.mkdir()
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", 0))
                port = sock.getsockname()[1]
            monitor = QueueMonitor()
            args = ["rclone", "serve", "webdav", str(root), "--config", os.devnull,
                    "--addr", f"127.0.0.1:{port}", "--vfs-cache-mode", "full",
                    "--cache-dir", str(Path(tmp) / "cache"), "--vfs-write-back", "2s"]
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith("RCLONE_")}
            monitor.configure(args, env)
            process = subprocess.Popen(args, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            def request(port, method, path, body=None):
                connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                try:
                    connection.request(method, path, body=body)
                    response = connection.getresponse()
                    return response.status, response.read()
                finally:
                    connection.close()
            try:
                deadline = time.monotonic() + 10
                while monitor.read() is None and time.monotonic() < deadline:
                    time.sleep(0.1)
                self.assertEqual(QueueStatus(0, 0, 0, False), monitor.read())
                self.assertEqual(401, request(monitor.port, "POST", "/vfs/stats")[0])
                data = b"example video bytes" * 1000
                self.assertIn(request(port, "PUT", "/video.bin", data)[0], (200, 201, 204))
                queued = monitor.read()
                self.assertIsNotNone(queued)
                self.assertGreater(queued.queued + queued.uploading, 0)
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if monitor.read() == QueueStatus(0, 0, 0, False) and (root / "video.bin").exists():
                        break
                    time.sleep(0.1)
                self.assertEqual(data, (root / "video.bin").read_bytes())
                self.assertEqual(QueueStatus(0, 0, 0, False), monitor.read())
                self.assertEqual((200, data), request(port, "GET", "/video.bin"))
            finally:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
