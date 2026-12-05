"""
File Integrity Monitor for KRISH-SOC
Monitors sensitive files and directories for changes.
"""

import os
import hashlib
from typing import List, Dict, Optional
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
import threading
import time


class FileChangeHandler(FileSystemEventHandler):
    """Handles file system events."""

    def __init__(self, callback):
        self.callback = callback

    def on_created(self, event):
        if not event.is_directory:
            self.callback({
                "action": "CREATED",
                "path": event.src_path,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "is_directory": event.is_directory
            })

    def on_modified(self, event):
        if not event.is_directory:
            self.callback({
                "action": "MODIFIED",
                "path": event.src_path,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "is_directory": event.is_directory
            })

    def on_deleted(self, event):
        if not event.is_directory:
            self.callback({
                "action": "DELETED",
                "path": event.src_path,
                "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
                "is_directory": event.is_directory
            })


class FileMonitor:
    """Monitors file integrity in sensitive directories."""

    def __init__(self, callback=None, paths=None):
        self.callback = callback
        self.paths = paths or []
        self.observer = Observer()
        self.running = False

    def start(self):
        self.running = True
        handler = FileChangeHandler(self._on_event)

        for path in self.paths:
            if os.path.exists(path):
                self.observer.schedule(handler, path, recursive=True)

        self.observer.start()

    def stop(self):
        self.running = False
        self.observer.stop()
        self.observer.join(timeout=5)

    def _on_event(self, event):
        suspicious = self._is_suspicious_file(event["path"])
        if suspicious:
            event["suspicious"] = True
            event["reason"] = suspicious

        if self.callback:
            self.callback(event)

    def _is_suspicious_file(self, file_path: str) -> Optional[str]:
        """Check if a file change is suspicious."""
        suspicious_extensions = [".exe", ".dll", ".bat", ".ps1", ".vbs", ".js"]
        suspicious_names = ["mimikatz", "locky", "cryptolocker", "wannacry"]

        file_name = os.path.basename(file_path).lower()
        file_ext = os.path.splitext(file_path)[1].lower()

        if file_ext in suspicious_extensions:
            return f"Suspicious file extension: {file_ext}"

        for name in suspicious_names:
            if name in file_name:
                return f"Suspicious file name: {file_name}"

        return None

    def get_file_hash(self, file_path: str) -> Optional[str]:
        """Get SHA-256 hash of a file."""
        try:
            sha256 = hashlib.sha256()
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except:
            return None


if __name__ == "__main__":
    def on_file_event(event):
        status = "⚠ SUSPICIOUS" if event.get("suspicious") else "✓ Normal"
        print(f"[{event['timestamp']}] {status} - {event['action']} - {event['path']} - {event.get('reason', '')}")

    import os
    paths = [os.path.expanduser("~\\Documents")]
    monitor = FileMonitor(callback=on_file_event, paths=paths)
    monitor.start()
    print("Monitoring file changes... Press Ctrl+C to stop")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        monitor.stop()