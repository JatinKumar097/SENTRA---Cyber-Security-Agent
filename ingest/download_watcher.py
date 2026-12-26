"""Download watcher (passive, read-only metadata)."""
from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from typing import Callable, Optional

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer


class DownloadHandler(FileSystemEventHandler):
    def __init__(self, on_new: Callable[[str], None]):
        self.on_new = on_new

    def on_created(self, event):
        if event.is_directory:
            return
        self.on_new(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        self.on_new(event.dest_path)


class DownloadWatcher:
    def __init__(self, watch_dir: str, on_new: Callable[[str], None]):
        self.watch_dir = watch_dir
        self.handler = DownloadHandler(on_new)
        self.observer = Observer()

    def start(self) -> None:
        Path(self.watch_dir).mkdir(parents=True, exist_ok=True)
        self.observer.schedule(self.handler, self.watch_dir, recursive=False)
        self.observer.start()

    def stop(self) -> None:
        self.observer.stop()
        self.observer.join()


def file_sha256(path: str) -> Optional[str]:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


def file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return -1
