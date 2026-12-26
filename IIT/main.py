"""SENTRA Autonomous — Main Launcher."""
from __future__ import annotations

import sys
from pathlib import Path

from PySide6.QtWidgets import QApplication

from core.config import Config
from core.storage import Storage
from core.event_bus import EventBus
from ingest.browser_bridge import start_server
from ui.main_window import FloatingWindow


def main():
    cfg = Config()
    cfg.ensure_dirs()
    storage = Storage(cfg.db_path)
    bus = EventBus()

    # Start FastAPI browser bridge in background thread
    print(f"[*] Starting SENTRA API bridge on http://{cfg.api_host}:{cfg.api_port} ...")
    start_server(cfg, storage, bus)

    # Start PySide6 desktop UI
    app = QApplication(sys.argv)
    window = FloatingWindow(storage, cfg)
    window.show()

    print("[*] SENTRA Autonomous Guardian running. Press Ctrl+C or close window to exit.")
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
