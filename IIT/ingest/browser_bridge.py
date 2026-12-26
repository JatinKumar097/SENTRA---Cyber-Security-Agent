"""Browser bridge: FastAPI server runner."""
from __future__ import annotations

import threading
import uvicorn

from api.server import create_app
from core.config import Config
from core.storage import Storage
from core.event_bus import EventBus
from api.routes_events import configure as configure_events


def start_server(config: Config, storage: Storage, bus: EventBus) -> threading.Thread:
    configure_events(storage, bus, config)

    def run():
        app = create_app()
        uvicorn.run(app, host=config.api_host, port=config.api_port, log_level="warning")

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t
