"""Integration tests using TestClient."""
from __future__ import annotations

import tempfile
from pathlib import Path
import pytest
from fastapi.testclient import TestClient

from api.server import create_app
from api.routes_events import configure
from core.config import Config
from core.event_bus import EventBus
from core.storage import Storage
from ui.main_window import FloatingWindow
from PySide6.QtWidgets import QApplication


@pytest.fixture
def integration_env():
    with tempfile.TemporaryDirectory() as d:
        st = Storage(Path(d) / "test.db")
        bus = EventBus()
        cfg = Config()
        configure(st, bus, cfg)
        app = create_app()
        client = TestClient(app)
        yield client, st, bus, cfg


def test_e2e_flow(integration_env):
    client, st, bus, cfg = integration_env
    # 1. Ingest event via API
    r = client.post("/events/ingest", json={
        "source": "browser",
        "kind": "url_visit",
        "payload": {"url": "https://malicious-test.xyz"}
    })
    assert r.status_code == 200
    eid = r.json()["id"]

    # 2. Verify stored in DB
    ev = st.get_event(eid)
    assert ev is not None
    assert "malicious-test.xyz" in ev["payload"]

    # 3. Verify UI can load it without error
    app = QApplication.instance() or QApplication([])
    win = FloatingWindow(st, cfg)
    win.load_history()
    assert win.table.rowCount() == 1
    win.close()
