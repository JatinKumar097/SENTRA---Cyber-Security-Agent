"""Smoke test for API ingest flow."""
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


@pytest.fixture
def client():
    with tempfile.TemporaryDirectory() as d:
        storage = Storage(Path(d) / "t.db")
        bus = EventBus()
        cfg = Config()
        configure(storage, bus, cfg)
        app = create_app()
        yield TestClient(app), storage, bus


def test_health(client):
    c, *_ = client
    r = c.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_ingest_and_list(client):
    c, storage, bus = client
    seen = []
    bus.subscribe("event", lambda e: seen.append(e.id))
    r = c.post("/events/ingest", json={"source": "browser", "kind": "url_visit", "payload": {"url": "https://example.com"}})
    assert r.status_code == 200
    eid = r.json()["id"]
    assert len(seen) == 1
    r2 = c.get("/events")
    assert any(e["id"] == eid for e in r2.json())
    r3 = c.get(f"/events/{eid}")
    assert r3.status_code == 200
