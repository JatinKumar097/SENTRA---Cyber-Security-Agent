"""Tests for core storage & models."""
from __future__ import annotations

import tempfile
from pathlib import Path

from core.event_bus import EventBus
from core.models import (
    Action,
    ActionType,
    ActionStatus,
    EventKind,
    EventSource,
    SecurityEvent,
    ThreatVerdict,
    VerdictLabel,
    VerdictSource,
)
from core.storage import Storage


def test_event_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        st = Storage(Path(d) / "t.db")
        ev = SecurityEvent(source=EventSource.BROWSER, kind=EventKind.URL_VISIT, payload={"url": "https://x.com"})
        st.insert_event(ev)
        got = st.get_event(ev.id)
        assert got is not None
        assert got["id"] == ev.id
        assert "x.com" in got["payload"]
        assert len(st.list_events()) == 1


def test_verdict_and_action():
    with tempfile.TemporaryDirectory() as d:
        st = Storage(Path(d) / "t.db")
        ev = SecurityEvent(source=EventSource.BROWSER, kind=EventKind.URL_VISIT, payload={"url": "https://bad"})
        st.insert_event(ev)
        v = ThreatVerdict(event_id=ev.id, score=0.9, label=VerdictLabel.MALICIOUS,
                          source=VerdictSource.CONFIRMED_INTEL, evidence=["intel hit"])
        st.insert_verdict(v)
        a = Action(verdict_id=v.id, action_type=ActionType.BLOCK_URL, target="https://bad")
        st.insert_action(a)
        st.update_action_status(a.id, ActionStatus.APPLIED, applied_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc))
        rows = st.list_actions()
        assert rows[0]["status"] == "applied"
        assert rows[0]["applied_at"] is not None


def test_event_bus():
    bus = EventBus()
    seen = []
    bus.subscribe("t", lambda p: seen.append(p))
    bus.publish("t", 42)
    assert seen == [42]
    # a failing subscriber must not break others
    bus.subscribe("t", lambda p: (_ for _ in ()).throw(RuntimeError("boom")))
    bus.subscribe("t", lambda p: seen.append(p + 1))
    bus.publish("t", 10)
    assert 11 in seen
