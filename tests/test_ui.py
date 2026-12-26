"""Tests for UI components."""
from __future__ import annotations

import tempfile
from pathlib import Path

from PySide6.QtWidgets import QApplication

from core.config import Config
from core.models import Action, ActionStatus, ActionType, EventKind, EventSource, SecurityEvent, ThreatVerdict, VerdictLabel, VerdictSource
from core.storage import Storage
from ui.main_window import FloatingWindow


def test_floating_window_init():
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as d:
        st = Storage(Path(d) / "t.db")
        cfg = Config()
        win = FloatingWindow(st, cfg)
        assert win is not None
        win.close()


def test_stop_alert_button_resets_window():
    app = QApplication.instance() or QApplication([])
    with tempfile.TemporaryDirectory() as d:
        st = Storage(Path(d) / "t.db")
        cfg = Config()
        win = FloatingWindow(st, cfg)
        win._play_alert_sound = lambda: None  # avoid audible beep during tests

        ev = SecurityEvent(source=EventSource.BROWSER, kind=EventKind.URL_VISIT, payload={"url": "http://bad.example"})
        st.insert_event(ev)
        verdict = ThreatVerdict(
            event_id=ev.id,
            score=0.95,
            label=VerdictLabel.MALICIOUS,
            source=VerdictSource.CONFIRMED_INTEL,
            evidence=["test"],
        )
        st.insert_verdict(verdict)
        action = Action(
            verdict_id=verdict.id,
            action_type=ActionType.BLOCK_URL,
            target="bad.example",
            reversible=True,
            status=ActionStatus.APPLIED,
        )
        st.insert_action(action)

        win.load_history()
        assert win._alert_timer.isActive()
        assert "#2a1010" in win.styleSheet()
        assert not win.alert_banner.isHidden()

        win.btn_stop_alert.click()
        assert not win._alert_timer.isActive()
        assert "#181818" in win.styleSheet()
        assert win.alert_banner.isHidden()
        assert "1 threat(s) blocked so far" in win.status_lbl.text()

        # Subsequent poll should not re-trigger the alert for the same block
        win.load_history()
        assert not win._alert_timer.isActive()
        assert "#181818" in win.styleSheet()
        win.close()
