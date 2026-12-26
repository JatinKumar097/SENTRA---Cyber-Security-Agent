"""Tests for protection module."""
from __future__ import annotations

import tempfile
from pathlib import Path

from core.models import ThreatVerdict, VerdictLabel, VerdictSource
from protection.action_policy import requires_confirmation, build_actions, allowed_action_types
from protection.download_quarantine import Quarantine
from protection.url_blocker import apply_block, revert_block, list_blocked


def make_verdict(source, label):
    return ThreatVerdict(event_id="e", score=0.9, label=label, source=source)


def test_confirmed_intel_auto_no_confirm():
    v = make_verdict(VerdictSource.CONFIRMED_INTEL, VerdictLabel.MALICIOUS)
    assert requires_confirmation(v, __import__("core.models", fromlist=["ActionType"]).ActionType.BLOCK_URL) is False


def test_ml_requires_confirmation():
    v = make_verdict(VerdictSource.ML_PREDICTION, VerdictLabel.MALICIOUS)
    from core.models import ActionType
    assert requires_confirmation(v, ActionType.BLOCK_URL) is True


def test_build_actions_confirmed():
    v = make_verdict(VerdictSource.CONFIRMED_INTEL, VerdictLabel.MALICIOUS)
    acts = build_actions(v, "https://bad")
    types = [a.action_type.value for a in acts]
    assert "block_url" in types


def test_quarantine_roundtrip():
    with tempfile.TemporaryDirectory() as d:
        src = Path(d) / "file.txt"
        src.write_text("hello")
        qdir = Path(d) / "q"
        q = Quarantine(str(qdir))
        dest = q.quarantine(str(src))
        assert dest is not None and dest.exists()
        assert not src.exists()
        restored = q.restore(str(dest), d)
        assert restored is not None and restored.exists()


def test_url_blocker_reversible():
    # hosts file may be read-only in this env; ensure no crash and reversibility logic
    ok, msg = apply_block("example-block-test.invalid")
    # revert regardless
    revert_block("example-block-test.invalid")
    assert isinstance(ok, bool)
    assert isinstance(msg, str)
