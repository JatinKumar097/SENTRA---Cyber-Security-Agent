"""Tests for analysis module."""
from __future__ import annotations

from analysis.url_reputation import score_url
from analysis.verdict_engine import VerdictEngine
from core.models import VerdictLabel, VerdictSource


def test_heuristic_flags_ip_host():
    s, ev = score_url("http://192.168.1.5/login?verify=1")
    assert s >= 0.4
    assert "ip-as-host" in ev


def test_clean_url_low_score():
    s, _ = score_url("https://www.example.com/about")
    assert s < 0.4


def test_confirmed_intel_overrides():
    eng = VerdictEngine()
    v = eng.evaluate_url("e1", "https://example.com", confirmed_bad=True)
    assert v.label == VerdictLabel.MALICIOUS
    assert v.source == VerdictSource.CONFIRMED_INTEL
    assert v.score == 1.0


def test_heuristic_verdict_source():
    eng = VerdictEngine()
    v = eng.evaluate_url("e2", "http://192.168.1.5/login")
    assert v.source in (VerdictSource.HEURISTIC, VerdictSource.ML_PREDICTION)
    assert v.label in (VerdictLabel.SUSPICIOUS, VerdictLabel.MALICIOUS)
