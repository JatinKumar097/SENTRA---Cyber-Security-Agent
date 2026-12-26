"""Verdict engine: fuses signals into a ThreatVerdict with provenance."""
from __future__ import annotations

from typing import List

from core.models import ThreatVerdict, VerdictLabel, VerdictSource
from analysis.url_reputation import score_url, SUSPICIOUS_TLDS, SCAM_KEYWORDS
from analysis.ml_classifier import URLClassifier


# Thresholds
MALICIOUS_THRESHOLD = 0.75
SUSPICIOUS_THRESHOLD = 0.4
# Auto-block threshold: fused score at/above this + MALICIOUS label = block without
# user confirmation. Confirmed intel always auto-blocks at score 1.0.
AUTO_BLOCK_THRESHOLD = 0.85


def _looks_like_scam(url: str) -> bool:
    """Heuristic: suspicious TLD plus scam keyword anywhere = likely scam/phishing.

    Deliberately broad for known-bad patterns; these decisions are still
    recorded with evidence and can be reviewed/unblocked from the app.
    """
    try:
        from urllib.parse import urlparse
        host = (urlparse(url).hostname or "").lower()
    except Exception:
        return False
    low = url.lower()
    bad_tld = any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)
    scam_kw = any(k in low for k in SCAM_KEYWORDS)
    return bad_tld and scam_kw


class VerdictEngine:
    def __init__(self, classifier: URLClassifier | None = None):
        self.classifier = classifier or URLClassifier()

    def evaluate_url(self, event_id: str, url: str, confirmed_bad: bool = False) -> ThreatVerdict:
        evidence: List[str] = []
        # 1. Confirmed intel (highest authority) — always auto-block
        if confirmed_bad:
            return ThreatVerdict(
                event_id=event_id, score=1.0, label=VerdictLabel.MALICIOUS,
                source=VerdictSource.CONFIRMED_INTEL, evidence=["confirmed threat intel"],
            )

        # 2. Heuristic
        h_score, h_ev = score_url(url)
        evidence.extend(h_ev)

        # 3. ML prediction (only if model ready; never overrides confirmed)
        ml_score = None
        ml_label = None
        if self.classifier.is_ready():
            ml_score, ml_label = self.classifier.predict(url)
            evidence.append(f"ml:{ml_label}={ml_score:.2f}")

        # Fuse: take max of heuristic & ml (conservative)
        fused = h_score
        source = VerdictSource.HEURISTIC
        if ml_score is not None:
            if ml_score > fused:
                fused = ml_score
                source = VerdictSource.ML_PREDICTION

        if fused >= SUSPICIOUS_THRESHOLD:
            label = VerdictLabel.MALICIOUS
        else:
            label = VerdictLabel.CLEAN

        return ThreatVerdict(
            event_id=event_id, score=round(fused, 3), label=label,
            source=source, evidence=evidence,
        )

    def should_auto_block(self, verdict: ThreatVerdict, url: str = "") -> bool:
        """Return True if this verdict warrants blocking without user confirmation."""
        # 1. Confirmed intel (always)
        if verdict.source == VerdictSource.CONFIRMED_INTEL:
            return True

        # 2. Aggressive Heuristic: If it has scam keywords AND suspicious TLD, block.
        if url and _looks_like_scam(url):
            return True

        # 3. High-score block (Score >= 0.70 is enough for auto-block now)
        if verdict.score >= 0.70:
            return True

        return False
