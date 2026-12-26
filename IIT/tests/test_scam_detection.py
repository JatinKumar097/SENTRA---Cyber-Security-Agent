"""Sanity checks for scam detection vs legit sites."""
from analysis.url_reputation import score_url
from analysis.verdict_engine import VerdictEngine
from core.models import VerdictLabel

ENG = VerdictEngine()
SCAM = "https://offerintrob.online/Recharge/id=0aPdPyjn"
LEGIT = [
    "https://www.hdfcbank.com",
    "https://www.sbi.co.in",
    "https://www.paytm.com",
    "https://www.google.com",
    "https://www.instagram.com",
]


def test_scam_url_auto_blocks():
    s, ev = score_url(SCAM)
    v = ENG.evaluate_url("e1", SCAM)
    ab = ENG.should_auto_block(v, SCAM)
    print(f"SCAM   score={s} label={v.label.value} auto_block={ab}")
    assert s >= 0.75, f"expected MALICIOUS (>=0.75), got {s}"
    assert v.label == VerdictLabel.MALICIOUS
    assert ab is True, "scam URL should auto-block"


def test_legit_domains_clean():
    for legit in LEGIT:
        sv, _ = score_url(legit)
        vv = ENG.evaluate_url("x", legit)
        ab2 = ENG.should_auto_block(vv, legit)
        print(f"LEGIT  score={sv} label={vv.label.value} auto_block={ab2}")
        assert sv < 0.4, f"{legit} too high ({sv})"
        assert vv.label != VerdictLabel.MALICIOUS, f"{legit} flagged malicious!"
        assert ab2 is False, f"{legit} should NOT auto-block!"
