"""Retrain the URL classifier with a small curated dataset.

The ML layer is a weak secondary signal; the heuristic engine (and the
scam/phishing keyword rules) is the primary detector. This dataset is
deliberately small and balanced so the model learns general shape features
without becoming overconfident on unseen real-world traffic.
"""
from __future__ import annotations

from analysis.ml_classifier import URLClassifier


MALICIOUS = [
    "https://offerintrob.online/Recharge/id=0aPdPyjn",
    "http://192.168.1.5/login?verify=1",
    "https://secure-bank-login.xyz/verify-account",
    "http://suspended-account.tk/unlock?otp=1234",
    "https://prize-winner.top/claim/free-money",
    "https://wallet-updates.icici-verify.click/pan",
    "http://198.51.100.7/recharge/otp",
    "https://account-confirm.ml/secure/update",
]

CLEAN = [
    "https://www.google.com",
    "https://www.google.com/search?q=up",
    "https://www.youtube.com",
    "https://www.hdfcbank.com",
    "https://www.sbi.co.in",
    "https://www.paytm.com",
    "https://www.instagram.com",
    "https://example.com/about",
    "https://example.com/contact",
    "https://www.wikipedia.org",
    "https://www.microsoft.com",
    "https://www.apple.com",
    "https://www.amazon.in",
    "https://www.flipkart.com",
]


def main() -> None:
    clf = URLClassifier()
    urls = MALICIOUS + CLEAN
    labels = [1] * len(MALICIOUS) + [0] * len(CLEAN)
    clf.train(urls, labels)
    print(f"Trained on {len(urls)} URLs ({len(MALICIOUS)} malicious, {len(CLEAN)} clean)")
    print("Sanity predictions:")
    for u in MALICIOUS[:2] + CLEAN[:4]:
        p, lab = clf.predict(u)
        print(f"  {lab:20s} p={p:.2f}  {u}")


if __name__ == "__main__":
    main()
