"""Heuristic URL reputation (offline, no remote calls).

Implements the URL-analysis portion of the website_threat_detection_parameters
spec: typosquatting, homograph, suspicious subdomains, length, random strings,
IP-based, misleading TLDs, suspicious encoding, brand impersonation, suspicious
query params, excessive params, embedded credentials, punycode, suspicious ports,
and URL shortener abuse.
"""
from __future__ import annotations

import re
import math
from urllib.parse import urlparse, parse_qs, unquote

SUSPICIOUS_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click", ".loan",
    ".online", ".site", ".shop", ".buzz", ".rest", ".work", ".info", ".biz",
}
PHISHING_KEYWORDS = ["login", "verify", "account", "secure", "update", "confirm", "bank", "password", "signin"]
SCAM_KEYWORDS = [
    "offer", "free", "cash", "money", "prize", "winner", "lottery", "win", "reward", "bonus",
    "urgent", "suspended", "locked", "unlock", "claim", "gift", "promo", "discount",
    "recharge", "kyc", "aadhaar", "pan", "upi", "wallet", "irctc",
    "otp", "auth", "verification", "refund", "cashback", "cash-back",
    "festival", "diwali", "holi", "new year", "independence",
    "rsome", "recharge", "modi", "yojana", "pmay", "freebies",
]
BRANDS = [
    "google", "facebook", "microsoft", "apple", "amazon", "paypal", "netflix",
    "instagram", "whatsapp", "twitter", "linkedin", "sbi", "hdfc", "icici",
    "axis", "paytm", "phonepe", "gpay", "irctc", "flipkart", "bankofbaroda",
]
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "cutt.ly", "shorte.st", "rebrand.ly", "tiny.cc", "rb.gy",
}
SUSPICIOUS_PARAMS = {"redirect", "url", "next", "return", "dest", "destination",
                     "target", "goto", "link", "continue", "r", "u", "redir"}
IP_HOST_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
PUNYCODE_RE = re.compile(r"xn--")
HOMOGLYPH_CHARS = set("аеіорсухАЕІОРСУХ")  # Cyrillic lookalikes
RANDOM_STRING_RE = re.compile(r"[a-z0-9]{10,}")  # long random-looking tokens


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    from collections import Counter
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def score_url(url: str) -> tuple[float, list[str]]:
    """Return (score 0..1, evidence list). Higher = more suspicious."""
    evidence: list[str] = []
    score = 0.0
    try:
        p = urlparse(url)
    except Exception:
        return 1.0, ["unparseable url"]

    host = (p.hostname or "").lower()
    if not host:
        return 1.0, ["missing host"]

    # IP-based URL
    if IP_HOST_RE.match(host):
        score += 0.35
        evidence.append("ip-as-host")

    # Suspicious TLD
    bad_tld = any(host.endswith(tld) for tld in SUSPICIOUS_TLDS)
    if bad_tld:
        score += 0.30
        evidence.append("suspicious-tld")

    # Embedded credentials (userinfo in URL)
    if "@" in (p.netloc or ""):
        score += 0.25
        evidence.append("embedded-credentials")

    # No HTTPS
    if p.scheme != "https":
        score += 0.10
        evidence.append("no-https")

    low = url.lower()

    # Scam keywords — hostname is stronger signal
    hostname_scam = [k for k in SCAM_KEYWORDS if k in host]
    if hostname_scam:
        score += min(0.55, 0.25 * len(hostname_scam))
        evidence.append("scam-keywords-host:" + ",".join(hostname_scam))

    path_scam = [k for k in SCAM_KEYWORDS if k in low and k not in host]
    if path_scam:
        score += min(0.25, 0.10 * len(path_scam))
        evidence.append("scam-keywords:" + ",".join(path_scam))

    # Phishing keywords
    kw_hits = [k for k in PHISHING_KEYWORDS if k in low]
    if kw_hits:
        score += min(0.30, 0.10 * len(kw_hits))
        evidence.append("phishing-keywords:" + ",".join(kw_hits))

    # Combo: suspicious TLD + scam keyword
    if bad_tld and (hostname_scam or path_scam):
        score += 0.15
        evidence.append("scam-tld-plus-keywords")

    # Long URL
    if len(url) > 120:
        score += 0.10
        evidence.append("long-url")

    # Excessive subdomains
    if host.count(".") >= 4:
        score += 0.15
        evidence.append("many-subdomains")

    # URL shortener abuse
    if any(host == s or host.endswith("." + s) for s in URL_SHORTENERS):
        score += 0.25
        evidence.append("url-shortener")

    # Punycode / homograph
    if PUNYCODE_RE.search(host):
        score += 0.30
        evidence.append("punycode-domain")
    if any(c in HOMOGLYPH_CHARS for c in host):
        score += 0.35
        evidence.append("homograph-chars")

    # Brand impersonation (typosquatting): brand name in a non-official domain
    for brand in BRANDS:
        if brand in host:
            # official domains usually have brand as the registered domain label
            labels = host.split(".")
            if len(labels) >= 2 and labels[-2] != brand and not host.endswith(f"{brand}.com") and not host.endswith(f"{brand}.org") and not host.endswith(f"{brand}.in") and not host.endswith(f"{brand}.co.in"):
                score += 0.25
                evidence.append(f"brand-impersonation:{brand}")
                break

    # Suspicious query parameters
    try:
        qs = parse_qs(p.query)
        param_names = set(qs.keys())
        if param_names & SUSPICIOUS_PARAMS:
            score += 0.15
            evidence.append("suspicious-redirect-param")
        if len(qs) > 8:
            score += 0.10
            evidence.append("excessive-url-params")
        # Random-looking long query values
        for v in qs.values():
            for val in v:
                if len(val) >= 16 and _shannon_entropy(val) > 3.5:
                    score += 0.10
                    evidence.append("random-query-string")
                    break
    except Exception:
        pass

    # Suspicious URL encoding (percent-encoded suspicious chars)
    if "%" in url:
        try:
            decoded = unquote(url)
            if decoded != url and any(k in decoded.lower() for k in ["javascript:", "data:", "<script"]):
                score += 0.40
                evidence.append("suspicious-url-encoding")
        except Exception:
            pass

    # Suspicious port numbers
    if p.port is not None and p.port not in (80, 443, 8080, 8443):
        score += 0.15
        evidence.append(f"suspicious-port:{p.port}")

    # Random-looking hostname (high entropy, long labels)
    for label in host.split("."):
        if len(label) >= 12 and _shannon_entropy(label) > 3.6:
            score += 0.15
            evidence.append("random-hostname")
            break

    # Misleading domain extensions (e.g. .com.evil.com)
    if host.count(".") >= 3:
        # possible subdomain abuse: brand.com.evil.tld
        parts = host.split(".")
        if len(parts) >= 4 and parts[-2] in ("com", "org", "net", "gov", "edu"):
            score += 0.20
            evidence.append("misleading-domain-extension")

    return min(score, 1.0), evidence
