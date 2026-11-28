"""Explainable heuristic rules for URL triage."""

import re

from detector.features import ParsedURL
from detector.types import LayerResult


PHISHING_THRESHOLD = 50
SUSPICIOUS_THRESHOLD = 20
KEYWORDS = {
    "login",
    "verify",
    "secure",
    "update",
    "bank",
    "account",
    "password",
    "confirm",
    "paypal",
    "amazon",
}


def analyze_rules(parsed: ParsedURL) -> LayerResult:
    score = 0
    reasons: list[str] = []
    host = parsed.host
    features = parsed.features
    domain_tokens = set(re.findall(r"[a-z0-9]+", host))
    path_tokens = set(re.findall(r"[a-z0-9]+", parsed.path.lower()))

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        reasons.append(reason)

    if parsed.parts.scheme.lower() == "http":
        add(3, "The URL uses HTTP rather than HTTPS.")
    if features["has_at"]:
        add(55, "The authority contains user information before the actual host (@).")
    if features["has_ip"]:
        add(55, "The hostname is an IP address rather than a registered domain.")
    if features["has_shortener"]:
        add(55, "The hostname is a known URL-shortening service.")
    if features["has_punycode"]:
        add(45, "The hostname contains an encoded punycode label (xn--).")
    if features["has_suspicious_tld"]:
        add(18, "The hostname uses a higher-risk TLD.")
    if features["subdomain_count"] >= 3:
        add(18, f"The hostname has {features['subdomain_count']} subdomain levels.")
    if host.count(".") > 3 and not features["has_ip"]:
        add(8, "The hostname contains more than three dots.")
    if host.count("-") >= 2:
        add(6, "The hostname contains multiple hyphens.")
    if features["url_length"] > 100:
        add(5, "The URL is unusually long.")

    domain_matches = sorted(KEYWORDS.intersection(domain_tokens))
    path_matches = sorted(KEYWORDS.intersection(path_tokens))
    if domain_matches:
        add(
            min(36, len(domain_matches) * 9),
            "Risk keywords in hostname: " + ", ".join(domain_matches) + ".",
        )
    if path_matches:
        add(
            min(15, len(path_matches) * 5),
            "Risk keywords in path: " + ", ".join(path_matches) + ".",
        )

    score = min(100, score)
    return LayerResult(
        status="ok",
        risk_score=score,
        reasons=reasons,
        data={
            "thresholds": {
                "suspicious": SUSPICIOUS_THRESHOLD,
                "phishing": PHISHING_THRESHOLD,
            },
            "features": dict(features),
        },
    )
