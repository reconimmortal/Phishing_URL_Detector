"""Rule-based and optional machine-learning URL detection."""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
import ipaddress
from pathlib import Path
import re
from urllib.parse import SplitResult, urlsplit


PHISHING_LABEL = "PHISHING URL"
SAFE_LABEL = "SAFE URL"
MODEL_PATH = Path(__file__).resolve().parent / "model" / "phishing_url_detector.joblib"

FEATURE_NAMES = (
    "url_length",
    "dot_count",
    "hyphen_count",
    "digit_count",
    "subdomain_count",
    "has_at",
    "has_ip",
    "uses_https",
    "keyword_count",
    "has_shortener",
    "has_punycode",
    "has_suspicious_tld",
)

SUSPICIOUS_KEYWORDS = (
    "login",
    "verify",
    "secure",
    "update",
    "bank",
    "account",
    "password",
    "confirm",
)

URL_SHORTENERS = (
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "rebrand.ly",
    "shorturl.at",
    "cutt.ly",
    "rb.gy",
    "s.id",
    "soo.gd",
)

SUSPICIOUS_TLDS = {
    "click",
    "country",
    "ga",
    "gq",
    "icu",
    "ml",
    "mov",
    "stream",
    "tk",
    "top",
    "work",
    "xyz",
    "zip",
}


@dataclass(frozen=True)
class DetectionResult:
    label: str
    score: int
    reasons: list[str]
    method: str


def _url_parts(url: str) -> tuple[SplitResult, str]:
    candidate = url.strip()
    if not candidate:
        raise ValueError("URL cannot be empty.")

    parsed = urlsplit(candidate if "://" in candidate else f"//{candidate}")
    try:
        host = (parsed.hostname or "").lower()
    except ValueError as error:
        raise ValueError(f"Invalid URL host: {error}") from error
    if not host:
        raise ValueError("URL must contain a hostname.")
    return parsed, host


def _is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _host_is_shortener(host: str) -> bool:
    return any(host == domain or host.endswith(f".{domain}") for domain in URL_SHORTENERS)


def extract_url_features(url: str) -> dict[str, int]:
    """Return numeric URL features in the stable model-training order."""
    try:
        parsed, host = _url_parts(url)
    except ValueError:
        parsed, host = urlsplit(""), ""

    labels = host.split(".") if host and not _is_ip_address(host) else []
    domain_tokens = set(re.findall(r"[a-z0-9]+", host))
    path_tokens = set(re.findall(r"[a-z0-9]+", parsed.path.lower()))
    keyword_count = sum(
        keyword in domain_tokens or keyword in path_tokens
        for keyword in SUSPICIOUS_KEYWORDS
    )
    tld = labels[-1] if labels else ""
    has_punycode = any(label.startswith("xn--") for label in labels)

    return {
        "url_length": len(url.strip()),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "digit_count": sum(character.isdigit() for character in url),
        "subdomain_count": max(0, len(labels) - 2),
        "has_at": int("@" in parsed.netloc),
        "has_ip": int(_is_ip_address(host)),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "keyword_count": keyword_count,
        "has_shortener": int(_host_is_shortener(host)),
        "has_punycode": int(has_punycode),
        "has_suspicious_tld": int(tld in SUSPICIOUS_TLDS),
    }


def _rule_result(url: str) -> DetectionResult:
    score = 0
    reasons: list[str] = []

    try:
        parsed, host = _url_parts(url)
    except ValueError as error:
        return DetectionResult(PHISHING_LABEL, 4, [str(error)], "rules")

    features = extract_url_features(url)
    domain_tokens = set(re.findall(r"[a-z0-9]+", host))
    path_tokens = set(re.findall(r"[a-z0-9]+", parsed.path.lower()))

    if features["url_length"] > 75:
        score += 1
        reasons.append("URL is longer than 75 characters.")
    if parsed.scheme.lower() == "http":
        score += 1
        reasons.append("URL uses HTTP instead of HTTPS.")
    if features["has_at"]:
        score += 2
        reasons.append("The parsed host section contains '@' user information.")
    if host.count("-") >= 2:
        score += 1
        reasons.append("The hostname contains multiple hyphens.")
    if host.count(".") > 3 and not features["has_ip"]:
        score += 1
        reasons.append("The hostname contains more than three dots.")
    if features["has_ip"]:
        score += 3
        reasons.append("The parsed hostname is an IP address.")
    if features["subdomain_count"] >= 3:
        score += 1
        reasons.append(
            f"The hostname has {features['subdomain_count']} subdomain levels."
        )
    if features["has_shortener"]:
        score += 2
        reasons.append("The hostname belongs to a known URL-shortening service.")
    if features["has_punycode"]:
        score += 2
        reasons.append("The hostname contains a punycode label (xn--).")
    if features["has_suspicious_tld"]:
        score += 2
        reasons.append("The hostname uses a TLD commonly associated with suspicious URLs.")

    for keyword in SUSPICIOUS_KEYWORDS:
        found_in: list[str] = []
        if keyword in domain_tokens:
            found_in.append("domain")
        if keyword in path_tokens:
            found_in.append("path")
        if found_in:
            score += 1
            reasons.append(
                f"Suspicious keyword '{keyword}' appears in the "
                f"{' and '.join(found_in)}."
            )

    label = PHISHING_LABEL if score >= 4 else SAFE_LABEL
    return DetectionResult(label, score, reasons, "rules")


@lru_cache(maxsize=1)
def _load_model(model_path: str):
    import joblib

    bundle = joblib.load(model_path)
    if not isinstance(bundle, dict) or "model" not in bundle:
        raise ValueError("The saved model file has an invalid format.")
    if tuple(bundle.get("feature_names", ())) != FEATURE_NAMES:
        raise ValueError("The saved model does not match the current URL features.")
    return bundle["model"]


def analyze_url(url: str, use_ml: bool = True) -> DetectionResult:
    """Return a label, risk score, reasons, and the detector mode used."""
    rules = _rule_result(url)
    try:
        _url_parts(url)
    except ValueError:
        return rules
    if not use_ml or not MODEL_PATH.is_file():
        return rules

    model = _load_model(str(MODEL_PATH))
    features = extract_url_features(url)
    import pandas as pd

    row = pd.DataFrame(
        [[features[name] for name in FEATURE_NAMES]],
        columns=FEATURE_NAMES,
    )
    prediction = str(model.predict(row)[0])
    if prediction not in {PHISHING_LABEL, SAFE_LABEL}:
        raise ValueError(f"Unsupported label in saved model: {prediction!r}")

    class_labels = [str(label) for label in model.classes_]
    if PHISHING_LABEL not in class_labels:
        raise ValueError("The saved model was not trained with a phishing class.")
    phishing_probability = float(
        model.predict_proba(row)[0][class_labels.index(PHISHING_LABEL)]
    )
    reasons = list(rules.reasons)
    if not reasons:
        reasons.append("No rule-based risk indicators were triggered.")
    reasons.append("The label was predicted by the trained Random Forest model.")
    return DetectionResult(
        prediction,
        round(phishing_probability * 100),
        reasons,
        "machine-learning",
    )


def detect_phishing(url: str) -> str:
    """Compatibility wrapper returning the original string label."""
    return analyze_url(url).label
