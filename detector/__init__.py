"""Layered URL triage core with compatibility exports for the original prototype."""

from dataclasses import dataclass

from detector.features import FEATURE_NAMES, defang_url, extract_url_features, parse_url
from detector.ml import MODEL_PATH
from detector.rules import analyze_rules
from detector.verdict import Verdict, scan_url

PHISHING_LABEL = "PHISHING URL"
SAFE_LABEL = "SAFE URL"


@dataclass(frozen=True)
class LegacyDetectionResult:
    label: str
    score: int
    reasons: list[str]
    method: str


DetectionResult = LegacyDetectionResult


def analyze_url(url: str, use_ml: bool = True) -> LegacyDetectionResult:
    verdict = scan_url(url, use_ml=use_ml, enrich=False, intelligence=False)
    label = PHISHING_LABEL if verdict.label in {"PHISHING", "SUSPICIOUS"} else SAFE_LABEL
    rule_evidence = verdict.evidence["rules"]
    method = (
        "machine-learning"
        if verdict.evidence["ml"]["status"] == "ok"
        else "rules"
    )
    return LegacyDetectionResult(
        label=label,
        score=rule_evidence["risk_score"],
        reasons=rule_evidence["reasons"],
        method=method,
    )


def detect_phishing(url: str) -> str:
    """Preserve the prototype's two-label function for existing callers."""
    return analyze_url(url).label


__all__ = [
    "FEATURE_NAMES",
    "DetectionResult",
    "LegacyDetectionResult",
    "MODEL_PATH",
    "PHISHING_LABEL",
    "SAFE_LABEL",
    "Verdict",
    "analyze_rules",
    "analyze_url",
    "defang_url",
    "detect_phishing",
    "extract_url_features",
    "parse_url",
    "scan_url",
]
