"""Combine detector layers into the analyst-facing verdict."""

from dataclasses import dataclass
from datetime import datetime, timezone
import logging
from typing import Any

from detector.enrich import enrich_url
from detector.features import defang_url, parse_url
from detector.intel import check_intelligence
from detector.ml import analyze_ml
from detector.rules import PHISHING_THRESHOLD, SUSPICIOUS_THRESHOLD, analyze_rules
from detector.types import LayerResult

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Verdict:
    url: str
    defanged_url: str
    label: str
    risk_score: int
    reasons: list[str]
    evidence: dict[str, dict[str, Any]]
    checked_at: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "url": self.defanged_url,
            "defanged_url": self.defanged_url,
            "label": self.label,
            "risk_score": self.risk_score,
            "reasons": list(self.reasons),
            "evidence": self.evidence,
            "checked_at": self.checked_at,
        }


def _aggregate(layers: dict[str, LayerResult]) -> int:
    rules = layers["rules"].risk_score
    weights = {"rules": 0.60, "ml": 0.20, "enrichment": 0.10, "intel": 0.10}
    active = [
        weight
        for name, weight in weights.items()
        if layers[name].status == "ok"
    ]
    weighted = sum(
        layers[name].risk_score * weight
        for name, weight in weights.items()
        if layers[name].status == "ok"
    ) / sum(active) if active else 0
    strongest_layer = max(
        (layers[name].risk_score for name in weights if layers[name].status == "ok"),
        default=0,
    )
    combined = round(0.75 * strongest_layer + 0.25 * weighted)
    scores = [combined]
    if rules >= PHISHING_THRESHOLD:
        scores.append(rules)
    if layers["intel"].data.get("confirmed_malicious"):
        scores.append(95)
    score = max(0, min(100, max(scores)))
    if (
        layers["intel"].data.get("allowlisted")
        and score < PHISHING_THRESHOLD
        and not layers["intel"].data.get("confirmed_malicious")
    ):
        score = max(0, score - 15)
    return score


def _run_layer(name: str, function, *args, **kwargs) -> LayerResult:
    try:
        return function(*args, **kwargs)
    except Exception as error:
        logger.warning("%s layer failed (%s); continuing.", name, type(error).__name__)
        return LayerResult(
            status="error",
            reasons=[f"{name.title()} layer failed; remaining layers continue."],
            data={"error": type(error).__name__},
        )


def build_verdict(
    url: str,
    layers: dict[str, LayerResult],
) -> Verdict:
    safe_url = defang_url(url)
    score = _aggregate(layers)
    if score >= PHISHING_THRESHOLD:
        label = "PHISHING"
    elif score >= SUSPICIOUS_THRESHOLD:
        label = "SUSPICIOUS"
    else:
        label = "SAFE"

    reasons = [
        f"{name.title()}: {reason}"
        for name, result in layers.items()
        for reason in result.reasons
    ]
    return Verdict(
        url=safe_url,
        defanged_url=safe_url,
        label=label,
        risk_score=score,
        reasons=reasons,
        evidence={name: result.to_dict() for name, result in layers.items()},
        checked_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def scan_url(
    url: str,
    *,
    use_ml: bool = True,
    enrich: bool = False,
    intelligence: bool = True,
) -> Verdict:
    parsed = parse_url(url)
    layers = {
        "rules": _run_layer("rules", analyze_rules, parsed),
        "ml": (
            _run_layer("ml", analyze_ml, parsed)
            if use_ml
            else LayerResult(status="skipped", reasons=["ML layer disabled."])
        ),
        "enrichment": _run_layer("enrichment", enrich_url, parsed, enabled=enrich),
        "intel": _run_layer("intel", check_intelligence, parsed, enabled=intelligence),
    }
    return build_verdict(url, layers)
