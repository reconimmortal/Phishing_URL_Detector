"""Shared result types for detector layers."""

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class LayerResult:
    status: str
    risk_score: int = 0
    reasons: list[str] = field(default_factory=list)
    data: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "risk_score": self.risk_score,
            "reasons": list(self.reasons),
            "data": dict(self.data),
        }
