"""
intelligence/threat_scoring.py

Combines the four independent signals produced upstream:
  1. AI probability (classifier confidence that the request is malicious)
  2. Behaviour score (sliding-window rate/burst analysis per IP)
  3. Heuristic score (regex/rule-based signature matches)
  4. IP reputation score (historical violations for this source IP)

into a single weighted 0-100 threat score, then maps that score onto a
decision: Allow / Log / CAPTCHA / Block, per the thresholds in
configs/settings.yaml.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Dict

from configs.config_loader import get_config


class Decision(str, Enum):
    ALLOW = "allow"
    LOG = "log"
    CAPTCHA = "captcha"
    BLOCK = "block"


@dataclass
class ThreatAssessment:
    ai_probability: float
    behaviour_score: float
    heuristic_score: float
    ip_reputation_score: float
    threat_score: float
    decision: Decision
    contributing_signals: Dict[str, float] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "ai_probability": round(self.ai_probability, 2),
            "behaviour_score": round(self.behaviour_score, 2),
            "heuristic_score": round(self.heuristic_score, 2),
            "ip_reputation_score": round(self.ip_reputation_score, 2),
            "threat_score": round(self.threat_score, 2),
            "decision": self.decision.value,
            "contributing_signals": {k: round(v, 2) for k, v in self.contributing_signals.items()},
        }


class ThreatScoringEngine:
    """Weighted fusion of AI + behavioural + heuristic + reputation signals."""

    def __init__(self) -> None:
        cfg = get_config().data
        self.w_ai = cfg.scoring.weight_ai_probability
        self.w_behaviour = cfg.scoring.weight_behaviour
        self.w_heuristic = cfg.scoring.weight_heuristic
        self.w_reputation = cfg.scoring.weight_ip_reputation

        self.allow_max = cfg.decision_thresholds.allow_max
        self.log_max = cfg.decision_thresholds.log_max
        self.captcha_max = cfg.decision_thresholds.captcha_max

    def score(
        self,
        ai_malicious_probability: float,
        behaviour_score: float,
        heuristic_score: float,
        ip_reputation_score: float,
    ) -> ThreatAssessment:
        ai_component = ai_malicious_probability * 100 * self.w_ai
        behaviour_component = behaviour_score * self.w_behaviour
        heuristic_component = heuristic_score * self.w_heuristic
        reputation_component = ip_reputation_score * self.w_reputation

        total = ai_component + behaviour_component + heuristic_component + reputation_component
        total = max(0.0, min(100.0, total))

        decision = self._decide(total)

        return ThreatAssessment(
            ai_probability=ai_malicious_probability * 100,
            behaviour_score=behaviour_score,
            heuristic_score=heuristic_score,
            ip_reputation_score=ip_reputation_score,
            threat_score=total,
            decision=decision,
            contributing_signals={
                "ai_component": ai_component,
                "behaviour_component": behaviour_component,
                "heuristic_component": heuristic_component,
                "reputation_component": reputation_component,
            },
        )

    def _decide(self, total: float) -> Decision:
        if total <= self.allow_max:
            return Decision.ALLOW
        if total <= self.log_max:
            return Decision.LOG
        if total <= self.captcha_max:
            return Decision.CAPTCHA
        return Decision.BLOCK
