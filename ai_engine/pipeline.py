"""
ai_engine/pipeline.py

Central orchestrator that wires together every stage of the detection
pipeline described in the project architecture:

    Incoming Request
        -> Feature Extraction        (ai_engine.feature_builder)
        -> AI Classification         (ai_engine.predictor)
        -> Heuristic Verification    (detection.heuristics)
        -> Anomaly Scoring           (detection.anomaly)
        -> Behaviour / IP Reputation (intelligence.ip_reputation)
        -> Threat Score Calculation  (intelligence.threat_scoring)
        -> Attack Classification     (intelligence.attack_classifier)
        -> Decision (Allow/Log/CAPTCHA/Block)

Both the FastAPI middleware (live traffic) and the manual `/scan` endpoint
(replay simulator, tests) call into this single class so the decision logic
never has to be duplicated.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import List

from ai_engine.feature_builder import RawRequest
from ai_engine.predictor import SentinelPredictor, get_predictor
from detection.anomaly import AnomalyDetector
from detection.heuristics import HeuristicEngine
from detection.payload_parser import PayloadParser
from intelligence.attack_classifier import AttackClassification, AttackClassifier
from intelligence.ip_reputation import IPReputationTracker, get_ip_tracker
from intelligence.threat_scoring import ThreatAssessment, ThreatScoringEngine


@dataclass
class PipelineOutcome:
    request: RawRequest
    predicted_class: str
    confidence: float
    class_probabilities: dict
    heuristic_score: float
    triggered_rules: List[str]
    anomaly_score: float
    behaviour_score: float
    ip_reputation_score: float
    assessment: ThreatAssessment
    classification: AttackClassification

    def to_dict(self) -> dict:
        return {
            "predicted_class": self.predicted_class,
            "confidence": round(self.confidence, 4),
            "class_probabilities": {k: round(v, 4) for k, v in self.class_probabilities.items()},
            "heuristic_score": round(self.heuristic_score, 2),
            "triggered_rules": self.triggered_rules,
            "anomaly_score": round(self.anomaly_score, 2),
            "ai_probability": round(self.assessment.ai_probability, 2),
            "behaviour_score": round(self.behaviour_score, 2),
            "ip_reputation_score": round(self.ip_reputation_score, 2),
            "threat_score": round(self.assessment.threat_score, 2),
            "decision": self.assessment.decision.value,
            "severity": self.classification.severity,
            "attack_description": self.classification.description,
        }


class DetectionPipeline:
    """Stateful facade: holds references to all stateful sub-components and
    exposes a single `run(request)` entry point."""

    def __init__(self) -> None:
        self.predictor: SentinelPredictor = get_predictor()
        self.heuristic_engine = HeuristicEngine()
        self.anomaly_detector = AnomalyDetector()
        self.payload_parser = PayloadParser()
        self.ip_tracker: IPReputationTracker = get_ip_tracker()
        self.scoring_engine = ThreatScoringEngine()
        self.attack_classifier = AttackClassifier()

    def run(self, request: RawRequest) -> PipelineOutcome:
        # Whitelisted IPs bypass scoring entirely (still logged upstream if desired).
        prediction = self.predictor.predict(request)
        heuristics = self.heuristic_engine.evaluate(request)
        anomaly = self.anomaly_detector.evaluate(request)
        payload_report = self.payload_parser.inspect(request)  # noqa: F841 (available for future use / dashboard)

        behaviour_score = self.ip_tracker.register_request(request.client_ip)
        ip_reputation_score = self.ip_tracker.get_reputation_score(request.client_ip)

        # Blend the classifier's malicious-class probability with the
        # independent statistical anomaly score so novel attacks that evade
        # the trained classes still push the AI component upward.
        malicious_probability = 1.0 - prediction.class_probabilities.get("benign", 0.0)
        blended_ai_signal = max(malicious_probability, anomaly.score / 100.0 * 0.6)

        assessment = self.scoring_engine.score(
            ai_malicious_probability=blended_ai_signal,
            behaviour_score=behaviour_score,
            heuristic_score=heuristics.score,
            ip_reputation_score=ip_reputation_score,
        )

        if assessment.decision.value in ("captcha", "block"):
            self.ip_tracker.record_violation(request.client_ip)

        classification = self.attack_classifier.classify(
            ai_label=prediction.predicted_class,
            triggered_rules=heuristics.triggered_rules,
        )

        return PipelineOutcome(
            request=request,
            predicted_class=prediction.predicted_class,
            confidence=prediction.confidence,
            class_probabilities=prediction.class_probabilities,
            heuristic_score=heuristics.score,
            triggered_rules=heuristics.triggered_rules,
            anomaly_score=anomaly.score,
            behaviour_score=behaviour_score,
            ip_reputation_score=ip_reputation_score,
            assessment=assessment,
            classification=classification,
        )


_pipeline_instance: DetectionPipeline | None = None


def get_pipeline() -> DetectionPipeline:
    global _pipeline_instance
    if _pipeline_instance is None:
        _pipeline_instance = DetectionPipeline()
    return _pipeline_instance
