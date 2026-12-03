"""tests/test_threat_scoring.py"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from intelligence.threat_scoring import Decision, ThreatScoringEngine


def test_all_zero_signals_result_in_allow():
    engine = ThreatScoringEngine()
    assessment = engine.score(
        ai_malicious_probability=0.0,
        behaviour_score=0.0,
        heuristic_score=0.0,
        ip_reputation_score=0.0,
    )
    assert assessment.decision == Decision.ALLOW
    assert assessment.threat_score == 0.0


def test_high_signals_result_in_block():
    engine = ThreatScoringEngine()
    assessment = engine.score(
        ai_malicious_probability=0.95,
        behaviour_score=90.0,
        heuristic_score=90.0,
        ip_reputation_score=90.0,
    )
    assert assessment.decision == Decision.BLOCK
    assert assessment.threat_score > 80


def test_moderate_signals_result_in_log_or_captcha():
    engine = ThreatScoringEngine()
    assessment = engine.score(
        ai_malicious_probability=0.4,
        behaviour_score=30.0,
        heuristic_score=25.0,
        ip_reputation_score=10.0,
    )
    assert assessment.decision in (Decision.LOG, Decision.CAPTCHA, Decision.ALLOW)


def test_threat_score_bounded_0_to_100():
    engine = ThreatScoringEngine()
    assessment = engine.score(
        ai_malicious_probability=1.0,
        behaviour_score=100.0,
        heuristic_score=100.0,
        ip_reputation_score=100.0,
    )
    assert 0.0 <= assessment.threat_score <= 100.0
