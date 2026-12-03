"""tests/test_heuristics.py"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from ai_engine.feature_builder import RawRequest
from detection.heuristics import HeuristicEngine


def test_benign_request_has_low_score():
    engine = HeuristicEngine()
    req = RawRequest(method="GET", path="/products", query_string="category=shoes")
    result = engine.evaluate(req)
    assert result.score == 0
    assert result.triggered_rules == []


def test_sql_injection_triggers_rule():
    engine = HeuristicEngine()
    req = RawRequest(method="GET", path="/login", query_string="user=admin'--")
    result = engine.evaluate(req)
    assert result.score > 0
    assert any("sql_injection" in rule for rule in result.triggered_rules)


def test_xss_triggers_rule():
    engine = HeuristicEngine()
    req = RawRequest(method="GET", path="/comment", query_string="text=<script>alert(1)</script>")
    result = engine.evaluate(req)
    assert any("xss" in rule for rule in result.triggered_rules)


def test_scanner_user_agent_detected():
    engine = HeuristicEngine()
    req = RawRequest(method="GET", path="/", headers={"User-Agent": "sqlmap/1.7"})
    result = engine.evaluate(req)
    assert any("scanner_ua" in rule for rule in result.triggered_rules)


def test_score_is_capped_at_100():
    engine = HeuristicEngine()
    req = RawRequest(
        method="GET",
        path="/../../../etc/passwd",
        query_string="id=1' UNION SELECT * FROM users-- ;cat /etc/passwd && <script>alert(1)</script>",
        headers={"User-Agent": "sqlmap/1.7"},
    )
    result = engine.evaluate(req)
    assert result.score <= 100
