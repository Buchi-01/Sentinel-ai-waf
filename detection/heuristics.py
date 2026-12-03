"""
detection/heuristics.py

Regex/rule-based detection layer. This exists as a deliberate *second
opinion* alongside the ML classifier: pattern matching catches obvious,
well-known attack signatures deterministically, cheaply, and with zero
training-data dependency -- which is useful both as a safety net (in case
the model is wrong or under-trained) and as an interpretable audit trail
("why was this request scored high?").
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List

from ai_engine.feature_builder import RawRequest
from configs.config_loader import get_config

SQLI_PATTERNS = [
    re.compile(r"(\bunion\b.{0,40}\bselect\b)", re.I),
    re.compile(r"(\bor\b\s+\d+\s*=\s*\d+)", re.I),
    re.compile(r"('\s*or\s*'\w*'\s*=\s*')", re.I),
    re.compile(r"(;\s*drop\s+table)", re.I),
    re.compile(r"(sleep\(\s*\d+\s*\))", re.I),
    re.compile(r"(information_schema)", re.I),
    re.compile(r"(--|#)\s*$"),
]

XSS_PATTERNS = [
    re.compile(r"<script[^>]*>", re.I),
    re.compile(r"on(error|load|mouseover|click)\s*=", re.I),
    re.compile(r"javascript:", re.I),
    re.compile(r"<iframe[^>]*>", re.I),
    re.compile(r"document\.cookie", re.I),
]

CMD_PATTERNS = [
    re.compile(r"(;|\|\||&&)\s*(cat|ls|whoami|id|uname|wget|curl|nc|ping)\b", re.I),
    re.compile(r"\$\([^)]+\)"),
    re.compile(r"`[^`]+`"),
    re.compile(r"/bin/(sh|bash)"),
]

TRAVERSAL_PATTERNS = [
    re.compile(r"(\.\./){2,}"),
    re.compile(r"(\.\.\\){2,}"),
    re.compile(r"%2e%2e%2f", re.I),
    re.compile(r"etc/passwd", re.I),
    re.compile(r"win\.ini", re.I),
]

RFI_LFI_PATTERNS = [
    re.compile(r"php://filter", re.I),
    re.compile(r"^(https?|ftp)://", re.I),
    re.compile(r"data://text/plain", re.I),
    re.compile(r"expect://", re.I),
]

SCANNER_UA_PATTERNS = [
    re.compile(r"sqlmap", re.I), re.compile(r"nikto", re.I),
    re.compile(r"nmap", re.I), re.compile(r"gobuster", re.I),
    re.compile(r"dirb", re.I), re.compile(r"wfuzz", re.I),
    re.compile(r"masscan", re.I), re.compile(r"acunetix", re.I),
]

SUSPICIOUS_PATH_PATTERNS = [
    re.compile(r"\.env$"), re.compile(r"wp-admin"), re.compile(r"phpmyadmin", re.I),
    re.compile(r"\.git/config"), re.compile(r"xmlrpc\.php"),
]


@dataclass
class HeuristicResult:
    score: float = 0.0
    triggered_rules: List[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"heuristic_score": round(self.score, 2), "triggered_rules": self.triggered_rules}


class HeuristicEngine:
    """Signature-based rule evaluator producing a 0-100 heuristic score."""

    def __init__(self) -> None:
        cfg = get_config().data.heuristics
        self.weights = {
            "sql_injection": cfg.sql_injection_weight,
            "xss": cfg.xss_weight,
            "command_injection": cfg.command_injection_weight,
            "path_traversal": cfg.path_traversal_weight,
            "rfi_lfi": cfg.rfi_lfi_weight,
            "scanner_ua": cfg.scanner_ua_weight,
        }

    def evaluate(self, request: RawRequest) -> HeuristicResult:
        text = request.full_text
        user_agent = request.headers.get("User-Agent", "") or request.headers.get("user-agent", "")

        result = HeuristicResult()

        def check(patterns, category: str) -> None:
            for pattern in patterns:
                if pattern.search(text):
                    result.score += self.weights.get(category, 10)
                    result.triggered_rules.append(f"{category}:{pattern.pattern}")
                    break  # one hit per category is enough signal

        check(SQLI_PATTERNS, "sql_injection")
        check(XSS_PATTERNS, "xss")
        check(CMD_PATTERNS, "command_injection")
        check(TRAVERSAL_PATTERNS, "path_traversal")
        check(RFI_LFI_PATTERNS, "rfi_lfi")

        for pattern in SCANNER_UA_PATTERNS:
            if pattern.search(user_agent):
                result.score += self.weights.get("scanner_ua", 15)
                result.triggered_rules.append(f"scanner_ua:{pattern.pattern}")
                break

        for pattern in SUSPICIOUS_PATH_PATTERNS:
            if pattern.search(request.path):
                result.score += 10
                result.triggered_rules.append(f"suspicious_path:{pattern.pattern}")
                break

        result.score = min(result.score, 100.0)
        return result
