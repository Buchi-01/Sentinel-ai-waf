"""
storage/logger.py

Structured logging setup used across the project, plus a thin
`RequestLogWriter` that bridges pipeline results into both the standard
Python logging stream (console / file, for ops visibility) and the SQLite
database (for the dashboard + audit trail).
"""

from __future__ import annotations

import json
import logging
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict

from configs.config_loader import get_config
from storage.database import SentinelDatabase, get_database

LOG_DIR = get_config().resolve_path("storage/logs")
LOG_DIR.mkdir(parents=True, exist_ok=True)


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger  # avoid duplicate handlers on repeated calls

    logger.setLevel(logging.INFO)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(name)s | %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%S%z",
    )

    stream_handler = logging.StreamHandler(sys.stdout)
    stream_handler.setFormatter(formatter)
    logger.addHandler(stream_handler)

    file_handler = logging.FileHandler(LOG_DIR / "sentinel.log", encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

    logger.propagate = False
    return logger


class RequestLogWriter:
    """Persists a single detection-pipeline outcome to SQLite + audit log."""

    def __init__(self, db: SentinelDatabase | None = None) -> None:
        self.db = db or get_database()
        self.logger = get_logger("sentinel.requests")

    def write(
        self,
        client_ip: str,
        method: str,
        path: str,
        query_string: str,
        predicted_class: str,
        confidence: float,
        assessment_dict: Dict[str, Any],
        triggered_rules: list,
        severity: str,
    ) -> int:
        timestamp = datetime.now(timezone.utc).isoformat()
        record = {
            "timestamp": timestamp,
            "client_ip": client_ip,
            "method": method,
            "path": path,
            "query_string": query_string,
            "predicted_class": predicted_class,
            "confidence": confidence,
            "ai_probability": assessment_dict["ai_probability"],
            "behaviour_score": assessment_dict["behaviour_score"],
            "heuristic_score": assessment_dict["heuristic_score"],
            "ip_reputation_score": assessment_dict["ip_reputation_score"],
            "threat_score": assessment_dict["threat_score"],
            "decision": assessment_dict["decision"],
            "severity": severity,
            "triggered_rules": json.dumps(triggered_rules),
        }
        log_id = self.db.insert_request_log(record)

        self.logger.info(
            "decision=%s threat_score=%.1f class=%s ip=%s path=%s",
            assessment_dict["decision"], assessment_dict["threat_score"],
            predicted_class, client_ip, path,
        )

        if assessment_dict["decision"] in ("captcha", "block"):
            self.write_audit("system", "auto_decision", json.dumps(record))

        return log_id

    def write_audit(self, actor: str, action: str, details: str) -> None:
        timestamp = datetime.now(timezone.utc).isoformat()
        self.db.insert_audit_log(actor=actor, action=action, details=details, timestamp=timestamp)
