"""
storage/database.py

Thin SQLite persistence layer. Uses the standard library sqlite3 module
directly (no ORM) to keep the project's dependency footprint small and the
schema fully transparent. All access goes through short-lived connections
guarded by a lock, which is sufficient for a single-process FastAPI +
Streamlit deployment; swap in a proper connection pool / Postgres backend
for multi-process production use.
"""

from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from configs.config_loader import get_config

SCHEMA = """
CREATE TABLE IF NOT EXISTS request_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    query_string TEXT,
    predicted_class TEXT NOT NULL,
    confidence REAL NOT NULL,
    ai_probability REAL NOT NULL,
    behaviour_score REAL NOT NULL,
    heuristic_score REAL NOT NULL,
    ip_reputation_score REAL NOT NULL,
    threat_score REAL NOT NULL,
    decision TEXT NOT NULL,
    severity TEXT,
    triggered_rules TEXT,
    reviewed_false_positive INTEGER DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_request_logs_timestamp ON request_logs(timestamp);
CREATE INDEX IF NOT EXISTS idx_request_logs_ip ON request_logs(client_ip);
CREATE INDEX IF NOT EXISTS idx_request_logs_decision ON request_logs(decision);

CREATE TABLE IF NOT EXISTS audit_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details TEXT
);

CREATE TABLE IF NOT EXISTS model_versions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version_tag TEXT NOT NULL,
    trained_at TEXT NOT NULL,
    algorithm TEXT NOT NULL,
    n_train_samples INTEGER,
    n_test_samples INTEGER,
    notes TEXT
);

CREATE TABLE IF NOT EXISTS ip_list_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    list_type TEXT NOT NULL,   -- 'whitelist' | 'blacklist' | 'removed'
    actor TEXT
);
"""


class SentinelDatabase:
    """Small connection-per-call wrapper around the SQLite request log DB."""

    def __init__(self, db_path: Optional[str | Path] = None) -> None:
        cfg = get_config().data
        self.db_path = Path(db_path) if db_path else get_config().resolve_path(cfg.paths.database_file)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.db_path), timeout=10)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(SCHEMA)

    # -- request logs -----------------------------------------------------
    def insert_request_log(self, record: Dict[str, Any]) -> int:
        columns = (
            "timestamp, client_ip, method, path, query_string, predicted_class, "
            "confidence, ai_probability, behaviour_score, heuristic_score, "
            "ip_reputation_score, threat_score, decision, severity, triggered_rules"
        )
        placeholders = ", ".join(["?"] * 15)
        values = (
            record["timestamp"], record["client_ip"], record["method"], record["path"],
            record.get("query_string", ""), record["predicted_class"], record["confidence"],
            record["ai_probability"], record["behaviour_score"], record["heuristic_score"],
            record["ip_reputation_score"], record["threat_score"], record["decision"],
            record.get("severity", ""), record.get("triggered_rules", ""),
        )
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                f"INSERT INTO request_logs ({columns}) VALUES ({placeholders})", values
            )
            return cursor.lastrowid

    def fetch_recent_logs(self, limit: int = 500) -> List[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            cursor = conn.execute(
                "SELECT * FROM request_logs ORDER BY id DESC LIMIT ?", (limit,)
            )
            return cursor.fetchall()

    def fetch_all_logs(self) -> List[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            cursor = conn.execute("SELECT * FROM request_logs ORDER BY id DESC")
            return cursor.fetchall()

    def mark_false_positive(self, log_id: int) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "UPDATE request_logs SET reviewed_false_positive = 1 WHERE id = ?", (log_id,)
            )

    def stats_summary(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            total = conn.execute("SELECT COUNT(*) AS c FROM request_logs").fetchone()["c"]
            by_decision = conn.execute(
                "SELECT decision, COUNT(*) AS c FROM request_logs GROUP BY decision"
            ).fetchall()
            by_class = conn.execute(
                "SELECT predicted_class, COUNT(*) AS c FROM request_logs GROUP BY predicted_class"
            ).fetchall()
            top_endpoints = conn.execute(
                "SELECT path, COUNT(*) AS c FROM request_logs "
                "WHERE decision != 'allow' GROUP BY path ORDER BY c DESC LIMIT 10"
            ).fetchall()
        return {
            "total_requests": total,
            "by_decision": {row["decision"]: row["c"] for row in by_decision},
            "by_class": {row["predicted_class"]: row["c"] for row in by_class},
            "top_attacked_endpoints": [{"path": row["path"], "count": row["c"]} for row in top_endpoints],
        }

    # -- audit logs ---------------------------------------------------------
    def insert_audit_log(self, actor: str, action: str, details: str, timestamp: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO audit_logs (timestamp, actor, action, details) VALUES (?, ?, ?, ?)",
                (timestamp, actor, action, details),
            )

    # -- model versioning -----------------------------------------------
    def insert_model_version(self, version_tag: str, trained_at: str, algorithm: str,
                              n_train: int, n_test: int, notes: str = "") -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO model_versions (version_tag, trained_at, algorithm, "
                "n_train_samples, n_test_samples, notes) VALUES (?, ?, ?, ?, ?, ?)",
                (version_tag, trained_at, algorithm, n_train, n_test, notes),
            )

    def fetch_model_versions(self) -> List[sqlite3.Row]:
        with self._lock, self._connect() as conn:
            return conn.execute("SELECT * FROM model_versions ORDER BY id DESC").fetchall()

    # -- ip list events -----------------------------------------------------
    def insert_ip_list_event(self, ip_address: str, list_type: str, actor: str, timestamp: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO ip_list_events (timestamp, ip_address, list_type, actor) VALUES (?, ?, ?, ?)",
                (timestamp, ip_address, list_type, actor),
            )


_db_instance: Optional[SentinelDatabase] = None


def get_database() -> SentinelDatabase:
    global _db_instance
    if _db_instance is None:
        _db_instance = SentinelDatabase()
    return _db_instance
