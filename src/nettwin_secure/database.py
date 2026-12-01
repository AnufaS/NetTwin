"""
NetTwin Secure - Database Storage and Audit History
Stores configuration snapshots, experiment runs, security findings, optimization trials,
and system audit logs in an SQLite database.
"""

import sqlite3
import json
from typing import List, Dict, Any, Optional
from datetime import datetime


class AuditDatabase:
    """
    Manages local SQLite tables for:
    - configurations (id, name, version, yaml_content, created_at)
    - experiments (id, config_id, description, is_safe, latency, availability, findings_count, created_at)
    - security_findings (id, experiment_id, severity, title, affected_source, affected_destination, rule_id, evidence)
    - audit_logs (id, event_type, actor, details, timestamp)
    - optimization_trials (id, trial_name, score, is_feasible, latency, availability, rejection_reason, created_at)
    """

    def __init__(self, db_path: str):
        self.db_path = db_path
        self._init_tables()

    def _get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_tables(self):
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS configurations (
                    id TEXT PRIMARY KEY,
                    name TEXT,
                    version TEXT,
                    config_json TEXT,
                    created_at TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS experiments (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    config_name TEXT,
                    description TEXT,
                    is_safe INTEGER,
                    latency REAL,
                    availability REAL,
                    findings_count INTEGER,
                    created_at TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS security_findings (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    experiment_id INTEGER,
                    severity TEXT,
                    title TEXT,
                    affected_source TEXT,
                    affected_destination TEXT,
                    rule_id TEXT,
                    evidence TEXT
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    event_type TEXT,
                    actor TEXT,
                    details TEXT,
                    timestamp TIMESTAMP
                )
            """)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS optimization_trials (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    candidate_id TEXT,
                    description TEXT,
                    score REAL,
                    is_feasible INTEGER,
                    latency REAL,
                    availability REAL,
                    rejection_reason TEXT,
                    created_at TIMESTAMP
                )
            """)
            conn.commit()

    def record_audit_event(self, event_type: str, details: str, actor: str = "CONSOLE_OPERATOR"):
        with self._get_connection() as conn:
            conn.execute(
                "INSERT INTO audit_logs (event_type, actor, details, timestamp) VALUES (?, ?, ?, ?)",
                (event_type, actor, details, datetime.utcnow().isoformat())
            )
            conn.commit()

    def record_experiment(self, config_name: str, description: str, is_safe: bool, latency: float, availability: float, findings_count: int, findings: List[Any] = None) -> int:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                """
                INSERT INTO experiments (config_name, description, is_safe, latency, availability, findings_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (config_name, description, 1 if is_safe else 0, latency, availability, findings_count, datetime.utcnow().isoformat())
            )
            exp_id = cursor.lastrowid

            if findings:
                for f in findings:
                    cursor.execute(
                        """
                        INSERT INTO security_findings (experiment_id, severity, title, affected_source, affected_destination, rule_id, evidence)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (exp_id, getattr(f, "severity", "INFO"), getattr(f, "title", ""),
                         getattr(f, "affected_source", ""), getattr(f, "affected_destination", ""),
                         getattr(f, "relevant_rule_id", ""), getattr(f, "evidence", ""))
                    )
            conn.commit()
            return exp_id

    def record_optimization_candidate(self, candidate_id: str, description: str, score: float, is_feasible: bool, latency: float, availability: float, rejection_reason: Optional[str]):
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO optimization_trials (candidate_id, description, score, is_feasible, latency, availability, rejection_reason, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (candidate_id, description, score, 1 if is_feasible else 0, latency, availability, rejection_reason or "", datetime.utcnow().isoformat())
            )
            conn.commit()

    def get_recent_experiments(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM experiments ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]

    def get_recent_audit_logs(self, limit: int = 25) -> List[Dict[str, Any]]:
        with self._get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT ?", (limit,))
            return [dict(r) for r in cursor.fetchall()]
