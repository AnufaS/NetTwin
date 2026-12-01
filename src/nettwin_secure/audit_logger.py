"""
NetTwin Secure - Audit Logger Interface
Convenience wrapper over the SQLite AuditDatabase for unified event tracking.
"""

from typing import Optional
from .database import AuditDatabase
from .settings import SQLITE_DB_PATH


class AuditLogger:
    def __init__(self, db_path: Optional[str] = None):
        self.db = AuditDatabase(str(db_path or SQLITE_DB_PATH))

    def log_action(self, event_type: str, details: str, actor: str = "OPERATOR"):
        self.db.record_audit_event(event_type, details, actor)
