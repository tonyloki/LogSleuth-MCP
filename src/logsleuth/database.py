"""SQLite database management for LogSleuth MCP.

All queries use parameterized SQL statements to prevent SQL injection.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from logsleuth.models import (
    MAX_QUERY_LIMIT,
    SecurityEvent,
    SecurityEventInput,
    resolve_db_path,
    validate_identifier,
    validate_ip_address,
    validate_limit,
    validate_severity,
    validate_time_range,
)

logger = logging.getLogger("logsleuth.database")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS security_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    username TEXT NOT NULL,
    severity TEXT NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    status TEXT NOT NULL,
    message TEXT NOT NULL,
    log_source TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp);
CREATE INDEX IF NOT EXISTS idx_security_events_source_ip ON security_events(source_ip);
CREATE INDEX IF NOT EXISTS idx_security_events_username ON security_events(username);
CREATE INDEX IF NOT EXISTS idx_security_events_severity ON security_events(severity);
CREATE INDEX IF NOT EXISTS idx_security_events_log_source ON security_events(log_source);
"""


class SecurityDatabase:
    """Thread-safe SQLite repository for security log events."""

    def __init__(self, db_path: str | Path | None = None) -> None:
        self.db_path = resolve_db_path(db_path)

    @contextmanager
    def connect(self) -> Iterator[sqlite3.Connection]:
        """Open a SQLite connection with row factory and proper cleanup."""
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def initialize(self) -> None:
        """Create database tables and indexes if they do not exist."""
        with self.connect() as conn:
            conn.executescript(SCHEMA_SQL)
        logger.info("Initialized SQLite database at %s", self.db_path)

    def clear_events(self) -> int:
        """Delete all records from security_events (used for deterministic resets/tests)."""
        self.initialize()
        with self.connect() as conn:
            cursor = conn.execute("DELETE FROM security_events")
            conn.execute("DELETE FROM sqlite_sequence WHERE name = ?", ("security_events",))
            return cursor.rowcount

    def insert_event(self, event: SecurityEventInput | dict[str, Any]) -> int:
        """Validate and insert a single security event, returning its new ID."""
        self.initialize()
        validated = (
            event if isinstance(event, SecurityEventInput) else SecurityEventInput.model_validate(event)
        )
        with self.connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO security_events
                    (timestamp, event_type, source_ip, username, severity, status, message, log_source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    validated.timestamp,
                    validated.event_type,
                    validated.source_ip,
                    validated.username,
                    validated.severity,
                    validated.status,
                    validated.message,
                    validated.log_source,
                ),
            )
            return int(cursor.lastrowid or 0)

    def insert_events(self, events: Iterable[SecurityEventInput | dict[str, Any]]) -> int:
        """Validate and insert multiple security events in a single transaction."""
        self.initialize()
        rows: list[tuple[str, str, str, str, str, str, str, str]] = []
        for event in events:
            validated = (
                event
                if isinstance(event, SecurityEventInput)
                else SecurityEventInput.model_validate(event)
            )
            rows.append(
                (
                    validated.timestamp,
                    validated.event_type,
                    validated.source_ip,
                    validated.username,
                    validated.severity,
                    validated.status,
                    validated.message,
                    validated.log_source,
                )
            )
        if not rows:
            return 0
        with self.connect() as conn:
            conn.executemany(
                """
                INSERT INTO security_events
                    (timestamp, event_type, source_ip, username, severity, status, message, log_source)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
        return len(rows)

    def count_events(self) -> int:
        """Return total number of stored security events."""
        self.initialize()
        with self.connect() as conn:
            row = conn.execute("SELECT COUNT(*) AS cnt FROM security_events").fetchone()
            return int(row["cnt"]) if row else 0

    def query_events(
        self,
        *,
        log_source: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        severity: str | None = None,
        source_ip: str | None = None,
        username: str | None = None,
        event_type: str | None = None,
        status: str | None = None,
        limit: int | None = MAX_QUERY_LIMIT,
        order: str = "ASC",
    ) -> list[dict[str, Any]]:
        """Query security events using validated filters and parameterized SQL."""
        self.initialize()

        norm_source = validate_identifier(log_source, "log_source")
        norm_start, norm_end = validate_time_range(start_time, end_time)
        norm_severity = validate_severity(severity)
        norm_ip = validate_ip_address(source_ip) if source_ip is not None else None
        norm_user = validate_identifier(username, "username")
        norm_event_type = validate_identifier(event_type, "event_type")
        norm_status = validate_identifier(status, "status")
        safe_limit = validate_limit(limit, default=MAX_QUERY_LIMIT)

        sort_dir = "DESC" if order.upper() == "DESC" else "ASC"

        clauses: list[str] = []
        params: list[Any] = []

        if norm_source:
            clauses.append("log_source = ?")
            params.append(norm_source.lower())
        if norm_start:
            clauses.append("timestamp >= ?")
            params.append(norm_start)
        if norm_end:
            clauses.append("timestamp <= ?")
            params.append(norm_end)
        if norm_severity:
            clauses.append("severity = ?")
            params.append(norm_severity)
        if norm_ip:
            clauses.append("source_ip = ?")
            params.append(norm_ip)
        if norm_user:
            clauses.append("username = ?")
            params.append(norm_user)
        if norm_event_type:
            clauses.append("event_type = ?")
            params.append(norm_event_type.lower())
        if norm_status:
            clauses.append("status = ?")
            params.append(norm_status.lower())

        where_sql = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = (
            "SELECT id, timestamp, event_type, source_ip, username, severity, status, message, log_source "
            f"FROM security_events{where_sql} ORDER BY timestamp {sort_dir}, id {sort_dir} LIMIT ?"
        )
        params.append(safe_limit)

        with self.connect() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [SecurityEvent(**dict(row)).to_dict() for row in rows]

    def get_event_by_id(self, event_id: int) -> dict[str, Any] | None:
        """Fetch a single security event by primary key ID."""
        self.initialize()
        with self.connect() as conn:
            row = conn.execute(
                """
                SELECT id, timestamp, event_type, source_ip, username, severity, status, message, log_source
                FROM security_events WHERE id = ?
                """,
                (event_id,),
            ).fetchone()
        return SecurityEvent(**dict(row)).to_dict() if row else None

    def get_statistics(self) -> dict[str, Any]:
        """Compute aggregate event, severity, source, and authentication statistics."""
        self.initialize()
        with self.connect() as conn:
            total_row = conn.execute("SELECT COUNT(*) AS cnt FROM security_events").fetchone()
            total = int(total_row["cnt"]) if total_row else 0

            range_row = conn.execute(
                "SELECT MIN(timestamp) AS first_ts, MAX(timestamp) AS last_ts FROM security_events"
            ).fetchone()

            event_rows = conn.execute(
                "SELECT event_type, COUNT(*) AS cnt FROM security_events GROUP BY event_type ORDER BY cnt DESC, event_type ASC"
            ).fetchall()
            severity_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM security_events GROUP BY severity"
            ).fetchall()
            source_rows = conn.execute(
                "SELECT log_source, COUNT(*) AS cnt FROM security_events GROUP BY log_source ORDER BY cnt DESC, log_source ASC"
            ).fetchall()
            auth_rows = conn.execute(
                """
                SELECT event_type, status, COUNT(*) AS cnt
                FROM security_events
                WHERE event_type IN ('login_success', 'login_failure', 'service_login')
                GROUP BY event_type, status
                """
            ).fetchall()
            ip_row = conn.execute(
                "SELECT COUNT(DISTINCT source_ip) AS cnt FROM security_events"
            ).fetchone()
            user_row = conn.execute(
                "SELECT COUNT(DISTINCT username) AS cnt FROM security_events"
            ).fetchone()

        severity_dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for row in severity_rows:
            severity_dist[row["severity"]] = int(row["cnt"])

        auth_stats = {
            "total_auth_events": 0,
            "successful_logins": 0,
            "failed_logins": 0,
            "service_logins": 0,
            "failure_rate_percent": 0.0,
        }
        for row in auth_rows:
            cnt = int(row["cnt"])
            auth_stats["total_auth_events"] += cnt
            if row["event_type"] == "login_failure" or row["status"] == "failure":
                auth_stats["failed_logins"] += cnt
            elif row["event_type"] == "service_login":
                auth_stats["service_logins"] += cnt
            elif row["event_type"] == "login_success" and row["status"] == "success":
                auth_stats["successful_logins"] += cnt

        if auth_stats["total_auth_events"] > 0:
            auth_stats["failure_rate_percent"] = round(
                (auth_stats["failed_logins"] / auth_stats["total_auth_events"]) * 100.0,
                2,
            )

        return {
            "total_events": total,
            "unique_source_ips": int(ip_row["cnt"]) if ip_row else 0,
            "unique_usernames": int(user_row["cnt"]) if user_row else 0,
            "time_range": {
                "earliest": range_row["first_ts"] if range_row else None,
                "latest": range_row["last_ts"] if range_row else None,
            },
            "event_type_distribution": {row["event_type"]: int(row["cnt"]) for row in event_rows},
            "severity_distribution": severity_dist,
            "log_source_distribution": {row["log_source"]: int(row["cnt"]) for row in source_rows},
            "authentication_statistics": auth_stats,
        }

    def get_latest_timestamp(self) -> str | None:
        """Return the latest event timestamp in the database, or None if empty."""
        self.initialize()
        with self.connect() as conn:
            row = conn.execute("SELECT MAX(timestamp) AS max_ts FROM security_events").fetchone()
            return row["max_ts"] if row and row["max_ts"] else None
