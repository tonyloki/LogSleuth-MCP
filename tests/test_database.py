"""Tests for SQLite database creation, persistence, validation, and SQL injection safety."""

from __future__ import annotations

from pathlib import Path

import pytest

from logsleuth.database import SecurityDatabase


def _sample_event(**overrides):
    base = {
        "timestamp": "2026-12-22T03:00:00Z",
        "event_type": "login_failure",
        "source_ip": "203.0.113.45",
        "username": "admin",
        "severity": "HIGH",
        "status": "failure",
        "message": "[SIMULATED] Failed SSH login attempt",
        "log_source": "ssh_auth",
    }
    base.update(overrides)
    return base


def test_initialize_creates_empty_database(tmp_path: Path) -> None:
    db = SecurityDatabase(tmp_path / "test.db")
    db.initialize()
    assert db.db_path.exists()
    assert db.count_events() == 0
    stats = db.get_statistics()
    assert stats["total_events"] == 0
    assert stats["time_range"] == {"earliest": None, "latest": None}
    assert stats["authentication_statistics"]["failure_rate_percent"] == 0.0


def test_insert_and_persist_events(tmp_path: Path) -> None:
    db_file = tmp_path / "persist.db"
    db1 = SecurityDatabase(db_file)
    db1.initialize()
    ev_id = db1.insert_event(_sample_event())
    assert ev_id == 1
    db1.insert_events(
        [
            _sample_event(timestamp="2026-12-22T03:01:00Z", event_type="login_success", status="success", severity="LOW"),
            _sample_event(timestamp="2026-12-22T03:02:00Z", source_ip="10.10.1.1", username="alice", severity="LOW", log_source="web_portal"),
        ]
    )

    # Re-open fresh repository instance to verify persistence on disk
    db2 = SecurityDatabase(db_file)
    assert db2.count_events() == 3
    record = db2.get_event_by_id(ev_id)
    assert record is not None
    assert record["source_ip"] == "203.0.113.45"
    assert record["severity"] == "HIGH"


def test_filtering_and_query_limits(tmp_path: Path) -> None:
    db = SecurityDatabase(tmp_path / "filter.db")
    db.insert_events(
        [
            _sample_event(timestamp="2026-12-22T01:00:00Z", severity="LOW", log_source="web_portal"),
            _sample_event(timestamp="2026-12-22T02:00:00Z", severity="HIGH", log_source="ssh_auth"),
            _sample_event(timestamp="2026-12-22T03:00:00Z", severity="CRITICAL", log_source="iam_audit"),
        ]
    )

    assert len(db.query_events(log_source="ssh_auth")) == 1
    assert len(db.query_events(severity="critical")) == 1
    assert len(db.query_events(start_time="2026-12-22T02:00:00Z", end_time="2026-12-22T03:00:00Z")) == 2
    assert len(db.query_events(limit=2)) == 2


def test_invalid_inputs_and_sql_injection_rejected(tmp_path: Path) -> None:
    db = SecurityDatabase(tmp_path / "sec.db")
    db.initialize()

    with pytest.raises(ValueError, match="Invalid IP address"):
        db.insert_event(_sample_event(source_ip="999.999.999.999"))

    with pytest.raises(ValueError, match="Invalid timestamp"):
        db.insert_event(_sample_event(timestamp="not-a-timestamp"))

    with pytest.raises(ValueError, match="Invalid time range"):
        db.query_events(start_time="2026-12-22T05:00:00Z", end_time="2026-12-22T01:00:00Z")

    with pytest.raises(ValueError, match="Invalid username"):
        db.query_events(username="admin' OR '1'='1")

    with pytest.raises(ValueError, match="Invalid severity"):
        db.query_events(severity="EXTREME")

    with pytest.raises(ValueError, match="Limit"):
        db.query_events(limit=0)


def test_message_secret_redaction(tmp_path: Path) -> None:
    db = SecurityDatabase(tmp_path / "redact.db")
    ev_id = db.insert_event(
        _sample_event(message="Login failed with password=SuperSecret123 token:abcd1234")
    )
    row = db.get_event_by_id(ev_id)
    assert row is not None
    assert "SuperSecret123" not in row["message"]
    assert "abcd1234" not in row["message"]
    assert "password=[REDACTED]" in row["message"]
    assert "token:[REDACTED]" in row["message"]
