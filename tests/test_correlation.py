"""Tests for security event correlation and incident report generation."""

from __future__ import annotations

import pytest

from logsleuth.correlation import correlate_events
from logsleuth.report_generator import generate_incident_report


def _ev(eid: int, ts: str, etype: str, ip: str, user: str, sev: str, status: str, src: str = "ssh_auth"):
    return {
        "id": eid,
        "timestamp": ts,
        "event_type": etype,
        "source_ip": ip,
        "username": user,
        "severity": sev,
        "status": status,
        "message": f"[SIMULATED] {etype} for {user} from {ip}",
        "log_source": src,
    }


def test_correlate_all_patterns() -> None:
    events = [
        # failure_then_success + temporal_cluster
        _ev(1, "2026-12-22T03:00:00Z", "login_failure", "203.0.113.45", "admin", "MEDIUM", "failure"),
        _ev(2, "2026-12-22T03:01:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(3, "2026-12-22T03:02:00Z", "login_success", "203.0.113.45", "admin", "CRITICAL", "success"),
        _ev(4, "2026-12-22T03:03:00Z", "privilege_escalation", "203.0.113.45", "admin", "CRITICAL", "success", "iam_audit"),
        # multi_account_same_ip
        _ev(5, "2026-12-22T08:00:00Z", "login_failure", "198.51.100.77", "alice", "MEDIUM", "failure", "web_portal"),
        _ev(6, "2026-12-22T08:01:00Z", "login_failure", "198.51.100.77", "bob", "MEDIUM", "failure", "web_portal"),
        _ev(7, "2026-12-22T08:02:00Z", "login_failure", "198.51.100.77", "charlie", "MEDIUM", "failure", "web_portal"),
        # multi_ip_same_account
        _ev(8, "2026-12-22T10:00:00Z", "login_failure", "192.0.2.10", "finance_mgr", "MEDIUM", "failure", "vpn_gateway"),
        _ev(9, "2026-12-22T10:01:00Z", "login_failure", "192.0.2.20", "finance_mgr", "MEDIUM", "failure", "vpn_gateway"),
        _ev(10, "2026-12-22T10:02:00Z", "login_failure", "192.0.2.30", "finance_mgr", "HIGH", "failure", "vpn_gateway"),
    ]
    res = correlate_events(events, time_window_minutes=15, correlation_type="all")
    types = {c["correlation_type"] for c in res["correlations"]}
    assert "failure_then_success" in types
    assert "multi_account_same_ip" in types
    assert "multi_ip_same_account" in types
    assert "temporal_cluster" in types


def test_correlate_invalid_type_raises() -> None:
    with pytest.raises(ValueError, match="Unsupported correlation_type"):
        correlate_events([], correlation_type="unknown_type")


def test_generate_incident_report_with_and_without_events() -> None:
    empty_report = generate_incident_report(
        [],
        incident_id="INC-EMPTY",
        start_time="2026-12-22T00:00:00Z",
        end_time="2026-12-22T01:00:00Z",
    )
    assert empty_report["incident_id"] == "INC-EMPTY"
    assert empty_report["supporting_event_ids"] == []
    assert empty_report["confidence_and_limitations"]["confidence"] == "none"

    events = [
        _ev(1, "2026-12-22T03:00:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(2, "2026-12-22T03:01:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(3, "2026-12-22T03:02:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(4, "2026-12-22T03:03:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(5, "2026-12-22T03:04:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(6, "2026-12-22T03:05:00Z", "login_success", "203.0.113.45", "admin", "CRITICAL", "success"),
        _ev(7, "2026-12-22T03:06:00Z", "privilege_escalation", "203.0.113.45", "admin", "CRITICAL", "success", "iam_audit"),
    ]
    report = generate_incident_report(
        events,
        incident_id="INC-2026-001",
        start_time="2026-12-22T03:00:00Z",
        end_time="2026-12-22T03:15:00Z",
    )
    assert report["incident_id"] == "INC-2026-001"
    assert report["overall_priority"] == "CRITICAL"
    assert report["supporting_event_ids"] == [1, 2, 3, 4, 5, 6, 7]
    assert "admin" in report["affected_accounts"]
    assert "203.0.113.45" in report["affected_ip_addresses"]
    assert len(report["recommended_defensive_actions"]) >= 2
