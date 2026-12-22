"""Tests for security log analysis, brute-force detection, IP investigation, and suspicious rules."""

from __future__ import annotations

from logsleuth.detection import (
    analyze_logs,
    analyze_suspicious_activity,
    detect_brute_force,
    investigate_ip,
)


def _ev(eid: int, ts: str, etype: str, ip: str, user: str, sev: str, status: str, src: str = "ssh_auth", msg: str = ""):
    return {
        "id": eid,
        "timestamp": ts,
        "event_type": etype,
        "source_ip": ip,
        "username": user,
        "severity": sev,
        "status": status,
        "message": msg or f"[SIMULATED] {etype}",
        "log_source": src,
    }


def test_empty_datasets_handled_gracefully() -> None:
    assert analyze_logs([])["total_records_analyzed"] == 0
    assert detect_brute_force([])["potential_brute_force_count"] == 0
    assert investigate_ip([], "203.0.113.1")["total_events"] == 0
    assert analyze_suspicious_activity([])["findings_count"] == 0


def test_detect_brute_force_with_subsequent_success() -> None:
    events = [
        _ev(1, "2026-12-22T03:00:00Z", "login_failure", "203.0.113.45", "admin", "MEDIUM", "failure"),
        _ev(2, "2026-12-22T03:01:00Z", "login_failure", "203.0.113.45", "admin", "MEDIUM", "failure"),
        _ev(3, "2026-12-22T03:02:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(4, "2026-12-22T03:03:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(5, "2026-12-22T03:04:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(6, "2026-12-22T03:05:00Z", "login_success", "203.0.113.45", "admin", "CRITICAL", "success"),
        # Noise below threshold
        _ev(7, "2026-12-22T04:00:00Z", "login_failure", "10.10.1.2", "bob", "LOW", "failure"),
    ]
    res = detect_brute_force(events, time_window_minutes=15, failure_threshold=5)
    assert res["potential_brute_force_count"] == 1
    finding = res["findings"][0]
    assert finding["source_ip"] == "203.0.113.45"
    assert finding["username"] == "admin"
    assert finding["failure_count"] == 5
    assert finding["supporting_event_ids"] == [1, 2, 3, 4, 5]
    assert finding["followed_by_success"] is True
    assert finding["subsequent_success_event_ids"] == [6]
    assert "NOT a confirmed attack" in finding["note"]


def test_investigate_ip_local_only() -> None:
    events = [
        _ev(1, "2026-12-22T03:00:00Z", "login_failure", "203.0.113.45", "admin", "MEDIUM", "failure"),
        _ev(2, "2026-12-22T03:01:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(3, "2026-12-22T03:02:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(4, "2026-12-22T03:03:00Z", "login_success", "203.0.113.45", "admin", "CRITICAL", "success"),
        _ev(5, "2026-12-22T03:04:00Z", "privilege_escalation", "203.0.113.45", "admin", "CRITICAL", "success", "iam_audit"),
    ]
    res = investigate_ip(events, "203.0.113.45")
    assert res["total_events"] == 5
    assert res["failed_login_attempts"] == 3
    assert res["successful_login_attempts"] == 1
    assert "HIGH CONCERN" in res["investigation_conclusion"]
    assert any("no external threat intelligence" in lim.lower() for lim in res["limitations"])


def test_analyze_suspicious_activity_triggers_all_rules() -> None:
    events = [
        # Repeated failure + off-hours high + privilege escalation
        _ev(1, "2026-12-22T03:00:00Z", "login_failure", "203.0.113.45", "admin", "MEDIUM", "failure"),
        _ev(2, "2026-12-22T03:01:00Z", "login_failure", "203.0.113.45", "admin", "MEDIUM", "failure"),
        _ev(3, "2026-12-22T03:02:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(4, "2026-12-22T03:03:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(5, "2026-12-22T03:04:00Z", "login_failure", "203.0.113.45", "admin", "HIGH", "failure"),
        _ev(6, "2026-12-22T03:05:00Z", "login_success", "203.0.113.45", "admin", "CRITICAL", "success"),
        _ev(7, "2026-12-22T03:06:00Z", "privilege_escalation", "203.0.113.45", "admin", "CRITICAL", "success", "iam_audit"),
        # Multi-account spray from one IP
        _ev(8, "2026-12-22T08:00:00Z", "login_failure", "198.51.100.77", "alice", "MEDIUM", "failure", "web_portal"),
        _ev(9, "2026-12-22T08:01:00Z", "login_failure", "198.51.100.77", "bob", "MEDIUM", "failure", "web_portal"),
        _ev(10, "2026-12-22T08:02:00Z", "login_failure", "198.51.100.77", "charlie", "MEDIUM", "failure", "web_portal"),
        _ev(11, "2026-12-22T08:03:00Z", "login_failure", "198.51.100.77", "diana", "MEDIUM", "failure", "web_portal"),
        _ev(12, "2026-12-22T08:04:00Z", "login_failure", "198.51.100.77", "eve", "MEDIUM", "failure", "web_portal"),
    ]
    res = analyze_suspicious_activity(events, detection_threshold=5)
    triggered_rules = {f["rule"] for f in res["findings"]}
    assert "repeated_failed_authentication" in triggered_rules
    assert "unusual_login_frequency" in triggered_rules
    assert "unusual_access_patterns" in triggered_rules
    assert "multiple_account_login_attempts" in triggered_rules
    assert "unexpected_administrative_activity" in triggered_rules
    assert len(res["limitations_and_false_positives"]) >= 3
