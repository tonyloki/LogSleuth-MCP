"""Tests for log parsing across JSON, JSONL, CSV, and syslog/key=value lines."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from logsleuth.log_parser import (
    load_events_from_file,
    parse_csv_payload,
    parse_json_payload,
    parse_jsonl_payload,
    parse_text_log_line,
)
from logsleuth.models import DEFAULT_SAMPLE_DATA_PATH


def test_parse_json_envelope_and_sample_dataset() -> None:
    events = load_events_from_file(DEFAULT_SAMPLE_DATA_PATH)
    assert len(events) >= 50
    assert all("[SIMULATED]" in e["message"] for e in events)


def test_parse_json_invalid_records() -> None:
    with pytest.raises(ValueError, match="Invalid JSON"):
        parse_json_payload("{not valid json")

    bad_ip = json.dumps(
        [
            {
                "timestamp": "2026-12-22T01:00:00Z",
                "event_type": "login_failure",
                "source_ip": "bad-ip",
                "username": "alice",
                "severity": "LOW",
                "status": "failure",
                "log_source": "ssh_auth",
            }
        ]
    )
    with pytest.raises(ValueError, match="Invalid log record at index 0"):
        parse_json_payload(bad_ip)


def test_parse_jsonl_and_csv() -> None:
    jsonl = "\n".join(
        [
            json.dumps(
                {
                    "timestamp": "2026-12-22T04:00:00Z",
                    "event_type": "login_success",
                    "source_ip": "10.10.1.5",
                    "username": "alice",
                    "severity": "LOW",
                    "status": "success",
                    "message": "ok",
                    "log_source": "vpn_gateway",
                }
            ),
            json.dumps(
                {
                    "timestamp": "2026-12-22T04:01:00Z",
                    "event_type": "login_failure",
                    "source_ip": "198.51.100.9",
                    "username": "bob",
                    "severity": "MEDIUM",
                    "status": "failure",
                    "message": "fail",
                    "log_source": "ssh_auth",
                }
            ),
        ]
    )
    parsed_jsonl = parse_jsonl_payload(jsonl)
    assert len(parsed_jsonl) == 2

    csv_text = (
        "timestamp,event_type,source_ip,username,severity,status,message,log_source\n"
        "2026-12-22T04:00:00Z,login_failure,203.0.113.10,admin,HIGH,failure,bad pass,ssh_auth\n"
    )
    parsed_csv = parse_csv_payload(csv_text)
    assert len(parsed_csv) == 1
    assert parsed_csv[0]["source_ip"] == "203.0.113.10"


def test_parse_syslog_and_kv_lines() -> None:
    ssh_fail = "2026-12-22T03:02:10Z Failed password for invalid user root from 203.0.113.45 port 44123 ssh2"
    ev1 = parse_text_log_line(ssh_fail, default_source="ssh_auth")
    assert ev1["event_type"] == "login_failure"
    assert ev1["username"] == "root"
    assert ev1["source_ip"] == "203.0.113.45"

    ssh_ok = "2026-12-22T03:05:18Z Accepted publickey for alice from 10.10.1.15 port 50221 ssh2"
    ev2 = parse_text_log_line(ssh_ok, default_source="ssh_auth")
    assert ev2["event_type"] == "login_success"
    assert ev2["status"] == "success"

    kv_line = (
        '2026-12-22T05:00:00Z event_type=firewall_deny source_ip=198.51.100.12 '
        'username=unknown severity=MEDIUM status=blocked message="TCP port 22 blocked" log_source=firewall'
    )
    ev3 = parse_text_log_line(kv_line)
    assert ev3["event_type"] == "firewall_deny"
    assert ev3["message"] == "TCP port 22 blocked"


def test_load_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_events_from_file(tmp_path / "does_not_exist.json")
