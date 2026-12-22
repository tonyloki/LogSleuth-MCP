"""Integration tests for MCP tool registration, invocation, and error handling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from mcp.server.mcpserver.exceptions import ToolError

from logsleuth.database import SecurityDatabase
from logsleuth.log_parser import load_events_from_file
from logsleuth.models import DEFAULT_SAMPLE_DATA_PATH
from logsleuth.server import create_server


@pytest.fixture
def seeded_server(tmp_path: Path):
    db = SecurityDatabase(tmp_path / "mcp_tools_test.db")
    db.initialize()
    db.insert_events(load_events_from_file(DEFAULT_SAMPLE_DATA_PATH))
    return create_server(db)


def _extract_json(call_result) -> dict:
    assert call_result.is_error is False
    if call_result.structured_content is not None:
        return call_result.structured_content
    assert call_result.content
    return json.loads(call_result.content[0].text)


async def test_all_six_tools_registered(seeded_server) -> None:
    tools = await seeded_server.list_tools()
    names = {t.name for t in tools}
    expected = {
        "analyze_security_logs",
        "detect_brute_force",
        "investigate_suspicious_ip",
        "correlate_security_events",
        "analyze_suspicious_activity",
        "generate_incident_report",
    }
    assert expected.issubset(names)
    assert len(tools) == 6


async def test_all_six_tools_execute_on_real_db(seeded_server) -> None:
    res1 = _extract_json(
        await seeded_server.call_tool("analyze_security_logs", {"log_source": "ssh_auth"})
    )
    assert res1["total_records_analyzed"] == 22

    res2 = _extract_json(
        await seeded_server.call_tool(
            "detect_brute_force",
            {"time_window_minutes": 15, "failure_threshold": 5},
        )
    )
    assert res2["potential_brute_force_count"] >= 2
    assert any(f["source_ip"] == "203.0.113.45" and f["followed_by_success"] for f in res2["findings"])

    res3 = _extract_json(
        await seeded_server.call_tool("investigate_suspicious_ip", {"ip_address": "203.0.113.45"})
    )
    assert res3["total_events"] >= 10
    assert res3["failed_login_attempts"] == 7
    assert res3["successful_login_attempts"] == 1

    res4 = _extract_json(
        await seeded_server.call_tool(
            "correlate_security_events",
            {"time_window_minutes": 15, "correlation_type": "all"},
        )
    )
    assert res4["total_correlations_found"] >= 3

    res5 = _extract_json(
        await seeded_server.call_tool("analyze_suspicious_activity", {"detection_threshold": 5})
    )
    assert res5["findings_count"] >= 5

    res6 = _extract_json(
        await seeded_server.call_tool(
            "generate_incident_report",
            {
                "incident_id": "INC-TEST-01",
                "start_time": "2026-12-22T03:00:00Z",
                "end_time": "2026-12-22T03:20:00Z",
            },
        )
    )
    assert res6["incident_id"] == "INC-TEST-01"
    assert res6["overall_priority"] == "CRITICAL"
    assert len(res6["supporting_event_ids"]) >= 10


async def test_tools_return_error_on_invalid_input(seeded_server) -> None:
    with pytest.raises(ToolError, match="Invalid IP address"):
        await seeded_server.call_tool("investigate_suspicious_ip", {"ip_address": "not-an-ip"})

    with pytest.raises(ToolError, match="Invalid time range"):
        await seeded_server.call_tool(
            "generate_incident_report",
            {"start_time": "2026-12-22T12:00:00Z", "end_time": "2026-12-22T01:00:00Z"},
        )

    with pytest.raises(ToolError, match="Invalid correlation_type"):
        await seeded_server.call_tool(
            "correlate_security_events",
            {"time_window_minutes": 15, "correlation_type": "bad_type"},
        )

    with pytest.raises(ToolError, match="Invalid severity"):
        await seeded_server.call_tool("analyze_security_logs", {"severity": "SUPERHIGH"})
