"""Tests for MCP resources, prompts, and empty-database handling."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from logsleuth.database import SecurityDatabase
from logsleuth.log_parser import load_events_from_file
from logsleuth.models import DEFAULT_SAMPLE_DATA_PATH
from logsleuth.server import create_server


@pytest.fixture
def seeded_server(tmp_path: Path):
    db = SecurityDatabase(tmp_path / "mcp_res_test.db")
    db.initialize()
    db.insert_events(load_events_from_file(DEFAULT_SAMPLE_DATA_PATH))
    return create_server(db)


async def test_resources_registered_and_accessible(seeded_server) -> None:
    resources = await seeded_server.list_resources()
    uris = {str(r.uri) for r in resources}
    assert "security://logs/recent" in uris
    assert "security://statistics/summary" in uris

    recent_contents = list(await seeded_server.read_resource("security://logs/recent"))
    assert len(recent_contents) == 1
    recent_json = json.loads(recent_contents[0].content)
    assert recent_json["returned_count"] == 50
    assert recent_json["total_events_in_database"] == 61

    stats_contents = list(await seeded_server.read_resource("security://statistics/summary"))
    assert len(stats_contents) == 1
    stats_json = json.loads(stats_contents[0].content)
    assert stats_json["total_events"] == 61
    assert stats_json["severity_distribution"]["CRITICAL"] == 4
    assert stats_json["authentication_statistics"]["failed_logins"] == 25


async def test_resources_handle_empty_database(tmp_path: Path) -> None:
    empty_db = SecurityDatabase(tmp_path / "empty_res.db")
    empty_db.initialize()
    server = create_server(empty_db)

    recent_contents = list(await server.read_resource("security://logs/recent"))
    recent_json = json.loads(recent_contents[0].content)
    assert recent_json["returned_count"] == 0
    assert recent_json["events"] == []

    stats_contents = list(await server.read_resource("security://statistics/summary"))
    stats_json = json.loads(stats_contents[0].content)
    assert stats_json["total_events"] == 0


async def test_prompts_registered_and_renderable(seeded_server) -> None:
    prompts = await seeded_server.list_prompts()
    names = {p.name for p in prompts}
    assert "investigate_security_incident" in names
    assert "analyze_authentication_activity" in names

    p1 = await seeded_server.get_prompt(
        "investigate_security_incident",
        {"time_window": "2026-12-22T03:00:00Z to 2026-12-22T04:00:00Z", "focus_ip": "203.0.113.45"},
    )
    assert p1.messages
    text1 = p1.messages[0].content.text
    assert "203.0.113.45" in text1
    assert "detect_brute_force" in text1

    p2 = await seeded_server.get_prompt(
        "analyze_authentication_activity",
        {"log_source": "ssh_auth", "time_window_minutes": 10, "failure_threshold": 4},
    )
    assert p2.messages
    text2 = p2.messages[0].content.text
    assert "ssh_auth" in text2
    assert "multi_account_same_ip" in text2
