"""End-to-end stdio transport test exercising the complete MCP JSON-RPC lifecycle."""

from __future__ import annotations

import json
import sys
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client


async def test_full_stdio_mcp_lifecycle() -> None:
    project_root = Path(__file__).resolve().parents[1]
    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "logsleuth.server"],
        cwd=str(project_root),
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            # 1. Initialization handshake
            init_result = await session.initialize()
            assert init_result.server_info.name == "LogSleuth MCP"

            # 2. Discover tools
            tools_res = await session.list_tools()
            tool_names = {t.name for t in tools_res.tools}
            assert tool_names == {
                "analyze_security_logs",
                "detect_brute_force",
                "investigate_suspicious_ip",
                "correlate_security_events",
                "analyze_suspicious_activity",
                "generate_incident_report",
            }

            # 3. Discover resources
            resources_res = await session.list_resources()
            uris = {str(r.uri) for r in resources_res.resources}
            assert {"security://logs/recent", "security://statistics/summary"}.issubset(uris)

            # 4. Discover prompts
            prompts_res = await session.list_prompts()
            prompt_names = {p.name for p in prompts_res.prompts}
            assert {"investigate_security_incident", "analyze_authentication_activity"}.issubset(prompt_names)

            # 5. Execute valid tool call over stdio
            bf_res = await session.call_tool(
                "detect_brute_force",
                {"time_window_minutes": 15, "failure_threshold": 5},
            )
            assert not bf_res.is_error
            bf_data = json.loads(bf_res.content[0].text)
            assert bf_data["potential_brute_force_count"] >= 2

            # 6. Verify invalid input returns safe MCP error (is_error=True)
            err_res = await session.call_tool(
                "investigate_suspicious_ip",
                {"ip_address": "999.999.999.999"},
            )
            assert err_res.is_error is True
            assert "Invalid IP address" in err_res.content[0].text

            # 7. Read both resources over stdio
            stats_res = await session.read_resource("security://statistics/summary")
            stats_data = json.loads(stats_res.contents[0].text)
            assert stats_data["total_events"] >= 60

            recent_res = await session.read_resource("security://logs/recent")
            recent_data = json.loads(recent_res.contents[0].text)
            assert recent_data["returned_count"] == 50

            # 8. Retrieve both prompts over stdio
            p_res = await session.get_prompt(
                "investigate_security_incident",
                {"focus_ip": "203.0.113.45"},
            )
            assert p_res.messages
            assert "203.0.113.45" in p_res.messages[0].content.text
