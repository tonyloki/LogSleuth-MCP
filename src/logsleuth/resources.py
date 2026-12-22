"""MCP resource registrations for LogSleuth MCP.

Provides read-only database-backed security context resources.
"""

from __future__ import annotations

import json
import logging

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ResourceError

from logsleuth.database import SecurityDatabase
from logsleuth.models import DEFAULT_RECENT_RESOURCE_LIMIT

logger = logging.getLogger("logsleuth.resources")


def register_resources(mcp: MCPServer, db: SecurityDatabase) -> None:
    """Register LogSleuth MCP resources on the given MCPServer."""

    @mcp.resource(
        "security://logs/recent",
        name="recent_security_logs",
        title="Recent Security Logs",
        description=(
            f"Returns up to {DEFAULT_RECENT_RESOURCE_LIMIT} most recent security events "
            "stored in the local SQLite database, ordered newest first."
        ),
        mime_type="application/json",
    )
    def get_recent_security_logs() -> str:
        try:
            events = db.query_events(limit=DEFAULT_RECENT_RESOURCE_LIMIT, order="DESC")
            payload = {
                "resource_uri": "security://logs/recent",
                "limit": DEFAULT_RECENT_RESOURCE_LIMIT,
                "returned_count": len(events),
                "total_events_in_database": db.count_events(),
                "events": events,
            }
            return json.dumps(payload, indent=2)
        except Exception as exc:
            logger.exception("Failed to read security://logs/recent")
            raise ResourceError("Failed to retrieve recent security logs from database.") from exc

    @mcp.resource(
        "security://statistics/summary",
        name="security_statistics_summary",
        title="Security Statistics Summary",
        description=(
            "Provides real-time aggregate event counts, severity distribution, "
            "log source distribution, and authentication statistics from SQLite."
        ),
        mime_type="application/json",
    )
    def get_security_statistics_summary() -> str:
        try:
            stats = db.get_statistics()
            payload = {
                "resource_uri": "security://statistics/summary",
                **stats,
            }
            return json.dumps(payload, indent=2)
        except Exception as exc:
            logger.exception("Failed to read security://statistics/summary")
            raise ResourceError("Failed to compute security statistics from database.") from exc
