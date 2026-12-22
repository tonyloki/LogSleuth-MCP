"""LogSleuth MCP server entrypoint communicating over stdio transport.

IMPORTANT: Under stdio transport, stdout is strictly reserved for JSON-RPC
protocol frames. All application diagnostics MUST be written to stderr.
"""

from __future__ import annotations

import logging
import os
import sys

from mcp.server.mcpserver import MCPServer

from logsleuth import __version__
from logsleuth.database import SecurityDatabase
from logsleuth.prompts import register_prompts
from logsleuth.resources import register_resources
from logsleuth.tools import register_tools

SERVER_INSTRUCTIONS = (
    "LogSleuth MCP is a local, defensive cybersecurity log investigation assistant. "
    "Use the six tools to analyze security events, detect potential brute-force bursts, "
    "investigate IP addresses strictly from local SQLite logs, correlate related events, "
    "evaluate transparent suspicious-activity rules, and generate evidence-based incident reports. "
    "Always distinguish observed patterns from confirmed attacks and cite supporting event IDs."
)


def configure_logging() -> None:
    """Configure stderr-only logging so stdio MCP frames are never corrupted."""
    level_name = os.getenv("LOGSLEUTH_LOG_LEVEL", "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        stream=sys.stderr,
        force=True,
    )


def create_server(db: SecurityDatabase | None = None) -> MCPServer:
    """Instantiate and configure the LogSleuth MCPServer with all capabilities."""
    database = db or SecurityDatabase()
    database.initialize()

    mcp = MCPServer(
        name="LogSleuth MCP",
        title="LogSleuth MCP — Security Log Investigation Assistant",
        description=(
            "Defensive cybersecurity log investigation MCP server backed by SQLite, "
            "providing analysis, brute-force detection, correlation, and incident reporting."
        ),
        instructions=SERVER_INSTRUCTIONS,
        version=__version__,
    )

    register_tools(mcp, database)
    register_resources(mcp, database)
    register_prompts(mcp)
    return mcp


def main() -> None:
    """Run the LogSleuth MCP server over standard input/output (stdio)."""
    configure_logging()
    logger = logging.getLogger("logsleuth.server")
    try:
        server = create_server()
        logger.info("Starting LogSleuth MCP v%s over stdio transport", __version__)
        server.run(transport="stdio")
    except KeyboardInterrupt:
        logger.info("LogSleuth MCP stopped by user interrupt.")
    except Exception:
        logger.exception("Fatal error while running LogSleuth MCP server")
        sys.exit(1)


# Module-level server instance for `mcp dev src/logsleuth/server.py`
mcp = create_server()

if __name__ == "__main__":
    main()
