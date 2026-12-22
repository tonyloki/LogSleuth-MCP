"""MCP tool registrations for LogSleuth MCP.

Exposes six defensive security investigation tools backed by SQLite.
All invalid inputs raise ToolError with safe, actionable messages.
"""

from __future__ import annotations

import logging
from datetime import timedelta
from typing import Any

from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

from logsleuth.correlation import SUPPORTED_CORRELATION_TYPES, correlate_events
from logsleuth.database import SecurityDatabase
from logsleuth.detection import (
    analyze_logs,
    analyze_suspicious_activity,
    detect_brute_force,
    investigate_ip,
)
from logsleuth.models import (
    DEFAULT_BRUTE_FORCE_THRESHOLD,
    DEFAULT_TIME_WINDOW_MINUTES,
    MAX_QUERY_LIMIT,
    parse_timestamp,
    validate_identifier,
    validate_ip_address,
    validate_limit,
    validate_positive_int,
    validate_severity,
    validate_time_range,
)
from logsleuth.report_generator import generate_incident_report

logger = logging.getLogger("logsleuth.tools")


def register_tools(mcp: MCPServer, db: SecurityDatabase) -> None:
    """Register all six LogSleuth MCP investigation tools on the given MCPServer."""

    @mcp.tool(
        name="analyze_security_logs",
        description=(
            "Analyze security logs stored in SQLite within an optional time range, "
            "log source, or severity filter. Returns record counts, event and severity "
            "distributions, authentication failures, observed suspicious patterns, and a summary."
        ),
    )
    def analyze_security_logs(
        log_source: str | None = None,
        start_time: str | None = None,
        end_time: str | None = None,
        severity: str | None = None,
        limit: int | None = None,
    ) -> dict[str, Any]:
        try:
            norm_source = validate_identifier(log_source, "log_source")
            norm_start, norm_end = validate_time_range(start_time, end_time)
            norm_severity = validate_severity(severity)
            safe_limit = validate_limit(limit, default=MAX_QUERY_LIMIT)

            events = db.query_events(
                log_source=norm_source,
                start_time=norm_start,
                end_time=norm_end,
                severity=norm_severity,
                limit=safe_limit,
                order="ASC",
            )
            return analyze_logs(
                events,
                filters_applied={
                    "log_source": norm_source,
                    "start_time": norm_start,
                    "end_time": norm_end,
                    "severity": norm_severity,
                    "limit": safe_limit,
                },
            )
        except ValueError as exc:
            logger.warning("Validation error in analyze_security_logs: %s", exc)
            raise ToolError(f"Invalid input for analyze_security_logs: {exc}") from exc
        except Exception as exc:
            logger.exception("Unexpected error in analyze_security_logs")
            raise ToolError("An internal error occurred while analyzing security logs.") from exc

    @mcp.tool(
        name="detect_brute_force",
        description=(
            "Identify potential brute-force login activity by grouping failed authentication "
            "attempts by source IP and target username within a sliding time window. "
            "Reports timestamps, supporting event IDs, and distinguishes observed patterns from confirmed attacks."
        ),
    )
    def detect_brute_force_tool(
        time_window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
        failure_threshold: int = DEFAULT_BRUTE_FORCE_THRESHOLD,
        log_source: str | None = None,
    ) -> dict[str, Any]:
        try:
            window_min = validate_positive_int(
                time_window_minutes, "time_window_minutes", minimum=1, maximum=1440
            )
            threshold = validate_positive_int(
                failure_threshold, "failure_threshold", minimum=2, maximum=1000
            )
            norm_source = validate_identifier(log_source, "log_source")

            events = db.query_events(log_source=norm_source, limit=MAX_QUERY_LIMIT, order="ASC")
            return detect_brute_force(
                events,
                time_window_minutes=window_min,
                failure_threshold=threshold,
                log_source=norm_source,
            )
        except ValueError as exc:
            logger.warning("Validation error in detect_brute_force: %s", exc)
            raise ToolError(f"Invalid input for detect_brute_force: {exc}") from exc
        except Exception as exc:
            logger.exception("Unexpected error in detect_brute_force")
            raise ToolError("An internal error occurred while running brute-force detection.") from exc

    @mcp.tool(
        name="investigate_suspicious_ip",
        description=(
            "Investigate an IP address strictly using locally available SQLite security logs. "
            "Returns total events, login successes/failures, affected accounts, timestamps, "
            "suspicious indicators, and an evidence-based conclusion without external threat intel."
        ),
    )
    def investigate_suspicious_ip(
        ip_address: str,
        time_window_hours: int | None = None,
    ) -> dict[str, Any]:
        try:
            norm_ip = validate_ip_address(ip_address)
            start_time: str | None = None
            end_time: str | None = None
            safe_hours: int | None = None

            if time_window_hours is not None:
                safe_hours = validate_positive_int(
                    time_window_hours, "time_window_hours", minimum=1, maximum=8760
                )
                latest_ts = db.get_latest_timestamp()
                if latest_ts:
                    latest_dt = parse_timestamp(latest_ts)
                    start_dt = latest_dt - timedelta(hours=safe_hours)
                    start_time = start_dt.strftime("%Y-%m-%dT%H:%M:%SZ")
                    end_time = latest_dt.strftime("%Y-%m-%dT%H:%M:%SZ")

            events = db.query_events(
                source_ip=norm_ip,
                start_time=start_time,
                end_time=end_time,
                limit=MAX_QUERY_LIMIT,
                order="ASC",
            )
            result = investigate_ip(events, norm_ip, time_window_hours=safe_hours)
            if start_time and end_time:
                result["window_bounds_utc"] = {"start": start_time, "end": end_time}
            return result
        except ValueError as exc:
            logger.warning("Validation error in investigate_suspicious_ip: %s", exc)
            raise ToolError(f"Invalid input for investigate_suspicious_ip: {exc}") from exc
        except Exception as exc:
            logger.exception("Unexpected error in investigate_suspicious_ip")
            raise ToolError("An internal error occurred while investigating the IP address.") from exc

    @mcp.tool(
        name="correlate_security_events",
        description=(
            "Identify relationships between security events within a time window. "
            "Supported correlation_type values: all, failure_then_success, "
            "multi_account_same_ip, multi_ip_same_account, temporal_cluster."
        ),
    )
    def correlate_security_events(
        time_window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
        correlation_type: str = "all",
        ip_address: str | None = None,
        username: str | None = None,
    ) -> dict[str, Any]:
        try:
            window_min = validate_positive_int(
                time_window_minutes, "time_window_minutes", minimum=1, maximum=1440
            )
            ctype = correlation_type.strip().lower()
            if ctype not in SUPPORTED_CORRELATION_TYPES:
                allowed = ", ".join(SUPPORTED_CORRELATION_TYPES)
                raise ValueError(
                    f"Invalid correlation_type '{correlation_type}'. Allowed values: {allowed}."
                )
            norm_ip = validate_ip_address(ip_address) if ip_address is not None else None
            norm_user = validate_identifier(username, "username")

            events = db.query_events(
                source_ip=norm_ip,
                username=norm_user,
                limit=MAX_QUERY_LIMIT,
                order="ASC",
            )
            return correlate_events(
                events,
                time_window_minutes=window_min,
                correlation_type=ctype,
                ip_address=norm_ip,
                username=norm_user,
            )
        except ValueError as exc:
            logger.warning("Validation error in correlate_security_events: %s", exc)
            raise ToolError(f"Invalid input for correlate_security_events: {exc}") from exc
        except Exception as exc:
            logger.exception("Unexpected error in correlate_security_events")
            raise ToolError("An internal error occurred while correlating security events.") from exc

    @mcp.tool(
        name="analyze_suspicious_activity",
        description=(
            "Evaluate five transparent heuristic rules across locally stored logs: "
            "repeated failed authentication, unusual login frequency, unusual access patterns, "
            "multiple-account login attempts, and unexpected administrative activity. "
            "Documents false-positive risks and limitations."
        ),
    )
    def analyze_suspicious_activity_tool(
        log_source: str | None = None,
        detection_threshold: int | None = None,
    ) -> dict[str, Any]:
        try:
            norm_source = validate_identifier(log_source, "log_source")
            threshold = (
                DEFAULT_BRUTE_FORCE_THRESHOLD
                if detection_threshold is None
                else validate_positive_int(
                    detection_threshold, "detection_threshold", minimum=2, maximum=1000
                )
            )
            events = db.query_events(log_source=norm_source, limit=MAX_QUERY_LIMIT, order="ASC")
            return analyze_suspicious_activity(
                events,
                log_source=norm_source,
                detection_threshold=threshold,
            )
        except ValueError as exc:
            logger.warning("Validation error in analyze_suspicious_activity: %s", exc)
            raise ToolError(f"Invalid input for analyze_suspicious_activity: {exc}") from exc
        except Exception as exc:
            logger.exception("Unexpected error in analyze_suspicious_activity")
            raise ToolError("An internal error occurred while analyzing suspicious activity.") from exc

    @mcp.tool(
        name="generate_incident_report",
        description=(
            "Generate a structured, evidence-based incident investigation report from actual "
            "SQLite security events within the required ISO 8601 start_time and end_time range."
        ),
    )
    def generate_incident_report_tool(
        start_time: str,
        end_time: str,
        incident_id: str | None = None,
        severity: str | None = None,
    ) -> dict[str, Any]:
        try:
            norm_start, norm_end = validate_time_range(start_time, end_time, require_both=True)
            assert norm_start is not None and norm_end is not None
            norm_incident_id = validate_identifier(incident_id, "incident_id")
            norm_severity = validate_severity(severity)

            events = db.query_events(
                start_time=norm_start,
                end_time=norm_end,
                severity=norm_severity,
                limit=MAX_QUERY_LIMIT,
                order="ASC",
            )
            return generate_incident_report(
                events,
                incident_id=norm_incident_id,
                start_time=norm_start,
                end_time=norm_end,
                severity=norm_severity,
            )
        except ValueError as exc:
            logger.warning("Validation error in generate_incident_report: %s", exc)
            raise ToolError(f"Invalid input for generate_incident_report: {exc}") from exc
        except Exception as exc:
            logger.exception("Unexpected error in generate_incident_report")
            raise ToolError("An internal error occurred while generating the incident report.") from exc
