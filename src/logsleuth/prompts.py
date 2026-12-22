"""MCP prompt registrations for LogSleuth MCP.

Prompts supply reusable investigation instructions and analytical guardrails.
They do not pretend to execute tools or fabricate findings on their own.
"""

from __future__ import annotations

from mcp.server.mcpserver import MCPServer


def register_prompts(mcp: MCPServer) -> None:
    """Register reusable defensive investigation prompts on the given MCPServer."""

    @mcp.prompt(
        name="investigate_security_incident",
        title="Investigate Security Incident",
        description=(
            "Guides an AI analyst client through a structured, evidence-based security "
            "incident investigation using LogSleuth MCP tools and resources."
        ),
    )
    def investigate_security_incident(
        time_window: str = "2026-12-22T00:00:00Z to 2026-12-22T23:59:59Z",
        focus_ip: str = "",
        incident_id: str = "",
    ) -> str:
        focus_line = (
            f"- Priority IP to examine: {focus_ip.strip()}"
            if focus_ip.strip()
            else "- Priority IP to examine: Identify the highest-risk IP(s) from the logs."
        )
        inc_line = (
            f"- Incident reference ID: {incident_id.strip()}"
            if incident_id.strip()
            else "- Incident reference ID: Assign a descriptive ID when generating the final report."
        )
        return (
            "You are conducting a defensive cybersecurity log investigation using LogSleuth MCP.\n"
            "Follow this structured workflow and base every conclusion strictly on actual tool "
            "and resource outputs:\n\n"
            f"Investigation Scope:\n"
            f"- Time window: {time_window}\n"
            f"{focus_line}\n"
            f"{inc_line}\n\n"
            "Recommended Investigation Steps:\n"
            "1. Read `security://statistics/summary` and `security://logs/recent` to establish overall volume, "
            "severity distribution, and baseline authentication activity.\n"
            "2. Call `analyze_security_logs` for the investigation time window to identify notable event "
            "distributions and initial suspicious indicators.\n"
            "3. Call `detect_brute_force` with an appropriate window and failure threshold to locate "
            "repeated failed login bursts.\n"
            "4. Call `correlate_security_events` (e.g., `correlation_type='all'`) to link failures followed "
            "by success, multi-account targeting from a single IP, and multi-IP targeting against a single account.\n"
            "5. Call `investigate_suspicious_ip` for each flagged source IP to inspect affected accounts, "
            "timestamps, and local indicators.\n"
            "6. Call `analyze_suspicious_activity` to check unusual login frequency, off-hours access, and "
            "unexpected administrative events.\n"
            "7. Call `generate_incident_report` to compile an evidence-based report.\n\n"
            "Evidence & Reporting Standards:\n"
            "- Cite exact event IDs, timestamps, IP addresses, and usernames from tool outputs.\n"
            "- Clearly separate observed patterns from confirmed attacks.\n"
            "- Do NOT invent external threat intelligence, IP reputation, or attacker attribution.\n"
            "- Explicitly document false-positive possibilities and data completeness limitations."
        )

    @mcp.prompt(
        name="analyze_authentication_activity",
        title="Analyze Authentication Activity",
        description=(
            "Guides an AI analyst client through focused authentication log review, "
            "highlighting brute-force, password-spraying, and credential-abuse indicators."
        ),
    )
    def analyze_authentication_activity(
        log_source: str = "all",
        time_window_minutes: int = 15,
        failure_threshold: int = 5,
    ) -> str:
        source_note = (
            "all available log sources"
            if not log_source.strip() or log_source.strip().lower() == "all"
            else f"log source '{log_source.strip()}'"
        )
        return (
            "Perform a focused defensive authentication log review using LogSleuth MCP.\n\n"
            "Parameters:\n"
            f"- Scope: {source_note}\n"
            f"- Sliding time window: {time_window_minutes} minutes\n"
            f"- Failure threshold: {failure_threshold} attempts\n\n"
            "Instructions:\n"
            "1. Review `security://statistics/summary` for baseline login success/failure ratios.\n"
            "2. Run `detect_brute_force` with the specified window and threshold to find repeated "
            "authentication failures grouped by (source_ip, username).\n"
            "3. Run `correlate_security_events` with `correlation_type='failure_then_success'` and "
            "`correlation_type='multi_account_same_ip'` to spot potential account compromise or "
            "password spraying patterns.\n"
            "4. Run `correlate_security_events` with `correlation_type='multi_ip_same_account'` to "
            "spot distributed login attempts against a single account.\n"
            "5. Distinguish isolated user typos or service misconfigurations from persistent high-risk patterns.\n"
            "6. Present supporting event IDs, exact UTC timestamps, limitations, and prioritized "
            "defensive hardening recommendations (e.g., MFA, rate limiting, account lockout)."
        )
