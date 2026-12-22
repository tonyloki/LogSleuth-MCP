"""Evidence-based incident investigation report generator for LogSleuth MCP."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from logsleuth.correlation import correlate_events
from logsleuth.detection import DETECTION_LIMITATIONS, analyze_suspicious_activity, detect_brute_force


def _build_recommendations(
    events: list[dict[str, Any]],
    brute_force: dict[str, Any],
    correlations: dict[str, Any],
    suspicious: dict[str, Any],
) -> list[str]:
    """Generate targeted defensive recommendations grounded in observed findings."""
    recommendations: list[str] = []

    if brute_force["potential_brute_force_count"] > 0:
        has_success = any(f["followed_by_success"] for f in brute_force["findings"])
        recommendations.append(
            "Enforce rate limiting, account lockout thresholds, and MFA on SSH, VPN, and web authentication endpoints."
        )
        if has_success:
            recommendations.append(
                "Immediately rotate credentials and revoke active sessions for accounts showing failed login bursts followed by a successful login."
            )

    if any(c["correlation_type"] == "multi_account_same_ip" for c in correlations["correlations"]):
        recommendations.append(
            "Review firewall/WAF blocking rules for source IPs performing multi-account authentication attempts (possible password spraying)."
        )

    if any(c["correlation_type"] == "multi_ip_same_account" for c in correlations["correlations"]):
        recommendations.append(
            "Verify whether multi-IP access against flagged accounts reflects legitimate roaming/VPN usage or distributed credential stuffing."
        )

    if any(e["event_type"] == "privilege_escalation" for e in events):
        recommendations.append(
            "Audit sudoers policies, recently created privileged accounts, and IAM role assignments; revert unauthorized changes."
        )

    if any(e["event_type"] == "config_change" for e in events):
        recommendations.append(
            "Inspect SSH daemon and audit logging configuration files for unauthorized tampering and enforce immutable central log forwarding."
        )

    if any(e["status"] == "blocked" for e in events):
        recommendations.append(
            "Preserve firewall deny/block logs and confirm egress restrictions prevent unauthorized outbound transfers."
        )

    if not recommendations:
        recommendations.append(
            "Continue routine log monitoring and review baseline alerting thresholds periodically."
        )

    return recommendations


def generate_incident_report(
    events: list[dict[str, Any]],
    *,
    incident_id: str | None = None,
    start_time: str,
    end_time: str,
    severity: str | None = None,
) -> dict[str, Any]:
    """Compile a structured, evidence-based incident report solely from real log records."""
    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    report_id = incident_id or f"INC-{start_time[:10].replace('-', '')}-{len(events)}"

    if not events:
        return {
            "incident_id": report_id,
            "generated_at_utc": generated_at,
            "time_window": {"start_time": start_time, "end_time": end_time},
            "severity_filter": severity,
            "executive_summary": (
                f"No security events were found in the local database between {start_time} and {end_time}"
                + (f" with severity '{severity}'." if severity else ".")
            ),
            "incident_timeline": [],
            "observed_indicators": [],
            "affected_accounts": [],
            "affected_ip_addresses": [],
            "supporting_event_ids": [],
            "detection_methods": [],
            "confidence_and_limitations": {
                "confidence": "none",
                "rationale": "Zero matching records existed in the queried window.",
                "limitations": DETECTION_LIMITATIONS,
            },
            "recommended_defensive_actions": [
                "Verify log ingestion pipelines and confirm the requested UTC time range overlaps available records."
            ],
        }

    sorted_events = sorted(events, key=lambda e: (e["timestamp"], e["id"]))
    brute_force = detect_brute_force(sorted_events, time_window_minutes=15, failure_threshold=5)
    correlations = correlate_events(sorted_events, time_window_minutes=15, correlation_type="all")
    suspicious = analyze_suspicious_activity(sorted_events, detection_threshold=5)

    affected_accounts = sorted({e["username"] for e in sorted_events if e["username"]})
    affected_ips = sorted({e["source_ip"] for e in sorted_events if e["source_ip"]})
    supporting_ids = [int(e["id"]) for e in sorted_events]

    severity_counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for e in sorted_events:
        severity_counts[e["severity"]] = severity_counts.get(e["severity"], 0) + 1

    timeline = [
        {
            "event_id": int(e["id"]),
            "timestamp": e["timestamp"],
            "severity": e["severity"],
            "event_type": e["event_type"],
            "source_ip": e["source_ip"],
            "username": e["username"],
            "status": e["status"],
            "log_source": e["log_source"],
            "message": e["message"],
        }
        for e in sorted_events
    ]

    indicators: list[dict[str, Any]] = []
    for bf in brute_force["findings"]:
        indicators.append(
            {
                "type": "potential_brute_force",
                "source_ip": bf["source_ip"],
                "username": bf["username"],
                "summary": (
                    f"{bf['failure_count']} failed login attempts"
                    + (" followed by successful login" if bf["followed_by_success"] else "")
                ),
                "supporting_event_ids": bf["supporting_event_ids"] + bf["subsequent_success_event_ids"],
            }
        )
    for corr in correlations["correlations"]:
        indicators.append(
            {
                "type": f"correlation:{corr['correlation_type']}",
                "summary": corr["description"],
                "severity": corr["severity"],
                "supporting_event_ids": corr["supporting_event_ids"],
            }
        )
    for find in suspicious["findings"]:
        if find["rule"] in ("unexpected_administrative_activity", "unusual_access_patterns"):
            indicators.append(
                {
                    "type": f"rule:{find['rule']}",
                    "summary": find["description"],
                    "severity": find["risk_level"],
                    "supporting_event_ids": find["supporting_event_ids"],
                }
            )

    if severity_counts["CRITICAL"] > 0 or any(f["followed_by_success"] for f in brute_force["findings"]):
        confidence = "medium-high (requires analyst confirmation)"
        overall_priority = "CRITICAL"
    elif severity_counts["HIGH"] > 0 or brute_force["potential_brute_force_count"] > 0:
        confidence = "medium (rule-based indicators observed)"
        overall_priority = "HIGH"
    else:
        confidence = "low (isolated or routine activity)"
        overall_priority = "LOW" if severity_counts["MEDIUM"] == 0 else "MEDIUM"

    exec_summary = (
        f"Incident Report {report_id} covers {len(sorted_events)} actual database event(s) between "
        f"{start_time} and {end_time}"
        + (f" (severity filter: {severity})" if severity else "")
        + f". Overall observed priority: {overall_priority}. "
        f"Severity breakdown: LOW={severity_counts['LOW']}, MEDIUM={severity_counts['MEDIUM']}, "
        f"HIGH={severity_counts['HIGH']}, CRITICAL={severity_counts['CRITICAL']}. "
        f"Detected {brute_force['potential_brute_force_count']} potential brute-force pattern(s), "
        f"{correlations['total_correlations_found']} cross-event correlation(s), and "
        f"{suspicious['findings_count']} rule-based suspicious indicator(s) affecting "
        f"{len(affected_accounts)} account(s) and {len(affected_ips)} IP address(es)."
    )

    recommendations = _build_recommendations(sorted_events, brute_force, correlations, suspicious)

    return {
        "incident_id": report_id,
        "generated_at_utc": generated_at,
        "overall_priority": overall_priority,
        "time_window": {"start_time": start_time, "end_time": end_time},
        "severity_filter": severity,
        "severity_breakdown": severity_counts,
        "executive_summary": exec_summary,
        "incident_timeline": timeline,
        "observed_indicators": indicators,
        "affected_accounts": affected_accounts,
        "affected_ip_addresses": affected_ips,
        "supporting_event_ids": supporting_ids,
        "detection_methods": [
            "Sliding-window brute-force grouping by (source_ip, username)",
            "Cross-event correlation (failure_then_success, multi_account_same_ip, multi_ip_same_account, temporal_cluster)",
            "Rule-based suspicious activity analysis (5 transparent heuristic rules)",
            "Pandas-based severity and event distribution aggregation",
        ],
        "confidence_and_limitations": {
            "confidence": confidence,
            "rationale": (
                "Confidence reflects the strength and corroboration of local log indicators. "
                "LogSleuth MCP distinguishes observed patterns from confirmed security incidents."
            ),
            "limitations": DETECTION_LIMITATIONS,
        },
        "recommended_defensive_actions": recommendations,
    }
