"""Defensive security log analysis and rule-based detection engine.

Uses pandas for structured distribution and frequency analysis alongside
transparent, deterministic sliding-window detection rules.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

import pandas as pd

from logsleuth.models import (
    DEFAULT_BRUTE_FORCE_THRESHOLD,
    DEFAULT_TIME_WINDOW_MINUTES,
    parse_timestamp,
)

ADMIN_EVENT_TYPES = {
    "admin_action",
    "privilege_escalation",
    "config_change",
    "firewall_rule_update",
}

FAILURE_EVENT_TYPES = {"login_failure"}
SUCCESS_EVENT_TYPES = {"login_success", "service_login"}

DETECTION_LIMITATIONS = [
    "Rule-based thresholds identify observed patterns in available logs and do NOT prove malicious intent on their own.",
    "False positives can occur from misconfigured automation scripts, expired service credentials, NAT gateways sharing one IP across multiple users, or rapid legitimate SSH sessions.",
    "No external threat intelligence, IP reputation, GeoIP, or endpoint telemetry is consulted; analysis is strictly limited to locally stored records.",
    "Log completeness depends on ingestion coverage; unlogged channels or truncated retention windows may hide related activity.",
]


def _events_to_dataframe(events: list[dict[str, Any]]) -> pd.DataFrame:
    """Convert event dicts into a typed pandas DataFrame sorted by timestamp."""
    if not events:
        return pd.DataFrame(
            columns=[
                "id",
                "timestamp",
                "dt",
                "event_type",
                "source_ip",
                "username",
                "severity",
                "status",
                "message",
                "log_source",
            ]
        )
    df = pd.DataFrame(events)
    df["dt"] = pd.to_datetime(df["timestamp"], utc=True)
    df = df.sort_values(["dt", "id"], ascending=[True, True]).reset_index(drop=True)
    return df


def _is_auth_failure(event: dict[str, Any]) -> bool:
    return event.get("event_type") in FAILURE_EVENT_TYPES or (
        event.get("event_type") in ("login_success", "login_failure", "service_login")
        and event.get("status") == "failure"
    )


def _is_auth_success(event: dict[str, Any]) -> bool:
    return event.get("event_type") in SUCCESS_EVENT_TYPES and event.get("status") == "success"


def _sliding_window_clusters(
    events: list[dict[str, Any]],
    window_minutes: int,
    threshold: int,
) -> list[list[dict[str, Any]]]:
    """Return maximal non-overlapping clusters of events meeting threshold within window_minutes."""
    if len(events) < threshold:
        return []

    sorted_events = sorted(events, key=lambda e: (parse_timestamp(e["timestamp"]), e["id"]))
    window = timedelta(minutes=window_minutes)

    clusters: list[list[dict[str, Any]]] = []
    i = 0
    n = len(sorted_events)

    while i < n:
        start_dt = parse_timestamp(sorted_events[i]["timestamp"])
        j = i
        while j < n and (parse_timestamp(sorted_events[j]["timestamp"]) - start_dt) <= window:
            j += 1
        candidate = sorted_events[i:j]
        if len(candidate) >= threshold:
            # Extend cluster greedily while consecutive events stay within window from start
            # and record the dense window segment
            clusters.append(candidate)
            i = j
        else:
            i += 1

    return clusters


def analyze_logs(
    events: list[dict[str, Any]],
    *,
    filters_applied: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Produce statistical distributions and surface suspicious indicators for a slice of logs."""
    filters_applied = filters_applied or {}
    if not events:
        return {
            "total_records_analyzed": 0,
            "filters_applied": filters_applied,
            "time_range": {"earliest": None, "latest": None},
            "event_distribution": {},
            "severity_distribution": {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
            "log_source_distribution": {},
            "authentication_failures": {
                "total_failures": 0,
                "by_source_ip": {},
                "by_username": {},
                "sample_event_ids": [],
            },
            "suspicious_patterns": [],
            "analysis_summary": "No security events matched the specified criteria.",
        }

    df = _events_to_dataframe(events)
    event_dist = {str(k): int(v) for k, v in df["event_type"].value_counts().items()}
    sev_counts = df["severity"].value_counts().to_dict()
    severity_dist = {
        sev: int(sev_counts.get(sev, 0)) for sev in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
    }
    source_dist = {str(k): int(v) for k, v in df["log_source"].value_counts().items()}

    fail_df = df[(df["event_type"] == "login_failure") | (df["status"] == "failure")]
    auth_fail_df = df[df["event_type"].isin(FAILURE_EVENT_TYPES)]

    suspicious_patterns: list[dict[str, Any]] = []

    bf = detect_brute_force(
        events,
        time_window_minutes=DEFAULT_TIME_WINDOW_MINUTES,
        failure_threshold=DEFAULT_BRUTE_FORCE_THRESHOLD,
    )
    for finding in bf["findings"]:
        suspicious_patterns.append(
            {
                "pattern_type": "potential_brute_force",
                "confidence": "medium-high" if finding["followed_by_success"] else "medium",
                "description": (
                    f"{finding['failure_count']} failed logins from {finding['source_ip']} "
                    f"targeting '{finding['username']}' within {finding['time_window_minutes']} minutes"
                    + (" (followed by a successful login)." if finding["followed_by_success"] else ".")
                ),
                "supporting_event_ids": finding["supporting_event_ids"],
            }
        )

    high_crit_df = df[df["severity"].isin(["HIGH", "CRITICAL"])]
    if not high_crit_df.empty:
        suspicious_patterns.append(
            {
                "pattern_type": "high_or_critical_severity_events",
                "confidence": "observed",
                "description": (
                    f"Observed {int(severity_dist['HIGH'])} HIGH and {int(severity_dist['CRITICAL'])} "
                    "CRITICAL severity event(s) in the analyzed slice."
                ),
                "supporting_event_ids": [int(x) for x in high_crit_df["id"].tolist()[:25]],
            }
        )

    priv_df = df[df["event_type"] == "privilege_escalation"]
    if not priv_df.empty:
        suspicious_patterns.append(
            {
                "pattern_type": "privilege_escalation_activity",
                "confidence": "high" if len(priv_df) > 0 else "low",
                "description": (
                    f"Observed {len(priv_df)} privilege escalation event(s) involving "
                    f"account(s): {', '.join(sorted(priv_df['username'].unique().tolist()))}."
                ),
                "supporting_event_ids": [int(x) for x in priv_df["id"].tolist()],
            }
        )

    earliest = str(df["timestamp"].iloc[0])
    latest = str(df["timestamp"].iloc[-1])

    summary = (
        f"Analyzed {len(events)} security event(s) from {earliest} to {latest}. "
        f"Identified {len(auth_fail_df)} login failure(s), "
        f"{severity_dist['HIGH']} HIGH and {severity_dist['CRITICAL']} CRITICAL event(s), "
        f"and {len(suspicious_patterns)} notable pattern(s). "
        "Patterns represent observed log indicators requiring analyst review."
    )

    return {
        "total_records_analyzed": len(events),
        "filters_applied": filters_applied,
        "time_range": {"earliest": earliest, "latest": latest},
        "event_distribution": event_dist,
        "severity_distribution": severity_dist,
        "log_source_distribution": source_dist,
        "authentication_failures": {
            "total_failures": int(len(auth_fail_df)),
            "total_non_success_events": int(len(fail_df)),
            "by_source_ip": {str(k): int(v) for k, v in auth_fail_df["source_ip"].value_counts().items()},
            "by_username": {str(k): int(v) for k, v in auth_fail_df["username"].value_counts().items()},
            "sample_event_ids": [int(x) for x in auth_fail_df["id"].tolist()[:25]],
        },
        "suspicious_patterns": suspicious_patterns,
        "analysis_summary": summary,
    }


def detect_brute_force(
    events: list[dict[str, Any]],
    *,
    time_window_minutes: int = DEFAULT_TIME_WINDOW_MINUTES,
    failure_threshold: int = DEFAULT_BRUTE_FORCE_THRESHOLD,
    log_source: str | None = None,
) -> dict[str, Any]:
    """Detect repeated failed login attempts grouped by (source_ip, username)."""
    failures_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    successes_by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)

    for event in events:
        if log_source and event.get("log_source") != log_source.lower():
            continue
        pair = (event["source_ip"], event["username"])
        if _is_auth_failure(event):
            failures_by_pair[pair].append(event)
        elif _is_auth_success(event):
            successes_by_pair[pair].append(event)

    findings: list[dict[str, Any]] = []
    window_delta = timedelta(minutes=time_window_minutes)

    for (source_ip, username), pair_failures in sorted(failures_by_pair.items()):
        clusters = _sliding_window_clusters(pair_failures, time_window_minutes, failure_threshold)
        for cluster in clusters:
            first_ts = cluster[0]["timestamp"]
            last_ts = cluster[-1]["timestamp"]
            last_dt = parse_timestamp(last_ts)

            # Check whether a successful login followed within the same window after failures
            following_success_ids: list[int] = []
            for succ in successes_by_pair.get((source_ip, username), []):
                succ_dt = parse_timestamp(succ["timestamp"])
                if parse_timestamp(first_ts) <= succ_dt <= (last_dt + window_delta):
                    if succ_dt >= last_dt:
                        following_success_ids.append(int(succ["id"]))

            followed_by_success = len(following_success_ids) > 0
            assessment = (
                "potential_brute_force_with_subsequent_success"
                if followed_by_success
                else "observed_repeated_failure_pattern"
            )
            findings.append(
                {
                    "source_ip": source_ip,
                    "username": username,
                    "failure_count": len(cluster),
                    "failure_threshold": failure_threshold,
                    "time_window_minutes": time_window_minutes,
                    "first_failure_timestamp": first_ts,
                    "last_failure_timestamp": last_ts,
                    "failure_timestamps": [e["timestamp"] for e in cluster],
                    "supporting_event_ids": [int(e["id"]) for e in cluster],
                    "followed_by_success": followed_by_success,
                    "subsequent_success_event_ids": following_success_ids,
                    "log_sources": sorted({e["log_source"] for e in cluster}),
                    "classification": assessment,
                    "note": (
                        "This is an observed pattern meeting the configured threshold, NOT a confirmed attack. "
                        "Validate against authorized automation, user lockouts, and host logs."
                        + (
                            " Priority elevated because a successful authentication followed the failure burst."
                            if followed_by_success
                            else ""
                        )
                    ),
                }
            )

    return {
        "parameters": {
            "time_window_minutes": time_window_minutes,
            "failure_threshold": failure_threshold,
            "log_source": log_source,
        },
        "total_events_evaluated": len(events),
        "potential_brute_force_count": len(findings),
        "findings": findings,
        "distinction_notice": (
            "Findings distinguish observed repeated-failure patterns from confirmed attacks. "
            "Human analyst verification is required before declaring an incident confirmed."
        ),
        "summary": (
            f"Evaluated {len(events)} event(s) with threshold={failure_threshold} in {time_window_minutes} min. "
            f"Detected {len(findings)} potential brute-force pattern(s)."
            if findings
            else f"Evaluated {len(events)} event(s) with threshold={failure_threshold} in {time_window_minutes} min. "
            "No repeated failure patterns met the brute-force threshold."
        ),
    }


def investigate_ip(
    events: list[dict[str, Any]],
    ip_address: str,
    *,
    time_window_hours: int | None = None,
) -> dict[str, Any]:
    """Summarize all locally observed activity for a specific IP address."""
    if not events:
        return {
            "ip_address": ip_address,
            "time_window_hours": time_window_hours,
            "total_events": 0,
            "successful_login_attempts": 0,
            "failed_login_attempts": 0,
            "affected_accounts": [],
            "log_sources": [],
            "event_timestamps": [],
            "supporting_event_ids": [],
            "severity_breakdown": {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0},
            "suspicious_activity_indicators": [],
            "investigation_conclusion": (
                f"No locally stored security events matched IP address {ip_address}."
            ),
            "limitations": [
                "Investigation uses only local SQLite security logs; no external threat intelligence or reputation lookup was performed."
            ],
        }

    df = _events_to_dataframe(events)
    auth_ok = [e for e in events if _is_auth_success(e)]
    auth_fail = [e for e in events if _is_auth_failure(e)]
    affected_accounts = sorted({e["username"] for e in events})
    log_sources = sorted({e["log_source"] for e in events})
    sev_counts = df["severity"].value_counts().to_dict()
    sev_breakdown = {s: int(sev_counts.get(s, 0)) for s in ("LOW", "MEDIUM", "HIGH", "CRITICAL")}

    indicators: list[dict[str, Any]] = []

    if len(auth_fail) >= DEFAULT_BRUTE_FORCE_THRESHOLD:
        indicators.append(
            {
                "indicator": "high_failed_login_volume",
                "details": f"{len(auth_fail)} failed authentication attempt(s) observed from {ip_address}.",
                "supporting_event_ids": [int(e["id"]) for e in auth_fail],
            }
        )

    if len(affected_accounts) >= 3:
        indicators.append(
            {
                "indicator": "multiple_accounts_targeted",
                "details": f"IP interacted with {len(affected_accounts)} distinct accounts: {', '.join(affected_accounts)}.",
                "supporting_event_ids": [int(e["id"]) for e in events],
            }
        )

    # Check failure followed by success for same user
    fail_times_by_user: dict[str, list[Any]] = defaultdict(list)
    for f in auth_fail:
        fail_times_by_user[f["username"]].append(parse_timestamp(f["timestamp"]))
    for s in auth_ok:
        s_dt = parse_timestamp(s["timestamp"])
        prior = [t for t in fail_times_by_user.get(s["username"], []) if timedelta(0) <= (s_dt - t) <= timedelta(minutes=30)]
        if len(prior) >= 3:
            indicators.append(
                {
                    "indicator": "failures_followed_by_success",
                    "details": (
                        f"Account '{s['username']}' had {len(prior)} failed attempt(s) followed by "
                        f"a successful login at {s['timestamp']}."
                    ),
                    "supporting_event_ids": [int(s["id"])],
                }
            )

    admin_events = [e for e in events if e["event_type"] in ADMIN_EVENT_TYPES]
    if admin_events:
        indicators.append(
            {
                "indicator": "administrative_or_privilege_activity",
                "details": f"{len(admin_events)} administrative, config, or privilege event(s) observed from {ip_address}.",
                "supporting_event_ids": [int(e["id"]) for e in admin_events],
            }
        )

    high_crit = [e for e in events if e["severity"] in ("HIGH", "CRITICAL")]
    if high_crit:
        indicators.append(
            {
                "indicator": "high_severity_events",
                "details": f"{len(high_crit)} HIGH/CRITICAL severity event(s) recorded.",
                "supporting_event_ids": [int(e["id"]) for e in high_crit],
            }
        )

    blocked = [e for e in events if e["status"] == "blocked"]
    if blocked:
        indicators.append(
            {
                "indicator": "blocked_actions_or_firewall_denies",
                "details": f"{len(blocked)} event(s) were blocked by security controls.",
                "supporting_event_ids": [int(e["id"]) for e in blocked],
            }
        )

    # Risk assessment conclusion based purely on local indicators
    if any(i["indicator"] in ("failures_followed_by_success", "administrative_or_privilege_activity") for i in indicators) and len(auth_fail) >= 3:
        conclusion = (
            f"HIGH CONCERN (local evidence only): IP {ip_address} exhibited repeated authentication failures "
            "combined with subsequent successful login and/or privileged activity. Treat as a priority investigation candidate."
        )
    elif len(indicators) >= 2:
        conclusion = (
            f"MODERATE CONCERN (local evidence only): IP {ip_address} triggered {len(indicators)} suspicious "
            "activity indicator(s). Correlate with network ownership and authorized scanning/automation schedules."
        )
    elif indicators:
        conclusion = (
            f"LOW-MODERATE CONCERN (local evidence only): IP {ip_address} triggered {len(indicators)} indicator(s); "
            "verify context before taking blocking action."
        )
    else:
        conclusion = (
            f"NO STRONG SUSPICIOUS INDICATORS (local evidence only): Activity from {ip_address} appears "
            "consistent with normal or isolated operational events within the local dataset."
        )

    return {
        "ip_address": ip_address,
        "time_window_hours": time_window_hours,
        "total_events": len(events),
        "successful_login_attempts": len(auth_ok),
        "failed_login_attempts": len(auth_fail),
        "affected_accounts": affected_accounts,
        "log_sources": log_sources,
        "event_type_breakdown": {str(k): int(v) for k, v in df["event_type"].value_counts().items()},
        "severity_breakdown": sev_breakdown,
        "time_range": {
            "earliest": str(df["timestamp"].iloc[0]),
            "latest": str(df["timestamp"].iloc[-1]),
        },
        "event_timestamps": [e["timestamp"] for e in events],
        "supporting_event_ids": [int(e["id"]) for e in events],
        "suspicious_activity_indicators": indicators,
        "investigation_conclusion": conclusion,
        "limitations": [
            "Analysis is strictly bounded to local SQLite security logs.",
            "No external threat intelligence, WHOIS, GeoIP, or reputation database was queried.",
            "Shared NAT or proxy IPs can aggregate activity from multiple distinct users.",
        ],
    }


def analyze_suspicious_activity(
    events: list[dict[str, Any]],
    *,
    log_source: str | None = None,
    detection_threshold: int = DEFAULT_BRUTE_FORCE_THRESHOLD,
) -> dict[str, Any]:
    """Run transparent rule-based suspicious behavior checks across available logs."""
    filtered = [e for e in events if not log_source or e.get("log_source") == log_source.lower()]
    if not filtered:
        return {
            "log_source": log_source,
            "detection_threshold": detection_threshold,
            "total_events_analyzed": 0,
            "findings_count": 0,
            "rules_evaluated": [
                "repeated_failed_authentication",
                "unusual_login_frequency",
                "unusual_access_patterns",
                "multiple_account_login_attempts",
                "unexpected_administrative_activity",
            ],
            "findings": [],
            "limitations_and_false_positives": DETECTION_LIMITATIONS,
            "summary": "No events available to evaluate suspicious activity rules.",
        }

    df = _events_to_dataframe(filtered)
    findings: list[dict[str, Any]] = []

    # Rule 1: Repeated failed authentication (same IP + user)
    bf = detect_brute_force(
        filtered,
        time_window_minutes=DEFAULT_TIME_WINDOW_MINUTES,
        failure_threshold=detection_threshold,
    )
    for item in bf["findings"]:
        findings.append(
            {
                "rule": "repeated_failed_authentication",
                "risk_level": "CRITICAL" if item["followed_by_success"] else "HIGH",
                "entity": {"source_ip": item["source_ip"], "username": item["username"]},
                "description": (
                    f"{item['failure_count']} failed logins for '{item['username']}' from "
                    f"{item['source_ip']} within {item['time_window_minutes']} min"
                    + (" followed by success." if item["followed_by_success"] else ".")
                ),
                "supporting_event_ids": item["supporting_event_ids"] + item["subsequent_success_event_ids"],
                "timestamps": [item["first_failure_timestamp"], item["last_failure_timestamp"]],
                "false_positive_note": "Can be triggered by misconfigured CI/CD bots, scripts with stale passwords, or repeated user typos.",
            }
        )

    # Rule 2: Unusual login frequency (per user or IP within 15 minutes)
    auth_events = [e for e in filtered if _is_auth_success(e) or _is_auth_failure(e)]
    auth_by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in auth_events:
        auth_by_user[e["username"]].append(e)
    for username, u_events in sorted(auth_by_user.items()):
        clusters = _sliding_window_clusters(u_events, 15, detection_threshold + 1)
        for cluster in clusters:
            findings.append(
                {
                    "rule": "unusual_login_frequency",
                    "risk_level": "MEDIUM",
                    "entity": {"username": username},
                    "description": (
                        f"Account '{username}' recorded {len(cluster)} authentication events within 15 minutes "
                        f"(threshold: {detection_threshold + 1})."
                    ),
                    "supporting_event_ids": [int(e["id"]) for e in cluster],
                    "timestamps": [cluster[0]["timestamp"], cluster[-1]["timestamp"]],
                    "false_positive_note": "Legitimate developers, SSO token refreshes, or multi-host SSH workflows can generate rapid logins.",
                }
            )

    # Rule 3: Unusual access patterns (off-hours 00:00-05:59 UTC high-severity/failure/priv activity OR blocked actions)
    for event in filtered:
        dt = parse_timestamp(event["timestamp"])
        if event["status"] == "blocked" or (
            0 <= dt.hour < 6 and (event["severity"] in ("HIGH", "CRITICAL") or event["event_type"] in ADMIN_EVENT_TYPES)
        ):
            findings.append(
                {
                    "rule": "unusual_access_patterns",
                    "risk_level": event["severity"],
                    "entity": {"source_ip": event["source_ip"], "username": event["username"]},
                    "description": (
                        f"Off-hours or blocked event ({event['event_type']}, status={event['status']}) "
                        f"at {event['timestamp']}: {event['message']}"
                    ),
                    "supporting_event_ids": [int(event["id"])],
                    "timestamps": [event["timestamp"]],
                    "false_positive_note": "Global teams, on-call maintenance, or automated internet background noise can trigger off-hours/blocked alerts.",
                }
            )

    # Rule 4: Multiple-account login attempts from a single IP (password spraying)
    ip_auth: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for e in auth_events:
        ip_auth[e["source_ip"]].append(e)
    spray_min_accounts = max(3, min(detection_threshold, 5))
    for ip, i_events in sorted(ip_auth.items()):
        distinct_users = sorted({e["username"] for e in i_events})
        if len(distinct_users) >= spray_min_accounts:
            findings.append(
                {
                    "rule": "multiple_account_login_attempts",
                    "risk_level": "HIGH",
                    "entity": {"source_ip": ip, "usernames": distinct_users},
                    "description": (
                        f"Source IP {ip} attempted authentication against {len(distinct_users)} distinct accounts "
                        f"({', '.join(distinct_users)})."
                    ),
                    "supporting_event_ids": [int(e["id"]) for e in i_events],
                    "timestamps": [i_events[0]["timestamp"], i_events[-1]["timestamp"]],
                    "false_positive_note": "Corporate NAT gateways, VPN exit nodes, or shared lab workstations often aggregate multiple legitimate users behind one IP.",
                }
            )

    # Rule 5: Unexpected administrative activity (HIGH/CRITICAL or failure status)
    admin_suspicious = [
        e
        for e in filtered
        if e["event_type"] in ADMIN_EVENT_TYPES
        and (e["severity"] in ("HIGH", "CRITICAL") or e["status"] == "failure")
    ]
    for event in admin_suspicious:
        findings.append(
            {
                "rule": "unexpected_administrative_activity",
                "risk_level": event["severity"],
                "entity": {"source_ip": event["source_ip"], "username": event["username"]},
                "description": (
                    f"Sensitive administrative event '{event['event_type']}' (status={event['status']}) "
                    f"by '{event['username']}' from {event['source_ip']}: {event['message']}"
                ),
                "supporting_event_ids": [int(event["id"])],
                "timestamps": [event["timestamp"]],
                "false_positive_note": "Approved emergency changes or undocumented incident-response tasks may resemble unexpected admin actions.",
            }
        )

    rule_counts: dict[str, int] = defaultdict(int)
    for f in findings:
        rule_counts[f["rule"]] += 1

    return {
        "log_source": log_source,
        "detection_threshold": detection_threshold,
        "total_events_analyzed": len(df),
        "findings_count": len(findings),
        "findings_by_rule": dict(rule_counts),
        "rules_evaluated": [
            "repeated_failed_authentication",
            "unusual_login_frequency",
            "unusual_access_patterns",
            "multiple_account_login_attempts",
            "unexpected_administrative_activity",
        ],
        "findings": findings,
        "limitations_and_false_positives": DETECTION_LIMITATIONS,
        "summary": (
            f"Evaluated 5 transparent detection rules across {len(df)} event(s) (threshold={detection_threshold}). "
            f"Generated {len(findings)} alert indicator(s). Review false-positive notes before escalating."
        ),
    }
