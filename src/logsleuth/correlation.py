"""Event correlation engine for LogSleuth MCP.

Identifies cross-event relationships across authentication, IAM, and firewall logs
within configurable time windows.
"""

from __future__ import annotations

from collections import defaultdict
from datetime import timedelta
from typing import Any

from logsleuth.models import parse_timestamp

SUPPORTED_CORRELATION_TYPES = (
    "all",
    "failure_then_success",
    "multi_account_same_ip",
    "multi_ip_same_account",
    "temporal_cluster",
)

_AUTH_FAIL_TYPES = {"login_failure"}
_AUTH_OK_TYPES = {"login_success", "service_login"}


def _correlate_failure_then_success(
    events: list[dict[str, Any]],
    window: timedelta,
) -> list[dict[str, Any]]:
    """Find repeated authentication failures followed by a successful login for the same IP & account."""
    by_pair: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["event_type"] in _AUTH_FAIL_TYPES or event["event_type"] in _AUTH_OK_TYPES:
            by_pair[(event["source_ip"], event["username"])].append(event)

    correlations: list[dict[str, Any]] = []
    for (ip, user), pair_events in sorted(by_pair.items()):
        pair_events.sort(key=lambda e: (parse_timestamp(e["timestamp"]), e["id"]))
        recent_failures: list[dict[str, Any]] = []

        for event in pair_events:
            ev_dt = parse_timestamp(event["timestamp"])
            if event["event_type"] in _AUTH_FAIL_TYPES or event["status"] == "failure":
                recent_failures.append(event)
            elif event["event_type"] in _AUTH_OK_TYPES and event["status"] == "success":
                in_window = [
                    f for f in recent_failures if timedelta(0) <= (ev_dt - parse_timestamp(f["timestamp"])) <= window
                ]
                if len(in_window) >= 2:
                    all_related = in_window + [event]
                    correlations.append(
                        {
                            "correlation_type": "failure_then_success",
                            "source_ip": ip,
                            "username": user,
                            "failure_count": len(in_window),
                            "first_timestamp": all_related[0]["timestamp"],
                            "last_timestamp": all_related[-1]["timestamp"],
                            "supporting_event_ids": [int(e["id"]) for e in all_related],
                            "timestamps": [e["timestamp"] for e in all_related],
                            "severity": "CRITICAL" if len(in_window) >= 5 else "HIGH",
                            "description": (
                                f"{len(in_window)} failed login(s) for '{user}' from {ip} were followed "
                                f"by a successful login at {event['timestamp']}."
                            ),
                        }
                    )
                recent_failures = []
    return correlations


def _correlate_multi_account_same_ip(
    events: list[dict[str, Any]],
    window: timedelta,
) -> list[dict[str, Any]]:
    """Find a single IP interacting with multiple distinct accounts within the time window."""
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["username"] and event["username"] != "unknown":
            by_ip[event["source_ip"]].append(event)

    correlations: list[dict[str, Any]] = []
    for ip, ip_events in sorted(by_ip.items()):
        ip_events.sort(key=lambda e: (parse_timestamp(e["timestamp"]), e["id"]))
        i = 0
        n = len(ip_events)
        while i < n:
            start_dt = parse_timestamp(ip_events[i]["timestamp"])
            j = i
            while j < n and (parse_timestamp(ip_events[j]["timestamp"]) - start_dt) <= window:
                j += 1
            slice_events = ip_events[i:j]
            accounts = sorted({e["username"] for e in slice_events})
            if len(accounts) >= 3:
                correlations.append(
                    {
                        "correlation_type": "multi_account_same_ip",
                        "source_ip": ip,
                        "affected_accounts": accounts,
                        "account_count": len(accounts),
                        "first_timestamp": slice_events[0]["timestamp"],
                        "last_timestamp": slice_events[-1]["timestamp"],
                        "supporting_event_ids": [int(e["id"]) for e in slice_events],
                        "timestamps": [e["timestamp"] for e in slice_events],
                        "severity": "HIGH" if len(accounts) >= 5 else "MEDIUM",
                        "description": (
                            f"IP {ip} targeted/accessed {len(accounts)} distinct accounts "
                            f"({', '.join(accounts)}) within the correlation window."
                        ),
                    }
                )
                i = j
            else:
                i += 1
    return correlations


def _correlate_multi_ip_same_account(
    events: list[dict[str, Any]],
    window: timedelta,
) -> list[dict[str, Any]]:
    """Find multiple distinct source IPs targeting the same account within the time window."""
    by_user: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        if event["username"] and event["username"] != "unknown":
            by_user[event["username"]].append(event)

    correlations: list[dict[str, Any]] = []
    for user, user_events in sorted(by_user.items()):
        user_events.sort(key=lambda e: (parse_timestamp(e["timestamp"]), e["id"]))
        i = 0
        n = len(user_events)
        while i < n:
            start_dt = parse_timestamp(user_events[i]["timestamp"])
            j = i
            while j < n and (parse_timestamp(user_events[j]["timestamp"]) - start_dt) <= window:
                j += 1
            slice_events = user_events[i:j]
            ips = sorted({e["source_ip"] for e in slice_events})
            if len(ips) >= 2:
                # Raise priority if multiple failures or >=3 distinct IPs
                has_failures = any(e["event_type"] in _AUTH_FAIL_TYPES or e["status"] == "failure" for e in slice_events)
                if len(ips) >= 3 or has_failures:
                    correlations.append(
                        {
                            "correlation_type": "multi_ip_same_account",
                            "username": user,
                            "source_ips": ips,
                            "ip_count": len(ips),
                            "first_timestamp": slice_events[0]["timestamp"],
                            "last_timestamp": slice_events[-1]["timestamp"],
                            "supporting_event_ids": [int(e["id"]) for e in slice_events],
                            "timestamps": [e["timestamp"] for e in slice_events],
                            "severity": "HIGH" if len(ips) >= 3 and has_failures else "MEDIUM",
                            "description": (
                                f"Account '{user}' was targeted/accessed from {len(ips)} distinct IP addresses "
                                f"({', '.join(ips)}) within the correlation window."
                            ),
                        }
                    )
                    i = j
                    continue
            i += 1
    return correlations


def _correlate_temporal_clusters(
    events: list[dict[str, Any]],
    window: timedelta,
) -> list[dict[str, Any]]:
    """Find closely spaced bursts of related events sharing the same source_ip (3+ events)."""
    by_ip: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        by_ip[event["source_ip"]].append(event)

    correlations: list[dict[str, Any]] = []
    for ip, ip_events in sorted(by_ip.items()):
        ip_events.sort(key=lambda e: (parse_timestamp(e["timestamp"]), e["id"]))
        i = 0
        n = len(ip_events)
        while i < n:
            start_dt = parse_timestamp(ip_events[i]["timestamp"])
            j = i
            while j < n and (parse_timestamp(ip_events[j]["timestamp"]) - start_dt) <= window:
                j += 1
            slice_events = ip_events[i:j]
            event_types = sorted({e["event_type"] for e in slice_events})
            if len(slice_events) >= 3 and len(event_types) >= 2:
                correlations.append(
                    {
                        "correlation_type": "temporal_cluster",
                        "source_ip": ip,
                        "event_count": len(slice_events),
                        "event_types": event_types,
                        "log_sources": sorted({e["log_source"] for e in slice_events}),
                        "first_timestamp": slice_events[0]["timestamp"],
                        "last_timestamp": slice_events[-1]["timestamp"],
                        "supporting_event_ids": [int(e["id"]) for e in slice_events],
                        "timestamps": [e["timestamp"] for e in slice_events],
                        "severity": (
                            "CRITICAL"
                            if any(e["severity"] == "CRITICAL" for e in slice_events)
                            else "HIGH"
                            if any(e["severity"] == "HIGH" for e in slice_events)
                            else "MEDIUM"
                        ),
                        "description": (
                            f"Burst of {len(slice_events)} correlated events across types "
                            f"({', '.join(event_types)}) from {ip} within the time window."
                        ),
                    }
                )
                i = j
            else:
                i += 1
    return correlations


def correlate_events(
    events: list[dict[str, Any]],
    *,
    time_window_minutes: int = 15,
    correlation_type: str = "all",
    ip_address: str | None = None,
    username: str | None = None,
) -> dict[str, Any]:
    """Correlate security events across supported relationship types."""
    ctype = correlation_type.strip().lower()
    if ctype not in SUPPORTED_CORRELATION_TYPES:
        allowed = ", ".join(SUPPORTED_CORRELATION_TYPES)
        raise ValueError(f"Unsupported correlation_type '{correlation_type}'. Allowed values: {allowed}.")

    filtered = events
    if ip_address:
        filtered = [e for e in filtered if e["source_ip"] == ip_address]
    if username:
        filtered = [e for e in filtered if e["username"] == username]

    window = timedelta(minutes=time_window_minutes)
    results: list[dict[str, Any]] = []

    if ctype in ("all", "failure_then_success"):
        results.extend(_correlate_failure_then_success(filtered, window))
    if ctype in ("all", "multi_account_same_ip"):
        results.extend(_correlate_multi_account_same_ip(filtered, window))
    if ctype in ("all", "multi_ip_same_account"):
        results.extend(_correlate_multi_ip_same_account(filtered, window))
    if ctype in ("all", "temporal_cluster"):
        results.extend(_correlate_temporal_clusters(filtered, window))

    counts_by_type: dict[str, int] = defaultdict(int)
    for item in results:
        counts_by_type[item["correlation_type"]] += 1

    return {
        "parameters": {
            "time_window_minutes": time_window_minutes,
            "correlation_type": ctype,
            "ip_address": ip_address,
            "username": username,
        },
        "total_events_evaluated": len(filtered),
        "total_correlations_found": len(results),
        "correlations_by_type": dict(counts_by_type),
        "correlations": results,
        "summary": (
            f"Evaluated {len(filtered)} event(s) using correlation_type='{ctype}' "
            f"within a {time_window_minutes}-minute window. Found {len(results)} correlation(s)."
        ),
    }
