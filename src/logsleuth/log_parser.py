"""Log parsing and normalization utilities for LogSleuth MCP.

Supports JSON arrays/envelopes, JSON Lines (JSONL), CSV, and simple key=value
or syslog-style authentication log lines using Python's standard library.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import re
from pathlib import Path
from typing import Any

from logsleuth.models import SecurityEventInput, normalize_timestamp, sanitize_message

logger = logging.getLogger("logsleuth.log_parser")

_KV_PATTERN = re.compile(r"(\w+)=(\"[^\"]*\"|\S+)")
_SSH_FAIL_PATTERN = re.compile(
    r"Failed\s+\S+\s+for\s+(?:invalid\s+user\s+)?(?P<user>[A-Za-z0-9._\-]+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)",
    re.IGNORECASE,
)
_SSH_OK_PATTERN = re.compile(
    r"Accepted\s+\S+\s+for\s+(?P<user>[A-Za-z0-9._\-]+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)",
    re.IGNORECASE,
)
_ISO_PREFIX_PATTERN = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+(?P<rest>.+)$"
)


def parse_event_dict(raw: dict[str, Any], default_source: str = "unknown") -> dict[str, Any]:
    """Validate and normalize a single raw event dictionary."""
    if not isinstance(raw, dict):
        raise ValueError("Each log entry must be a JSON object/dictionary.")
    payload = {
        "timestamp": raw.get("timestamp") or raw.get("time") or raw.get("ts"),
        "event_type": raw.get("event_type") or raw.get("type") or "generic_event",
        "source_ip": raw.get("source_ip") or raw.get("ip") or raw.get("src_ip"),
        "username": raw.get("username") or raw.get("user") or "unknown",
        "severity": raw.get("severity") or "LOW",
        "status": raw.get("status") or "info",
        "message": raw.get("message") or raw.get("msg") or "",
        "log_source": raw.get("log_source") or raw.get("source") or default_source,
    }
    validated = SecurityEventInput.model_validate(payload)
    return validated.model_dump()


def parse_text_log_line(line: str, default_source: str = "syslog") -> dict[str, Any]:
    """Parse a single key=value or SSH syslog-like line into a normalized event dict."""
    stripped = line.strip()
    if not stripped:
        raise ValueError("Log line is empty.")

    ts_match = _ISO_PREFIX_PATTERN.match(stripped)
    timestamp: str | None = None
    body = stripped
    if ts_match:
        timestamp = normalize_timestamp(ts_match.group("ts").replace(" ", "T"))
        body = ts_match.group("rest")

    # Try SSH-style authentication lines first
    fail_match = _SSH_FAIL_PATTERN.search(body)
    if fail_match:
        if not timestamp:
            raise ValueError("Log line is missing a leading ISO 8601 timestamp.")
        return SecurityEventInput(
            timestamp=timestamp,
            event_type="login_failure",
            source_ip=fail_match.group("ip"),
            username=fail_match.group("user"),
            severity="MEDIUM",
            status="failure",
            message=sanitize_message(body),
            log_source=default_source,
        ).model_dump()

    ok_match = _SSH_OK_PATTERN.search(body)
    if ok_match:
        if not timestamp:
            raise ValueError("Log line is missing a leading ISO 8601 timestamp.")
        return SecurityEventInput(
            timestamp=timestamp,
            event_type="login_success",
            source_ip=ok_match.group("ip"),
            username=ok_match.group("user"),
            severity="LOW",
            status="success",
            message=sanitize_message(body),
            log_source=default_source,
        ).model_dump()

    # Fall back to structured key=value parsing
    kv_pairs: dict[str, str] = {}
    for key, val in _KV_PATTERN.findall(body):
        kv_pairs[key.lower()] = val.strip('"')

    if not kv_pairs:
        raise ValueError(f"Unable to parse log line: '{stripped[:120]}'.")

    if timestamp and "timestamp" not in kv_pairs:
        kv_pairs["timestamp"] = timestamp

    return parse_event_dict(kv_pairs, default_source=default_source)


def parse_json_payload(content: str, default_source: str = "json_import") -> list[dict[str, Any]]:
    """Parse JSON text containing either a list of events or an {'events': [...]} object."""
    try:
        data = json.loads(content)
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid JSON log content: {exc.msg} (line {exc.lineno}).") from exc

    if isinstance(data, dict):
        if "events" in data and isinstance(data["events"], list):
            items = data["events"]
        else:
            items = [data]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("JSON log content must be an object or an array of event objects.")

    parsed: list[dict[str, Any]] = []
    for idx, item in enumerate(items):
        try:
            parsed.append(parse_event_dict(item, default_source=default_source))
        except Exception as exc:
            raise ValueError(f"Invalid log record at index {idx}: {exc}") from exc
    return parsed


def parse_jsonl_payload(content: str, default_source: str = "jsonl_import") -> list[dict[str, Any]]:
    """Parse newline-delimited JSON objects (JSONL)."""
    events: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue
        try:
            obj = json.loads(stripped)
            events.append(parse_event_dict(obj, default_source=default_source))
        except Exception as exc:
            raise ValueError(f"Invalid JSONL record on line {line_no}: {exc}") from exc
    return events


def parse_csv_payload(content: str, default_source: str = "csv_import") -> list[dict[str, Any]]:
    """Parse CSV log text with a header row."""
    reader = csv.DictReader(io.StringIO(content))
    if not reader.fieldnames:
        raise ValueError("CSV log content is missing a header row.")
    events: list[dict[str, Any]] = []
    for row_no, row in enumerate(reader, start=2):
        try:
            events.append(parse_event_dict(row, default_source=default_source))
        except Exception as exc:
            raise ValueError(f"Invalid CSV record on line {row_no}: {exc}") from exc
    return events


def load_events_from_file(path: str | Path, default_source: str = "file_import") -> list[dict[str, Any]]:
    """Load and validate security events from a JSON, JSONL, CSV, or text log file."""
    file_path = Path(path)
    if not file_path.exists() or not file_path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    content = file_path.read_text(encoding="utf-8")
    suffix = file_path.suffix.lower()

    if suffix == ".json":
        return parse_json_payload(content, default_source=default_source)
    if suffix in (".jsonl", ".ndjson"):
        return parse_jsonl_payload(content, default_source=default_source)
    if suffix == ".csv":
        return parse_csv_payload(content, default_source=default_source)

    events: list[dict[str, Any]] = []
    for line_no, line in enumerate(content.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        try:
            events.append(parse_text_log_line(stripped, default_source=default_source))
        except Exception as exc:
            logger.warning("Skipping unparseable line %d in %s: %s", line_no, file_path.name, exc)
    return events
