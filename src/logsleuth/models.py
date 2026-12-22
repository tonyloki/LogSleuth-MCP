"""Data models, configuration helpers, and input validation for LogSleuth MCP."""

from __future__ import annotations

import ipaddress
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator

# Load .env if present (never prints secrets)
_PROJECT_ROOT = Path(__file__).resolve().parents[2]
load_dotenv(_PROJECT_ROOT / ".env", override=False)

VALID_SEVERITIES = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
SeverityLevel = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CorrelationType = Literal[
    "all",
    "failure_then_success",
    "multi_account_same_ip",
    "multi_ip_same_account",
    "temporal_cluster",
]

DEFAULT_DB_PATH = _PROJECT_ROOT / "data" / "logsleuth.db"
DEFAULT_SAMPLE_DATA_PATH = _PROJECT_ROOT / "data" / "sample_logs.json"

MAX_QUERY_LIMIT = max(1, min(int(os.getenv("LOGSLEUTH_MAX_QUERY_LIMIT", "1000")), 10000))
DEFAULT_RECENT_RESOURCE_LIMIT = max(
    1, min(int(os.getenv("LOGSLEUTH_RECENT_RESOURCE_LIMIT", "50")), MAX_QUERY_LIMIT)
)
DEFAULT_BRUTE_FORCE_THRESHOLD = max(
    2, int(os.getenv("LOGSLEUTH_DEFAULT_BRUTE_FORCE_THRESHOLD", "5"))
)
DEFAULT_TIME_WINDOW_MINUTES = max(
    1, int(os.getenv("LOGSLEUTH_DEFAULT_TIME_WINDOW_MINUTES", "15"))
)

_IDENTIFIER_PATTERN = re.compile(r"^[A-Za-z0-9._\-:@/]+$")


def get_project_root() -> Path:
    """Return the root directory of the LogSleuth-MCP repository."""
    return _PROJECT_ROOT


def resolve_db_path(db_path: str | Path | None = None) -> Path:
    """Resolve the SQLite database path from argument, environment, or default."""
    if db_path is not None:
        p = Path(db_path)
    else:
        env_val = os.getenv("LOGSLEUTH_DB_PATH", "").strip()
        p = Path(env_val) if env_val else DEFAULT_DB_PATH
    if not p.is_absolute():
        p = _PROJECT_ROOT / p
    return p


def validate_ip_address(value: str) -> str:
    """Validate and normalize an IPv4 or IPv6 address string."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("IP address must be a non-empty string.")
    cleaned = value.strip()
    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid IP address: '{cleaned}'. Expected valid IPv4 or IPv6 address.") from exc
    return str(ip_obj)


def parse_timestamp(value: str) -> datetime:
    """Parse an ISO 8601 timestamp string into a timezone-aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Timestamp must be a non-empty ISO 8601 string.")
    cleaned = value.strip()
    if cleaned.endswith("Z") or cleaned.endswith("z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(
            f"Invalid timestamp: '{value.strip()}'. Expected ISO 8601 format (e.g., 2026-12-22T03:00:00Z)."
        ) from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt


def normalize_timestamp(value: str) -> str:
    """Normalize an ISO 8601 timestamp string to canonical UTC format (YYYY-MM-DDTHH:MM:SSZ)."""
    return parse_timestamp(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_time_range(
    start_time: str | None,
    end_time: str | None,
    *,
    require_both: bool = False,
) -> tuple[str | None, str | None]:
    """Validate optional/required start_time and end_time strings and check ordering."""
    if require_both and (not start_time or not end_time):
        raise ValueError("Both start_time and end_time are required.")
    norm_start = normalize_timestamp(start_time) if start_time is not None else None
    norm_end = normalize_timestamp(end_time) if end_time is not None else None
    if norm_start and norm_end:
        if parse_timestamp(norm_start) > parse_timestamp(norm_end):
            raise ValueError(
                f"Invalid time range: start_time ({norm_start}) must be earlier than or equal to end_time ({norm_end})."
            )
    return norm_start, norm_end


def validate_severity(value: str | None) -> str | None:
    """Validate and uppercase an optional severity level."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Severity must be a non-empty string if provided.")
    upper = value.strip().upper()
    if upper not in VALID_SEVERITIES:
        allowed = ", ".join(VALID_SEVERITIES)
        raise ValueError(f"Invalid severity '{value.strip()}'. Allowed values: {allowed}.")
    return upper


def validate_limit(value: int | None, default: int = 100) -> int:
    """Validate a query result limit against reasonable bounds."""
    if value is None:
        return min(default, MAX_QUERY_LIMIT)
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("Limit must be an integer.")
    if value < 1:
        raise ValueError("Limit must be at least 1.")
    if value > MAX_QUERY_LIMIT:
        raise ValueError(f"Limit {value} exceeds maximum allowed value of {MAX_QUERY_LIMIT}.")
    return value


def validate_identifier(value: str | None, field_name: str) -> str | None:
    """Validate a safe identifier string (log_source, username, incident_id)."""
    if value is None:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a non-empty string if provided.")
    cleaned = value.strip()
    if len(cleaned) > 128:
        raise ValueError(f"{field_name} exceeds maximum length of 128 characters.")
    if not _IDENTIFIER_PATTERN.match(cleaned):
        raise ValueError(
            f"Invalid {field_name} '{cleaned}'. Allowed characters: alphanumeric and . _ - : @ /"
        )
    return cleaned


def validate_positive_int(value: int, field_name: str, *, minimum: int = 1, maximum: int = 100000) -> int:
    """Validate a positive integer parameter within safe bounds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field_name} must be an integer.")
    if value < minimum or value > maximum:
        raise ValueError(f"{field_name} must be between {minimum} and {maximum}.")
    return value


def sanitize_message(message: str) -> str:
    """Redact potential sensitive tokens/passwords if accidentally passed into log messages."""
    redacted = re.sub(
        r"(?i)(password|passwd|pwd|api[_-]?key|token|secret)\s*([:=])\s*[^\s,;]+",
        r"\1\2[REDACTED]",
        message,
    )
    return redacted.strip()


class SecurityEventInput(BaseModel):
    """Validated input schema for inserting a security event into SQLite."""

    model_config = ConfigDict(extra="ignore")

    timestamp: str
    event_type: str = Field(..., min_length=1, max_length=64)
    source_ip: str
    username: str = Field(default="unknown", min_length=1, max_length=128)
    severity: str = Field(default="LOW")
    status: str = Field(default="info", min_length=1, max_length=32)
    message: str = Field(default="", max_length=2000)
    log_source: str = Field(..., min_length=1, max_length=64)

    @field_validator("timestamp")
    @classmethod
    def _check_timestamp(cls, v: str) -> str:
        return normalize_timestamp(v)

    @field_validator("source_ip")
    @classmethod
    def _check_ip(cls, v: str) -> str:
        return validate_ip_address(v)

    @field_validator("severity")
    @classmethod
    def _check_severity(cls, v: str) -> str:
        checked = validate_severity(v)
        assert checked is not None
        return checked

    @field_validator("event_type", "log_source", "status")
    @classmethod
    def _check_lower_ident(cls, v: str) -> str:
        cleaned = v.strip().lower()
        if not cleaned or not _IDENTIFIER_PATTERN.match(cleaned):
            raise ValueError(f"Invalid identifier value: '{v}'.")
        return cleaned

    @field_validator("username")
    @classmethod
    def _check_username(cls, v: str) -> str:
        checked = validate_identifier(v, "username")
        assert checked is not None
        return checked

    @field_validator("message")
    @classmethod
    def _check_message(cls, v: str) -> str:
        return sanitize_message(v)


class SecurityEvent(SecurityEventInput):
    """Persisted security event record with database primary key."""

    id: int

    def to_dict(self) -> dict[str, Any]:
        """Serialize the event record to a plain dictionary."""
        return self.model_dump()
