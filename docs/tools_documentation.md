# LogSleuth MCP — Tools, Resources & Prompts Documentation

## MCP Tools (6)

### 1. `analyze_security_logs`
Analyzes security logs stored in SQLite with optional filtering.

- **Inputs:**
  - `log_source` (string, optional): e.g., `ssh_auth`, `web_portal`, `vpn_gateway`, `iam_audit`, `firewall`
  - `start_time` (ISO 8601 string, optional): e.g., `2026-12-22T00:00:00Z`
  - `end_time` (ISO 8601 string, optional): e.g., `2026-12-22T23:59:59Z`
  - `severity` (string, optional): `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`
  - `limit` (integer, optional): `1` to `1000` (default `1000`)
- **Output:** `total_records_analyzed`, `filters_applied`, `time_range`, `event_distribution`, `severity_distribution`, `log_source_distribution`, `authentication_failures`, `suspicious_patterns`, `analysis_summary`.

### 2. `detect_brute_force`
Groups failed login attempts by `(source_ip, username)` using a sliding time window.

- **Inputs:**
  - `time_window_minutes` (integer, default `15`): `1` to `1440`
  - `failure_threshold` (integer, default `5`): `2` to `1000`
  - `log_source` (string, optional)
- **Output:** `parameters`, `total_events_evaluated`, `potential_brute_force_count`, `findings` (with timestamps, `supporting_event_ids`, `followed_by_success`, `subsequent_success_event_ids`, classification, and analyst note), `distinction_notice`, `summary`.
- **Important:** Distinguishes *observed repeated-failure patterns* from *confirmed attacks*.

### 3. `investigate_suspicious_ip`
Investigates an IPv4/IPv6 address strictly using locally available SQLite logs (no external threat intelligence).

- **Inputs:**
  - `ip_address` (string, required): Valid IPv4 or IPv6 address
  - `time_window_hours` (integer, optional): `1` to `8760` (relative to latest stored event timestamp)
- **Output:** `total_events`, `successful_login_attempts`, `failed_login_attempts`, `affected_accounts`, `log_sources`, `severity_breakdown`, `event_timestamps`, `supporting_event_ids`, `suspicious_activity_indicators`, `investigation_conclusion`, `limitations`.

### 4. `correlate_security_events`
Identifies relationships between security events within a configurable time window.

- **Inputs:**
  - `time_window_minutes` (integer, default `15`): `1` to `1440`
  - `correlation_type` (string, default `all`): One of `all`, `failure_then_success`, `multi_account_same_ip`, `multi_ip_same_account`, `temporal_cluster`
  - `ip_address` (string, optional)
  - `username` (string, optional)
- **Output:** `parameters`, `total_events_evaluated`, `total_correlations_found`, `correlations_by_type`, `correlations` (with supporting event IDs & timestamps), `summary`.

### 5. `analyze_suspicious_activity`
Evaluates five transparent heuristic rules across available logs:
1. `repeated_failed_authentication`
2. `unusual_login_frequency`
3. `unusual_access_patterns` (off-hours high-severity/admin or blocked events)
4. `multiple_account_login_attempts` (single IP hitting many accounts)
5. `unexpected_administrative_activity` (high-severity or failed admin/privilege/config events)

- **Inputs:**
  - `log_source` (string, optional)
  - `detection_threshold` (integer, optional, default `5`): `2` to `1000`
- **Output:** `findings_count`, `findings_by_rule`, `rules_evaluated`, `findings` (each includes `false_positive_note`), `limitations_and_false_positives`, `summary`.

### 6. `generate_incident_report`
Builds a structured incident investigation report strictly from matching SQLite records.

- **Inputs:**
  - `start_time` (ISO 8601 string, required)
  - `end_time` (ISO 8601 string, required)
  - `incident_id` (string, optional)
  - `severity` (string, optional)
- **Output:** `incident_id`, `generated_at_utc`, `overall_priority`, `time_window`, `severity_breakdown`, `executive_summary`, `incident_timeline`, `observed_indicators`, `affected_accounts`, `affected_ip_addresses`, `supporting_event_ids`, `detection_methods`, `confidence_and_limitations`, `recommended_defensive_actions`.

---

## MCP Resources (2)

| URI | MIME Type | Description |
| --- | --- | --- |
| `security://logs/recent` | `application/json` | Returns up to 50 most recent events (newest first) plus total DB count |
| `security://statistics/summary` | `application/json` | Returns event totals, severity distribution, source breakdown, and authentication statistics |

---

## MCP Prompts (2)

| Prompt Name | Arguments | Purpose |
| --- | --- | --- |
| `investigate_security_incident` | `time_window`, `focus_ip`, `incident_id` | Guides a structured, evidence-based incident investigation |
| `analyze_authentication_activity` | `log_source`, `time_window_minutes`, `failure_threshold` | Guides focused review of authentication and credential-abuse indicators |
