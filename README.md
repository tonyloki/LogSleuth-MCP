# LogSleuth MCP

**LogSleuth MCP** is a local, defensive cybersecurity log investigation assistant built on the **Model Context Protocol (MCP)**. It connects MCP-compatible AI hosts (such as MCP Inspector or desktop AI assistants) to real SQLite-backed security log analysis, brute-force detection, event correlation, and evidence-based incident reporting.

---

## 1. Project Introduction

Security analysts spend substantial time manually filtering authentication, VPN, firewall, and IAM logs to reconstruct suspicious activity. LogSleuth MCP exposes structured, validated, read-only defensive investigation primitives through MCP so an AI assistant can query real logs safely without ever receiving raw database credentials or executing arbitrary SQL.

## 2. Problem Statement

Ad-hoc prompting with pasted log snippets does not scale, invites hallucinated findings, and risks leaking sensitive data. Traditional REST wrappers require bespoke integration for every AI client and lack built-in discovery of tools, contextual resources, and investigation workflows.

## 3. Proposed Solution

LogSleuth MCP implements a modular Python MCP server over `stdio` transport backed by a local SQLite database (`data/logsleuth.db`). Every result—distributions, brute-force bursts, correlations, IP investigations, and incident reports—is computed dynamically from actual stored records with exact event IDs, UTC timestamps, transparent detection rules, and explicit false-positive caveats.

## 4. Why MCP Is Suitable

- **Standardized protocol:** One server works across MCP Inspector, Claude Desktop, and any MCP-compatible host.
- **Runtime capability discovery:** Clients discover all 6 tools, 2 resources, and 2 prompts via JSON-RPC.
- **Security boundary:** Strict input validation (IP, ISO 8601 timestamp, time range, severity, limits) and parameterized SQL keep analysis safe and local.
- **Evidence-first workflows:** Reusable MCP prompts guide AI clients to cite tool outputs rather than inventing threat intelligence.

## 5. Features

- **6 MCP Tools:** `analyze_security_logs`, `detect_brute_force`, `investigate_suspicious_ip`, `correlate_security_events`, `analyze_suspicious_activity`, `generate_incident_report`.
- **2 MCP Resources:** `security://logs/recent` and `security://statistics/summary`.
- **2 MCP Prompts:** `investigate_security_incident` and `analyze_authentication_activity`.
- **Multi-format log parser:** JSON arrays/envelopes, JSONL, CSV, SSH syslog-style lines, and key=value lines.
- **Local-only operation:** Zero external threat intelligence, GeoIP, or cloud API dependencies.
- **Simulated sample dataset:** 61 labeled `[SIMULATED]` events covering normal activity, typos, SSH brute-force followed by success and privilege escalation, password spraying, multi-IP targeting, and firewall blocks.
- **Security & hygiene:** Stderr-only logging for `stdio` safety, parameterized SQL, IP/timestamp/limit validation, and secret redaction in log messages.

## 6. Technology Stack

- **Python 3.13** (compatible with Python 3.12+/3.13+)
- **Official MCP Python SDK (`mcp[cli]`)** `2.4.0`
- **SQLite** (Python standard library `sqlite3`)
- **Pandas** `3.1.2` for distribution and frequency analysis
- **Pydantic** `2.14.4` for schema and input validation
- **python-dotenv** `1.2.4` for optional local configuration
- **pytest** `9.2.0` + **pytest-asyncio** `1.5.0`
- **MCP Inspector** (`@modelcontextprotocol/inspector` v2.13.0)
- **uv** `0.10.7` for dependency management
- **Git** for version control

## 7. Architecture Diagram

```mermaid
flowchart LR
    U[User / Security Analyst] --> H[MCP Host\nMCP Inspector / AI App]
    H --> C[MCP Client\nJSON-RPC 2.0]
    C <-->|stdio transport\nstdin / stdout| S[MCP Server\nsrc/logsleuth/server.py]
    S --> A[Analysis Modules\ndetection / correlation / report_generator / log_parser]
    A --> D[(SQLite Database\ndata/logsleuth.db)]
```

### Communication Sequence
1. Client launches `python -m logsleuth.server` as a subprocess over `stdio`.
2. Client sends `initialize`; server responds with protocol version (`2025-11-25`) and capabilities.
3. Client sends `notifications/initialized`.
4. Client discovers capabilities via `tools/list`, `resources/list`, and `prompts/list`.
5. Client invokes `tools/call` (or `resources/read` / `prompts/get`).
6. Server validates inputs, executes parameterized SQL queries, runs analysis modules, and returns structured JSON (or a safe `ToolError` on invalid input).

- **MCP Fundamentals (all 10 Q&As):** [docs/mcp_fundamentals.md](docs/mcp_fundamentals.md)
- **Architecture & Sequence Diagrams:** [docs/architecture.md](docs/architecture.md)
- **Implementation Notes & Verification Log:** [docs/implementation.md](docs/implementation.md)

## 8. Project Structure

```text
LogSleuth-MCP/
├── src/logsleuth/
│   ├── __init__.py
│   ├── server.py            # stdio MCP server entrypoint
│   ├── database.py          # Parameterized SQLite repository
│   ├── models.py            # Pydantic schemas, validators, redaction
│   ├── log_parser.py        # JSON, JSONL, CSV, syslog & KV parser
│   ├── detection.py         # Log analysis, brute-force, IP & rules engine
│   ├── correlation.py       # Cross-event correlation engine
│   ├── report_generator.py  # Evidence-based incident report builder
│   ├── tools.py             # 6 MCP tool registrations
│   ├── resources.py         # 2 MCP resource registrations
│   └── prompts.py           # 2 MCP prompt registrations
├── data/
│   └── sample_logs.json     # 61 clearly labeled [SIMULATED] events
├── tests/
│   ├── test_database.py
│   ├── test_log_parser.py
│   ├── test_detection.py
│   ├── test_correlation.py
│   ├── test_tools.py
│   ├── test_resources.py
│   └── test_stdio_e2e.py    # Full subprocess stdio lifecycle test
├── docs/
│   ├── architecture.md
│   ├── mcp_fundamentals.md
│   ├── tools_documentation.md
│   └── implementation.md
├── screenshots/             # Genuine MCP Inspector captures (9 PNGs)
├── scripts/
│   ├── initialize_db.py
│   └── seed_data.py
├── mcp_config.example.json
├── pyproject.toml
├── .env.example
├── .gitignore
└── README.md
```

## 9. Installation Instructions

```bash
git clone https://github.com/tonyloki/LogSleuth-MCP.git LogSleuth-MCP
cd LogSleuth-MCP
uv sync --dev
```

## 10. Environment Setup

Copy the example environment file (optional — sensible defaults work out of the box):

```bash
cp .env.example .env
```

All diagnostic logs go strictly to `stderr`. Never store real secrets or production credentials in `.env`.

## 11. Database Initialization & Seeding

```bash
uv run python scripts/initialize_db.py
uv run python scripts/seed_data.py --reset
```

The sample dataset (`data/sample_logs.json`) contains **61 simulated events** across 5 log sources (`ssh_auth`, `web_portal`, `vpn_gateway`, `iam_audit`, `firewall`), using RFC 5737 documentation IPs and RFC 1918 private addresses.

## 12. Running the MCP Server

```bash
uv run python -m logsleuth.server
```

Or via the installed console script:

```bash
uv run logsleuth-mcp
```

*(Because the server uses `stdio` transport, it waits quietly on `stdin` for JSON-RPC messages and emits no banner to `stdout`.)*

## 13. MCP Inspector Configuration

### Web UI (recommended for demos)

```bash
npx @modelcontextprotocol/inspector --web --config mcp_config.example.json --server logsleuth-mcp
```

Alternatively, use the built-in MCP SDK helper:

```bash
uv run mcp dev src/logsleuth/server.py
```

### CLI Verification

```bash
# Discover tools, resources, and prompts
npx @modelcontextprotocol/inspector --cli --cwd . --transport stdio --method tools/list -- uv run python -m logsleuth.server
npx @modelcontextprotocol/inspector --cli --cwd . --transport stdio --method resources/list -- uv run python -m logsleuth.server
npx @modelcontextprotocol/inspector --cli --cwd . --transport stdio --method prompts/list -- uv run python -m logsleuth.server

# Call detect_brute_force
npx @modelcontextprotocol/inspector --cli --quiet --cwd . --transport stdio --method tools/call --tool-name detect_brute_force --tool-arg time_window_minutes=15 --tool-arg failure_threshold=5 -- uv run python -m logsleuth.server

# Verify invalid input handling
npx @modelcontextprotocol/inspector --cli --quiet --cwd . --transport stdio --method tools/call --tool-name investigate_suspicious_ip --tool-arg ip_address=not-an-ip -- uv run python -m logsleuth.server

# Read live statistics resource
npx @modelcontextprotocol/inspector --cli --quiet --cwd . --transport stdio --method resources/read --uri security://statistics/summary -- uv run python -m logsleuth.server
```

*(On Windows PowerShell 5.1, prefer `--tool-arg key=value` over JSON strings because `.cmd` wrappers strip double quotes.)*

## 14. Tool Documentation

| Tool | Required Inputs | Optional Inputs | Purpose |
| --- | --- | --- | --- |
| `analyze_security_logs` | — | `log_source`, `start_time`, `end_time`, `severity`, `limit` | Distributions, failures, suspicious patterns, summary |
| `detect_brute_force` | — | `time_window_minutes` (15), `failure_threshold` (5), `log_source` | Sliding-window repeated failure detection by `(ip, user)` |
| `investigate_suspicious_ip` | `ip_address` | `time_window_hours` | Local-only investigation of an IP address |
| `correlate_security_events` | — | `time_window_minutes` (15), `correlation_type` (`all`), `ip_address`, `username` | Cross-event correlation across 4 pattern types |
| `analyze_suspicious_activity` | — | `log_source`, `detection_threshold` (5) | 5 transparent heuristic rules with false-positive notes |
| `generate_incident_report` | `start_time`, `end_time` | `incident_id`, `severity` | Structured, evidence-based incident investigation report |

Detailed schemas and outputs: [docs/tools_documentation.md](docs/tools_documentation.md).

## 15. Resource Documentation

- `security://logs/recent` — Up to 50 newest security events from SQLite (`application/json`).
- `security://statistics/summary` — Live event counts, severity distribution, log source distribution, and authentication statistics (`application/json`).

## 16. Prompt Documentation

- `investigate_security_incident` — Guides structured investigation across resources and tools, citing event IDs and documenting limitations.
- `analyze_authentication_activity` — Guides focused authentication review (brute-force, spraying, multi-IP targeting, hardening steps).

## 17. Testing Instructions

```bash
uv run pytest -v
```

Latest verified result: **24 passed in 17.36s** (0 failures, 0 warnings), covering database persistence, SQL injection rejection, secret redaction, log parsing, empty datasets, brute-force detection, correlation, suspicious-activity rules, incident reports, MCP tool/resource/prompt registration, and full end-to-end subprocess `stdio` MCP communication.

## 18. Sample Tool Inputs and Outputs

**Input (`detect_brute_force`):**
```json
{
  "time_window_minutes": 15,
  "failure_threshold": 5
}
```

**Excerpt from Actual Output:**
```json
{
  "total_events_evaluated": 61,
  "potential_brute_force_count": 2,
  "findings": [
    {
      "source_ip": "198.51.100.55",
      "username": "deploy_bot",
      "failure_count": 5,
      "supporting_event_ids": [40, 41, 42, 43, 44],
      "followed_by_success": false,
      "classification": "observed_repeated_failure_pattern"
    },
    {
      "source_ip": "203.0.113.45",
      "username": "admin",
      "failure_count": 7,
      "supporting_event_ids": [7, 8, 9, 10, 11, 12, 13],
      "followed_by_success": true,
      "subsequent_success_event_ids": [14],
      "classification": "potential_brute_force_with_subsequent_success"
    }
  ]
}
```

## 19. MCP Inspector Screenshots

All screenshots were captured directly from the live **MCP Inspector v2.13.0** connected to `logsleuth-mcp` over `stdio`:

| # | Capture | File |
| --- | --- | --- |
| 1 | Successful server connection | [01_server_connection.png](screenshots/01_server_connection.png) |
| 2 | Tool discovery (6 tools) | [02_tool_discovery.png](screenshots/02_tool_discovery.png) |
| 3 | Security log analysis (`ssh_auth`) | [03_analyze_security_logs.png](screenshots/03_analyze_security_logs.png) |
| 4 | Brute-force detection | [04_brute_force_detection.png](screenshots/04_brute_force_detection.png) |
| 5 | Suspicious IP investigation (`203.0.113.45`) | [05_suspicious_ip_investigation.png](screenshots/05_suspicious_ip_investigation.png) |
| 6 | Incident report generation (`INC-2026-001`) | [06_incident_report.png](screenshots/06_incident_report.png) |
| 7 | Invalid input handling (`not-an-ip`) | [07_invalid_input_handling.png](screenshots/07_invalid_input_handling.png) |
| 8 | Resource preview (`security://statistics/summary`) | [08_resources_statistics.png](screenshots/08_resources_statistics.png) |
| 9 | Prompt discovery (2 prompts) | [09_prompts_discovery.png](screenshots/09_prompts_discovery.png) |

## 20. Known Limitations

- **No external threat intelligence:** IP investigations rely solely on local SQLite logs (no GeoIP, WHOIS, or reputation feeds).
- **Rule-based detection:** Heuristic thresholds can produce false positives (e.g., stale CI/CD credentials, shared corporate NAT IPs, or rapid legitimate SSH sessions).
- **Simulated sample dataset:** Bundled logs in `data/sample_logs.json` are synthetic and strictly for education/demonstration.
- **SQLite concurrency:** Suitable for local/academic single-host investigation; high-volume enterprise ingestion would require a dedicated store.
- **Off-hours assumption:** Off-hours detection uses `00:00–05:59 UTC` rather than per-user time zones.

## 21. Future Improvements

- Real-time log ingestion tool/watcher for live syslog and Windows Event Log streams.
- Optional Markdown/PDF export of incident reports.
- Configurable per-organization baseline windows and business-hour calendars.
- Support for Streamable HTTP transport with proper authentication for remote team deployments.
- Expanded correlation rules (impossible-travel checks using approved local asset maps).
