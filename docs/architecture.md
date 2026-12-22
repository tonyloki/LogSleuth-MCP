# LogSleuth MCP — Architecture Documentation

## 1. High-Level Architecture

LogSleuth MCP follows a modular, layered design that separates MCP protocol handling from security analysis logic and SQLite persistence.

```mermaid
flowchart LR
    U[Security Analyst / User] --> H[MCP Host\ne.g., MCP Inspector / AI Desktop App]
    H --> C[MCP Client\nJSON-RPC 2.0 Session]
    C <-->|stdio transport\nstdin / stdout frames| S[LogSleuth MCP Server\nsrc/logsleuth/server.py]
    S --> T[Tools Layer\ntools.py]
    S --> R[Resources Layer\nresources.py]
    S --> P[Prompts Layer\nprompts.py]
    T --> D[Detection Engine\ndetection.py]
    T --> CO[Correlation Engine\ncorrelation.py]
    T --> RG[Report Generator\nreport_generator.py]
    D --> M[Validation & Models\nmodels.py]
    CO --> M
    RG --> D
    RG --> CO
    T --> DB[SQLite Repository\ndatabase.py]
    R --> DB
    DB --> SQL[(SQLite Database\ndata/logsleuth.db)]
    LP[Log Parser\nlog_parser.py] --> DB
    SD[Seed Script\nscripts/seed_data.py] --> LP
```

## 2. Communication Sequence (stdio Lifecycle)

```mermaid
sequenceDiagram
    participant User as Analyst / User
    participant Client as MCP Client (Inspector)
    participant Server as LogSleuth MCP Server
    participant Engine as Analysis Modules
    participant DB as SQLite Database

    User->>Client: Connect to LogSleuth MCP
    Client->>Server: Launch subprocess (stdio)
    Client->>Server: initialize (JSON-RPC)
    Server-->>Client: initialize result (capabilities, version)
    Client->>Server: notifications/initialized
    Client->>Server: tools/list, resources/list, prompts/list
    Server-->>Client: 6 tools, 2 resources, 2 prompts
    User->>Client: Invoke detect_brute_force(...)
    Client->>Server: tools/call (params)
    Server->>Server: Validate inputs (Pydantic & bounds)
    Server->>DB: Parameterized SQL SELECT
    DB-->>Server: Matching security_events rows
    Server->>Engine: Run sliding-window detection
    Engine-->>Server: Structured findings + event IDs
    Server-->>Client: JSON-RPC tool result
    Client-->>User: Display structured analysis
```

## 3. Module Responsibilities

| Module | Path | Responsibility |
| --- | --- | --- |
| Entrypoint | `src/logsleuth/server.py` | Configures stderr-only logging, creates `MCPServer`, registers capabilities, runs `stdio` transport |
| Models & Validation | `src/logsleuth/models.py` | Pydantic schemas, IP/timestamp/time-range/severity/limit validators, secret redaction |
| Database | `src/logsleuth/database.py` | SQLite schema creation, indexing, parameterized CRUD & statistics queries |
| Log Parser | `src/logsleuth/log_parser.py` | Parses JSON, JSONL, CSV, SSH syslog-style, and key=value log lines |
| Detection | `src/logsleuth/detection.py` | Pandas-backed log analysis, brute-force clustering, IP investigation, 5 suspicious-activity rules |
| Correlation | `src/logsleuth/correlation.py` | Links events (`failure_then_success`, `multi_account_same_ip`, `multi_ip_same_account`, `temporal_cluster`) |
| Report Generator | `src/logsleuth/report_generator.py` | Compiles evidence-based incident reports with timeline, indicators, limitations, and recommendations |
| MCP Tools | `src/logsleuth/tools.py` | Exposes 6 validated MCP tools with `ToolError` handling |
| MCP Resources | `src/logsleuth/resources.py` | Exposes `security://logs/recent` and `security://statistics/summary` |
| MCP Prompts | `src/logsleuth/prompts.py` | Exposes `investigate_security_incident` and `analyze_authentication_activity` |

## 4. Transport & Security Boundaries

- **stdio Hygiene:** Standard output (`stdout`) carries only JSON-RPC protocol frames. Python logging is explicitly configured with `stream=sys.stderr`.
- **SQL Injection Prevention:** Every SQL query uses `?` positional placeholders and validated identifiers/severities/IPs.
- **Local-Only Analysis:** No external threat intelligence, GeoIP, or reputation API calls are made. All findings originate strictly from locally stored SQLite records.
- **Secret Protection:** Log messages pass through `sanitize_message()` to redact accidental `password=`, `token=`, `api_key=`, or `secret=` values.
