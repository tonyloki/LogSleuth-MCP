# MCP Fundamentals — LogSleuth MCP Reference

This guide answers core questions about the **Model Context Protocol (MCP)** in clear, original language, grounded in how LogSleuth MCP works.

## 1. What is MCP?
The Model Context Protocol (MCP) is an open standard that defines a uniform way for AI applications to connect to external data sources, tools, and reusable prompt workflows. Instead of building custom glue code for every AI model and every backend system, a developer builds one MCP server and any MCP-compatible host can use it.

## 2. Why is MCP useful?
- **Interoperability:** Write a capability once and reuse it across multiple clients (MCP Inspector, desktop AI assistants, IDEs, and custom agents).
- **Clear security boundaries:** The server controls validation, database access, and allowed operations, never handing raw SQL or credentials to the model.
- **Discoverability:** Clients ask the server at runtime what tools, resources, and prompts exist along with their input schemas.
- **Structured interaction:** Inputs and outputs are typed and validated before execution.

## 3. What is an MCP Host?
The **MCP Host** is the user-facing AI application that coordinates the conversation and manages one or more MCP connections (for example, MCP Inspector, Claude Desktop, or an IDE plugin).

## 4. What is an MCP Client?
An **MCP Client** lives inside the host and maintains a dedicated 1:1 protocol session with a single MCP server. It handles capability negotiation, sending requests (`tools/call`, `resources/read`, `prompts/get`), and routing responses back to the host.

## 5. What is an MCP Server?
An **MCP Server** is a lightweight program—like **LogSleuth MCP**—that exposes defensive tools, read-only resources, and prompt templates through the MCP specification.

## 6. What are Tools, Resources, and Prompts?
- **Tools** are executable actions the client/model can invoke with parameters (e.g., `detect_brute_force`, `generate_incident_report`). They perform computation or queries and return structured results.
- **Resources** are read-only, URI-addressed context endpoints (e.g., `security://logs/recent`, `security://statistics/summary`) that provide live data directly from the server without requiring complex parameters.
- **Prompts** are reusable instruction templates (e.g., `investigate_security_incident`, `analyze_authentication_activity`) that standardize how an analyst or AI client approaches a workflow. Prompts guide reasoning—they do not execute tools themselves.

## 7. How does client-server communication work?
1. The client launches (or connects to) the server.
2. **Initialization handshake:** Client sends `initialize`; server responds with its protocol version, name, and capabilities (`tools`, `resources`, `prompts`).
3. Client sends `notifications/initialized`.
4. Client discovers capabilities using `tools/list`, `resources/list`, and `prompts/list`.
5. Client invokes operations such as `tools/call`, `resources/read`, or `prompts/get`.
6. Server validates inputs, executes logic against SQLite, and returns structured results or safe error objects.

## 8. What is JSON-RPC?
MCP messages are formatted using **JSON-RPC 2.0**, a lightweight remote procedure call format over JSON. Every request contains `jsonrpc: "2.0"`, an `id`, a `method` (such as `"tools/call"`), and optional `params`. Responses echo the `id` with either a `result` or an `error` object. Notifications omit `id` because no response is expected.

## 9. What is stdio transport?
**stdio transport** runs the MCP server as a local subprocess spawned by the client. The client writes JSON-RPC messages to the server's standard input (`stdin`) and reads JSON-RPC responses from its standard output (`stdout`). Because `stdout` carries protocol traffic, ordinary diagnostic logs must go to `stderr` or a file so they never corrupt JSON-RPC framing.

## 10. Traditional API Integration vs. MCP
| Dimension | Traditional REST API | Model Context Protocol (MCP) |
| --- | --- | --- |
| Integration style | Custom wrapper per app/model | Standardized protocol shared by all MCP hosts |
| Schema discovery | External docs or OpenAPI specs | Built-in runtime discovery (`tools/list`, etc.) |
| AI primitives | Only HTTP endpoints | First-class Tools, Resources, and Prompts |
| Local deployment | Requires HTTP server, ports, auth | Runs cleanly over local `stdio` subprocess |
| Security framing | Often broad endpoint tokens | Explicit, narrowly scoped server capabilities |
