# Development Gateway

Use `python -m gateway.demo` for the HTTP, approval and MCP simulation, or `python -m gateway.server` for manual review with the browser dashboard. Run from the repository root. The [project README](../README.md) includes setup, ports and an example.

app.create_app accepts GatewayDependencies. The API uses server-registered sessions and endpoints. After a verified allow, adapters.py opens an in-memory MCP client/server session and returns the fixture response. This development adapter reads no files and sends no email. Real remote transports and credential injection remain deployment work.

Set AGENTGATE_TOOL_TRANSPORT=http to exercise the HTTPX adapter against a local ASGI fixture instead. The default is mcp. Both transports use the same registered tools and approval gate.
