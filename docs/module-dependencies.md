# Module dependencies

Gateway receives an agent request and calls integration.flow.evaluate. Identity and the kill switch run first, followed by RegistryGuard, the session provenance store and policy. A review decision calls the approval API. Before granting a reviewed request the flow checks identity, stop state, registry, label IDs and policy again. Each decision is appended to the audit log. The HTTP gateway invokes the in-memory MCP adapter only after a recorded allow.

The offline demo uses FastAPI TestClient, SQLite and in-memory provenance. The live dashboard uses HTTP on port 8001. PostgreSQL uses psycopg and Redis is optional. The development policy loads the same data JSON as OPA. Install runtime and test dependencies from requirements.txt. Install requirements-tools.txt only for CycloneDX inventory generation.
