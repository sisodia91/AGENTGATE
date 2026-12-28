# Project structure

| Directory | Entry point and purpose |
|---|---|
| gateway | app.py provides the HTTP route, server.py starts a local instance, demo.py runs the self-contained demonstration, adapters.py hosts two in-memory MCP fixtures. |
| integration | flow.evaluate coordinates security checks, approvals and the audit trail. |
| identity | DevelopmentTokenStore authenticates agents. KillSwitch holds agent and global stops. |
| registry | RegistryGuard checks agent, tool, endpoint and manifest against local registration data. |
| provenance | storage.py and redis_storage.py implement the same session-label contract. |
| policy | engine.py selects decisions locally or through OPA. The rego directory contains policy, shared proposal data and tests. |
| approvals | backend exposes a FastAPI service, frontend contains the React dashboard. |
| audit | log.py persists decisions to a locked JSONL file. |
| deploy | Local deployment notes and service dependencies. |
| tests | Module tests, API contracts and gateway integration tests. |
