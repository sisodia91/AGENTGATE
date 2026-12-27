# AgentGate — Gateway and MCP Communication

**Phase One Assigned Owner:** Ajith / Archit (`arcgod-design`)  
**Status:** Phase One runnable FastAPI gateway foundation and MCP/HTTP adapter foundations complete (using clearly labelled development stubs by default)

---

## Module Structure

| File | Responsibility |
|---|---|
| `app.py` | FastAPI app factory (`create_app`), routes, and structured error handlers |
| `main.py` | Local uvicorn entrypoint (`python -m gateway.main`) |
| `config.py` | Environment-driven `GatewaySettings` (no hardcoded secrets) |
| `models.py` | Pydantic `ToolCallRequest`, `ToolCallDecision`, `ErrorResponse`, `ToolSummary`, `AdapterStatus`, `GatewayHealthResponse` |
| `service.py` | `GatewayService` orchestrating auth, kill switch, registry/manifest, argument schema check, provenance, policy, optional approval handoff, audit logging, and optional post-allow adapter dispatch |
| `dependencies.py` | Injectable `GatewayDependencies` container + `create_default_dev_dependencies()` |
| `logging_utils.py` | Structured JSON logging with automatic redaction of tokens/passwords/secrets/API keys |
| `adapters/base.py` | `ToolAdapter` and `CredentialProvider` protocols + fail-closed `require_allow_decision()` gate |
| `adapters/http_adapter.py` | Async `HTTPToolAdapter` using HTTPX (injectable transport, endpoint validation, stub mode) |
| `adapters/mcp_adapter.py` | `MCPToolAdapter` built with official `mcp` Python SDK (`ClientSession`, `CallToolResult`, stub mode) |
| `examples.md` | Documented request and response payloads for allow, require_approval, unknown tool, malformed 422, auth failure, and prompt injection |
| `requirements.txt` | Module Python dependencies |

---

## Setup & Installation

From the repository root:

```powershell
python -m pip install -r gateway/requirements.txt
```

Start the FastAPI gateway locally:

```powershell
python -m uvicorn gateway.app:app --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs: `http://127.0.0.1:8000/docs`

### Environment Variables (optional, all safe defaults)

| Variable | Default | Purpose |
|---|---|---|
| `AGENTGATE_ENV` | `development` | Runtime label shown on `/health` |
| `AGENTGATE_HOST` | `127.0.0.1` | Bind host for `python -m gateway.main` |
| `AGENTGATE_PORT` | `8000` | Bind port for `python -m gateway.main` |
| `AGENTGATE_AUDIT_LOG_PATH` | `gateway-audit.jsonl` | Path for append-only audit JSONL file |
| `AGENTGATE_REQUIRE_AUTH` | `true` | Require `Authorization: Bearer <token>` on `/v1/tool-calls` |
| `AGENTGATE_OPA_URL` | unset | Live OPA base URL; when unset uses `local_dev_fallback` |
| `AGENTGATE_APPROVAL_API_URL` | unset | Approval service URL; when unset returns `require_approval` without posting |
| `AGENTGATE_EXECUTE_TOOLS` | `false` | Dispatch allow-decisions to MCP/HTTP adapters (adapters default to `stub_mode=True`) |
| `AGENTGATE_DEV_MANIFEST_FALLBACK` | `true` | Load manifest JSON from `registry/manifests/<tool>.json` when omitted |

---

## API Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/` | Basic service info and docs link |
| `GET` | `/health` | Health status, policy backend mode, auth flag, registered tool count |
| `GET` | `/tools` | Read-only list of registered tools and allowlisted endpoints |
| `GET` | `/v1/adapters` | Status of MCP and HTTP adapter foundations (`foundation_stub` vs `configured`) |
| `POST` | `/v1/tool-calls` | Evaluate a tool-call request and return structured `ToolCallDecision` |

See [examples.md](examples.md) for full request and response samples.

### HTTP Status Codes for `POST /v1/tool-calls`

- `200 OK` — `allow` or `require_approval`
- `401 Unauthorized` — `AUTH_FAILED` (`decision: "deny"`)
- `403 Forbidden` — `KILL_SWITCH_ACTIVE`, `UNKNOWN_AGENT`, `UNTRUSTED_SERVER`, `MISSING_MANIFEST`, `REGISTRY_VERIFICATION_FAILED`, or `POLICY_DENIED` (`decision: "deny"`)
- `404 Not Found` — `UNKNOWN_TOOL` (`decision: "deny"`)
- `422 Unprocessable Entity` — malformed request (`ErrorResponse`) or `INVALID_TOOL_ARGUMENTS` (`ToolCallDecision`)
- `503 Service Unavailable` — corrupted audit log (`AUDIT_LOG_CORRUPTED`) or approval service outage (`APPROVAL_UNAVAILABLE`)

---

## Running Tests

```powershell
python -m pytest tests/unit/gateway -v
```

---

## Security Guarantees & Limitations (Phase One)

- **No credentials exposed:** Bearer tokens are never logged, audited, or forwarded to tools. Logging redacts keys containing `token`, `authorization`, `password`, `secret`, `api_key`, `credential`, `cookie`, and `private_key`.
- **Fail-closed adapter gate:** `HTTPToolAdapter` and `MCPToolAdapter` refuse to retrieve credentials or execute unless `call.decision == "allow"`.
- **Development stubs:** Default dependencies use in-memory `DevelopmentTokenStore`, `KillSwitch`, `RegistryGuard`, `InMemoryProvenanceStore`, `LocalPolicyEvaluator`, and stub-mode MCP/HTTP adapters. No live external tool calls are made.
- **No external token minting route:** The gateway intentionally does **not** expose `issue_token()` over HTTP.
- **Pending integration:** End-to-end wiring into `integration/flow.py`, Keycloak/OIDC, Vault/OpenBao, Redis provenance, and live OPA/MCP servers are owned by the Integration Team (Aryan, Sagar, Vanshika) and later phases.
