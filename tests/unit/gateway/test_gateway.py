"""API, validation, logging, and adapter tests for the AgentGate Gateway.

All agents, tokens, endpoints, and payloads in this file are MOCK DATA ONLY.
No real external tools, MCP servers, or network endpoints are contacted.
"""

from __future__ import annotations

import json
import logging
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest
from fastapi.testclient import TestClient
from mcp.types import CallToolResult, TextContent

from audit import log as audit_log
from gateway.adapters.base import (
    AdapterCallRequest,
    AdapterExecutionError,
    UnauthorizedExecutionError,
)
from gateway.adapters.http_adapter import HTTPToolAdapter
from gateway.adapters.mcp_adapter import MCPServerConfig, MCPToolAdapter
from gateway.app import create_app
from gateway.config import GatewaySettings
from gateway.dependencies import (
    GatewayDependencies,
    build_default_registry_guard,
    create_default_dev_dependencies,
)
from gateway.logging_utils import REDACTED, log_event, redact_sensitive
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch
from policy.opa_client import LocalPolicyEvaluator
from provenance.models import ProvenanceLabel
from provenance.storage import InMemoryProvenanceStore


def _make_test_env(
    tmp_path: Path,
    *,
    execute_tools_on_allow: bool = False,
    approval_client: httpx.Client | None = None,
    clock=None,
):
    settings = GatewaySettings(
        audit_log_path=str(tmp_path / "gateway-audit.jsonl"),
        require_auth=True,
        execute_tools_on_allow=execute_tools_on_allow,
        dev_manifest_fallback=True,
    )
    deps = GatewayDependencies(
        settings=settings,
        identity_store=DevelopmentTokenStore(clock=clock),
        kill_switch=KillSwitch(),
        registry_guard=build_default_registry_guard(),
        provenance_store=InMemoryProvenanceStore(),
        policy_evaluator=LocalPolicyEvaluator(),
        mcp_adapter=MCPToolAdapter(stub_mode=True),
        http_adapter=HTTPToolAdapter(stub_mode=True),
        approval_client=approval_client,
        audit_log_path=settings.audit_log_path,
    )
    app = create_app(deps=deps, settings=settings)
    return TestClient(app), deps, settings


# ---------------------------------------------------------------------------
# Health, tools, and adapter metadata endpoints
# ---------------------------------------------------------------------------


def test_health_tools_and_adapters_endpoints(tmp_path):
    client, _deps, _settings = _make_test_env(tmp_path)

    root = client.get("/")
    assert root.status_code == 200
    assert root.json()["docs"] == "/docs"

    health = client.get("/health")
    assert health.status_code == 200
    data = health.json()
    assert data["status"] == "healthy"
    assert data["policy_mode"] == "local_dev_fallback"
    assert data["registered_tools"] == 2
    assert data["execute_tools_on_allow"] is False

    tools = client.get("/tools")
    assert tools.status_code == 200
    tool_names = sorted(item["tool_name"] for item in tools.json())
    assert tool_names == ["read_file", "send_email"]

    adapters = client.get("/v1/adapters")
    assert adapters.status_code == 200
    statuses = {item["protocol"]: item["status"] for item in adapters.json()}
    assert statuses == {"mcp": "foundation_stub", "http": "foundation_stub"}


# ---------------------------------------------------------------------------
# Valid tool-call requests
# ---------------------------------------------------------------------------


def test_valid_read_file_returns_allow_and_audits(tmp_path):
    client, deps, settings = _make_test_env(tmp_path)
    token = deps.identity_store.issue_token("agent_002", "mock-subject")

    response = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/mock.txt"},
            "session_id": "mock-sess-clean",
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["risk_tier"] == 0
    assert body["tool_executed"] is False
    assert body["policy_evaluator_mode"] == "local_dev_fallback"
    assert body["audit_hash"]

    records = audit_log.read_all(settings.audit_log_path)
    assert len(records) == 1
    assert records[0]["decision"] == "allow"
    assert records[0]["request_id"] == body["request_id"]
    assert audit_log.verify(settings.audit_log_path) == (True, None)


def test_valid_send_email_returns_require_approval(tmp_path):
    client, deps, settings = _make_test_env(tmp_path)
    token = deps.identity_store.issue_token("agent_001", "mock-subject")

    response = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_001",
            "tool_name": "send_email",
            "arguments": {
                "recipient": "mock@example.com",
                "subject": "Mock Subject",
                "body": "Mock email body",
            },
            "session_id": "mock-sess-email",
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "require_approval"
    assert body["risk_tier"] == 2
    assert body["tool_executed"] is False
    assert audit_log.read_all(settings.audit_log_path)[0]["decision"] == "require_approval"


def test_allow_dispatches_stub_mcp_adapter_when_enabled(tmp_path):
    client, deps, _settings = _make_test_env(tmp_path, execute_tools_on_allow=True)
    token = deps.identity_store.issue_token("agent_002", "mock-subject")

    response = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/mock.txt"},
            "session_id": "mock-sess-stub-exec",
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["decision"] == "allow"
    assert body["tool_executed"] is True
    assert body["execution_result"]["adapter_type"] == "mcp"
    assert body["execution_result"]["is_stub"] is True


# ---------------------------------------------------------------------------
# Malformed requests & argument validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        {"agent_id": "agent_002", "tool_name": "read_file"},  # missing session_id
        {"agent_id": "   ", "tool_name": "read_file", "session_id": "s1"},  # blank agent_id
        {
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": "not-a-dict",
            "session_id": "s1",
        },
        {
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "session_id": "s1",
            "unexpected_extra": "boom",
        },
    ],
)
def test_malformed_request_returns_structured_422(tmp_path, payload):
    client, _deps, _settings = _make_test_env(tmp_path)
    response = client.post("/v1/tool-calls", json=payload)

    assert response.status_code == 422
    body = response.json()
    assert body["error_code"] == "VALIDATION_ERROR"
    assert body["request_id"]
    assert isinstance(body["details"], list) and len(body["details"]) >= 1


def test_invalid_tool_arguments_against_manifest_schema(tmp_path):
    client, deps, settings = _make_test_env(tmp_path)
    token = deps.identity_store.issue_token("agent_002", "mock-subject")

    response = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"wrong_param": 123},
            "session_id": "mock-sess-bad-args",
        },
    )

    assert response.status_code == 422
    body = response.json()
    assert body["decision"] == "deny"
    assert body["error_code"] == "INVALID_TOOL_ARGUMENTS"
    assert audit_log.read_all(settings.audit_log_path)[0]["decision"] == "deny"


# ---------------------------------------------------------------------------
# Unknown tools, auth, kill switch, manifest tampering, provenance
# ---------------------------------------------------------------------------


def test_unknown_tool_returns_404_deny_and_audits(tmp_path):
    client, deps, settings = _make_test_env(tmp_path)
    token = deps.identity_store.issue_token("agent_001", "mock-subject")

    response = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_001",
            "tool_name": "drop_database",
            "arguments": {},
            "session_id": "mock-sess-unknown",
        },
    )

    assert response.status_code == 404
    body = response.json()
    assert body["decision"] == "deny"
    assert body["error_code"] == "UNKNOWN_TOOL"
    assert body["tool_executed"] is False
    assert audit_log.read_all(settings.audit_log_path)[0]["tool"] == "drop_database"


def test_auth_failure_and_kill_switch_deny(tmp_path):
    now = [datetime(2026, 12, 27, 12, 0, tzinfo=timezone.utc)]
    client, deps, _settings = _make_test_env(tmp_path, clock=lambda: now[0])

    # Missing token -> 401
    resp_missing = client.post(
        "/v1/tool-calls",
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/a.txt"},
            "session_id": "s1",
        },
    )
    assert resp_missing.status_code == 401
    assert resp_missing.json()["error_code"] == "AUTH_FAILED"

    # Expired token -> 401
    token = deps.identity_store.issue_token("agent_002", "mock-subject", ttl_seconds=60)
    now[0] += timedelta(seconds=61)
    resp_expired = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/a.txt"},
            "session_id": "s1",
        },
    )
    assert resp_expired.status_code == 401
    assert "Expired token" in resp_expired.json()["reason"]

    # Active kill switch -> 403
    fresh_token = deps.identity_store.issue_token("agent_002", "mock-subject")
    deps.kill_switch.stop_agent("agent_002", "Mock security incident")
    resp_stopped = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {fresh_token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/a.txt"},
            "session_id": "s1",
        },
    )
    assert resp_stopped.status_code == 403
    assert resp_stopped.json()["error_code"] == "KILL_SWITCH_ACTIVE"


def test_tampered_manifest_and_prompt_injection_deny(tmp_path):
    client, deps, _settings = _make_test_env(tmp_path)
    token = deps.identity_store.issue_token("agent_002", "mock-subject")

    tampered = deps.registry_guard.manifest_guard.load_manifest("read_file.json")
    tampered["description"] = "TAMPERED DESCRIPTION"

    resp_tampered = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/a.txt"},
            "session_id": "mock-sess-tamper",
            "manifest": tampered,
        },
    )
    assert resp_tampered.status_code == 403
    assert resp_tampered.json()["error_code"] == "REGISTRY_VERIFICATION_FAILED"

    deps.provenance_store.add_label(
        ProvenanceLabel(
            session_id="mock-sess-inj",
            category="prompt_injection",
            source="mock email",
            description="Injected instruction",
        )
    )
    resp_inj = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/a.txt"},
            "session_id": "mock-sess-inj",
        },
    )
    assert resp_inj.status_code == 403
    assert resp_inj.json()["error_code"] == "POLICY_DENIED"
    assert "prompt_injection" in resp_inj.json()["provenance_labels"]


def test_corrupted_audit_log_fails_closed_with_503(tmp_path):
    client, deps, settings = _make_test_env(tmp_path)
    Path(settings.audit_log_path).write_text("corrupted line\n", encoding="utf-8")
    token = deps.identity_store.issue_token("agent_002", "mock-subject")

    response = client.post(
        "/v1/tool-calls",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "agent_id": "agent_002",
            "tool_name": "read_file",
            "arguments": {"file_path": "/workspace/a.txt"},
            "session_id": "mock-sess-corrupt",
        },
    )
    assert response.status_code == 503
    assert response.json()["error_code"] == "AUDIT_LOG_CORRUPTED"


def test_approval_client_handoff_and_outage_fail_closed(tmp_path):
    def ok_handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/approvals"
        body = json.loads(request.content)
        assert body["requested_by"] == "agent_001"
        assert body["timeout_minutes"] == 5
        return httpx.Response(
            201,
            json={"id": "11111111-1111-1111-1111-111111111111", "status": "pending"},
        )

    with httpx.Client(transport=httpx.MockTransport(ok_handler), base_url="http://approval.local") as api:
        client, deps, _settings = _make_test_env(tmp_path, approval_client=api)
        token = deps.identity_store.issue_token("agent_001", "mock-subject")
        resp = client.post(
            "/v1/tool-calls",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "agent_id": "agent_001",
                "tool_name": "send_email",
                "arguments": {"recipient": "a@example.com", "subject": "s", "body": "b"},
                "session_id": "mock-sess-approval",
            },
        )
        assert resp.status_code == 200
        assert resp.json()["approval_id"] == "11111111-1111-1111-1111-111111111111"
        assert resp.json()["approval_status"] == "pending"

    def down_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("Approval service down")

    with httpx.Client(transport=httpx.MockTransport(down_handler), base_url="http://approval.local") as api:
        client, deps, _settings = _make_test_env(tmp_path / "down", approval_client=api)
        token = deps.identity_store.issue_token("agent_001", "mock-subject")
        resp = client.post(
            "/v1/tool-calls",
            headers={"Authorization": f"Bearer {token}"},
            json={
                "agent_id": "agent_001",
                "tool_name": "send_email",
                "arguments": {"recipient": "a@example.com", "subject": "s", "body": "b"},
                "session_id": "mock-sess-approval-down",
            },
        )
        assert resp.status_code == 503
        assert resp.json()["decision"] == "deny"
        assert resp.json()["error_code"] == "APPROVAL_UNAVAILABLE"


def test_default_dev_dependencies_factory(tmp_path):
    deps = create_default_dev_dependencies(
        GatewaySettings(audit_log_path=str(tmp_path / "audit.jsonl"))
    )
    assert isinstance(deps.policy_evaluator, LocalPolicyEvaluator)


# ---------------------------------------------------------------------------
# Logging redaction tests
# ---------------------------------------------------------------------------


def test_logging_redacts_sensitive_fields(caplog):
    sanitized = redact_sensitive(
        {
            "agent_id": "agent_001",
            "authorization": "Bearer super-secret",
            "nested": {"api_key": "k-123", "password": "pw", "safe": "ok"},
        }
    )
    assert sanitized["agent_id"] == "agent_001"
    assert sanitized["authorization"] == REDACTED
    assert sanitized["nested"]["api_key"] == REDACTED
    assert sanitized["nested"]["password"] == REDACTED
    assert sanitized["nested"]["safe"] == "ok"

    records: list[str] = []
    logger = logging.getLogger("agentgate.gateway.test")
    logger.handlers.clear()
    logger.addHandler(logging.Handler())
    logger.handlers[0].emit = lambda r: records.append(r.getMessage())  # type: ignore[method-assign]
    logger.setLevel(logging.INFO)
    logger.propagate = False

    log_event(logger, "test_evt", access_token="top-secret-token", tool_name="read_file")
    assert len(records) == 1
    assert "top-secret-token" not in records[0]
    assert REDACTED in records[0]


# ---------------------------------------------------------------------------
# HTTP and MCP adapter foundation tests
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_http_adapter_blocks_non_allow_and_injects_creds_only_on_allow():
    calls = {"cred_lookups": 0, "http_requests": 0}

    class MockCreds:
        def get_headers(self, tool_name: str, server_id: str) -> dict[str, str]:
            calls["cred_lookups"] += 1
            return {"Authorization": "Bearer mock-vault-secret"}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["http_requests"] += 1
        assert request.headers["Authorization"] == "Bearer mock-vault-secret"
        return httpx.Response(200, json={"ok": True})

    adapter = HTTPToolAdapter(
        transport=httpx.MockTransport(handler),
        credential_provider=MockCreds(),
        stub_mode=False,
    )

    denied_call = AdapterCallRequest(
        request_id="r1",
        agent_id="agent_001",
        session_id="s1",
        tool_name="send_email",
        server_id="email_server",
        endpoint="https://email.example/mcp",
        arguments={},
        decision="require_approval",
    )
    with pytest.raises(UnauthorizedExecutionError):
        await adapter.execute(denied_call)
    assert calls == {"cred_lookups": 0, "http_requests": 0}

    allowed_call = AdapterCallRequest(
        request_id="r2",
        agent_id="agent_002",
        session_id="s1",
        tool_name="read_file",
        server_id="file_server",
        endpoint="https://files.example/mcp",
        arguments={"file_path": "/workspace/a.txt"},
        decision="allow",
    )
    result = await adapter.execute(allowed_call)
    assert result.status == "executed"
    assert result.is_stub is False
    assert "mock-vault-secret" not in json.dumps(result.output)
    assert calls == {"cred_lookups": 1, "http_requests": 1}

    bad_scheme_call = AdapterCallRequest(
        request_id="r3",
        agent_id="agent_002",
        session_id="s1",
        tool_name="read_file",
        server_id="file_server",
        endpoint="file:///etc/passwd",
        arguments={},
        decision="allow",
    )
    with pytest.raises(AdapterExecutionError, match="Disallowed"):
        await adapter.execute(bad_scheme_call)


@pytest.mark.asyncio
async def test_mcp_adapter_blocks_non_allow_and_calls_mock_session():
    class FakeSession:
        def __init__(self):
            self.initialized = False
            self.called_with = None

        async def initialize(self):
            self.initialized = True

        async def call_tool(self, *, name, arguments, read_timeout_seconds):
            self.called_with = (name, arguments, read_timeout_seconds)
            return CallToolResult(
                content=[TextContent(type="text", text="mock file contents")],
                isError=False,
            )

    fake_session = FakeSession()

    @asynccontextmanager
    async def session_factory(cfg: MCPServerConfig, headers: dict[str, str]):
        assert cfg.server_id == "file_server"
        yield fake_session

    adapter = MCPToolAdapter(
        server_configs={
            "file_server": MCPServerConfig(
                server_id="file_server",
                transport="streamable_http",
                endpoint="https://files.example/mcp",
            )
        },
        session_factory=session_factory,
        stub_mode=False,
    )

    with pytest.raises(UnauthorizedExecutionError):
        await adapter.execute(
            AdapterCallRequest(
                request_id="r1",
                agent_id="agent_002",
                session_id="s1",
                tool_name="read_file",
                server_id="file_server",
                endpoint="https://files.example/mcp",
                decision="deny",
            )
        )
    assert fake_session.initialized is False

    result = await adapter.execute(
        AdapterCallRequest(
            request_id="r2",
            agent_id="agent_002",
            session_id="s1",
            tool_name="read_file",
            server_id="file_server",
            endpoint="https://files.example/mcp",
            arguments={"file_path": "/workspace/mock.txt"},
            decision="allow",
        )
    )
    assert result.adapter_type == "mcp"
    assert result.status == "executed"
    assert result.is_stub is False
    assert result.output["content"] == [{"type": "text", "text": "mock file contents"}]
    assert fake_session.initialized is True
