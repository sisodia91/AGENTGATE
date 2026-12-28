import httpx
import pytest
from fastapi.testclient import TestClient

from audit import log
from gateway.app import GatewayDependencies, create_app
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch
from integration.demo import simulate
from integration.flow import sample_guard
from policy.engine import LocalPolicyEvaluator, OPAPolicyClient
from provenance.storage import InMemoryProvenanceStore


@pytest.fixture
def gateway(api, log_path):
    identity = DevelopmentTokenStore()
    deps = GatewayDependencies(sample_guard(), identity, KillSwitch(), InMemoryProvenanceStore(),
                               api, LocalPolicyEvaluator(), simulate, log_path, {"test": "agent_001"})
    with TestClient(create_app(deps)) as client:
        client.headers["Authorization"] = "Bearer " + identity.issue_token("agent_001", "test")
        yield client, deps


def send(client, tool="read_file", arguments=None, session="test"):
    return client.post("/v1/tool-calls", json={"agent_id": "agent_001", "session_id": session,
                       "tool_name": tool, "arguments": {"file_path": "demo/readme.txt"}
                       if arguments is None else arguments}).raise_for_status().json()


@pytest.mark.parametrize("transport", ["mcp", "http"])
def test_fixture_and_denials(gateway, transport):
    client, deps = gateway
    deps.tool_transport = transport
    assert send(client)["output"] == "AgentGate sample file."
    for result in [send(client, session="other"), send(client, arguments={}),
                   send(client, arguments={"file_path": ".env"})]:
        assert result["decision"] == "deny" and not result["simulated"]
    client.headers.pop("Authorization")
    assert send(client)["decision"] == "deny"
    assert log.verify(deps.audit_path) == (True, None)


@pytest.mark.parametrize("review", ["approved", "denied"])
def test_review_controls_adapter(gateway, review):
    client, deps = gateway
    def decide(api, approval):
        api.post(f"/approvals/{approval}/decision",
                 json={"decision": review, "reviewer": "Tester"}).raise_for_status()
    deps.wait_for_review = decide
    result = send(client, "send_email", {"recipient": "mock@example.invalid",
                                         "subject": "Test", "body": "Mock"})
    expected = "allow" if review == "approved" else "deny"
    assert [r["decision"] for r in log.read_all(deps.audit_path)] == ["require_approval", expected]
    assert result["simulated"] == (review == "approved")


@pytest.mark.parametrize("reply", [httpx.Response(503), httpx.Response(200, json={}),
                                   httpx.Response(200, json={"result": "unexpected"})])
def test_opa_outage_or_malformed_decision(gateway, reply):
    client, deps = gateway
    with httpx.Client(base_url="http://opa", transport=httpx.MockTransport(lambda req: reply)) as opa:
        deps.policy = OPAPolicyClient(opa)
        assert send(client)["decision"] == "deny"
