"""Loopback development gateway. Permitted tool calls use a simulation adapter."""
from dataclasses import dataclass
from typing import Callable, Literal

from fastapi import Depends, FastAPI, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from gateway.adapters import simulate_tool
from audit import log
from audit.schema import AuditEvent
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch
from integration.flow import evaluate
from provenance.storage import ProvenanceStore
from registry.registry_guard import RegistryGuard


class ToolCall(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_id: str = Field(min_length=1, max_length=128)
    session_id: str = Field(min_length=1, max_length=128)
    tool_name: Literal["read_file", "send_email"]
    arguments: dict


@dataclass
class GatewayDependencies:
    guard: RegistryGuard
    identity: DevelopmentTokenStore
    kill_switch: KillSwitch
    store: ProvenanceStore
    approvals: object
    policy: object
    wait_for_review: Callable
    audit_path: str
    sessions: dict[str, str]
    tool_transport: str = "mcp"


def create_app(deps: GatewayDependencies):
    app = FastAPI(title="AgentGate local gateway")

    @app.get("/health")
    def health():
        return {"status": "online", "mode": "simulation"}

    bearer = HTTPBearer(auto_error=False)

    @app.post("/v1/tool-calls")
    def tool_call(call: ToolCall, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
        token = credentials.credentials if credentials else None
        if deps.sessions.get(call.session_id) != call.agent_id:
            record = log.append(deps.audit_path, AuditEvent(
                agent=call.agent_id, session_id=call.session_id, tool=call.tool_name,
                decision="deny", reason="Session is unavailable for this agent"))
        else:
            manifest = deps.guard.manifest_guard.load_manifest(call.tool_name + ".json")
            server = deps.guard.allowlist.get_server(manifest["server_id"])
            record = evaluate(
                deps.guard, deps.store, deps.audit_path, deps.approvals,
                session=call.session_id, agent=call.agent_id, tool=call.tool_name,
                endpoint=server.endpoint if server else "", manifest=manifest,
                token=token,
                wait_for_review=deps.wait_for_review, identity_store=deps.identity,
                kill_switch=deps.kill_switch, policy=deps.policy, arguments=call.arguments,
            )
        output = None
        if record["decision"] == "allow":
            try:
                output = simulate_tool(call.tool_name, call.arguments, deps.tool_transport)
            except Exception as exc:
                raise HTTPException(502, detail={"request_id": record["request_id"],
                                                 "error": "Mock tool call failed"}) from exc
        return {"request_id": record["request_id"], "decision": record["decision"],
                "reason": record["reason"], "simulated": output is not None, "output": output}

    return app
