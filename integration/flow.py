"""Single-process demonstration only. Returns audit records, never executes tools."""
import json
from uuid import uuid4, UUID

import httpx

from audit import log
from audit.schema import AuditEvent
from provenance.models import LabelCategory
from provenance.storage import ProvenanceStore
from registry.models import Agent, Tool
from registry.registry_guard import RegistryGuard, AgentRegistry, ToolRegistry, MCPAllowlist, ManifestGuard


def sample_guard():
    agents, tools, manifests = AgentRegistry(), ToolRegistry(), ManifestGuard()
    agents.register_agent(Agent(agent_id="agent_001", name="Email Assistant"))
    agents.register_agent(Agent(agent_id="agent_002", name="File Assistant"))
    hashes = json.loads((manifests.base_path / "trusted_hashes.json").read_text(encoding="utf8"))
    for name, server in [("send_email", "email_server"), ("read_file", "file_server")]:
        tools.register_tool(Tool(tool_name=name, server_id=server, version="1.0.0",
                                 manifest_hash=hashes[name]))
    return RegistryGuard(agents, tools, MCPAllowlist(), manifests)


def evaluate(guard, store: ProvenanceStore, audit_path, api, *, session, agent,
             tool, endpoint, manifest, wait_for_review):
    """The callback waits for a reviewer. Only the API can supply the result."""
    request_id = str(uuid4())

    def record(decision, reason):
        return log.append(audit_path, AuditEvent(
            agent=agent, tool=tool, decision=decision, session_id=session,
            request_id=request_id, reason=reason))

    def check():
        return guard.verify_tool_request(agent, tool, endpoint, manifest)

    checked = check()
    if not checked["verified"]:
        return record("deny", checked["reason"])

    labels = store.get_labels(session)
    categories = sorted(item.category.value for item in labels)
    if LabelCategory.PROMPT_INJECTION.value in categories:
        return record("deny", "Demo policy blocks prompt injection")
    if tool == "read_file" and not labels:
        return record("allow", "Demo policy permits an unlabelled file read")
    if tool not in ("send_email", "read_file"):
        return record("deny", "No demo policy for this tool")

    reason = "Review required for " + tool + " | " + (", ".join(categories) or "outgoing email")
    record("require_approval", reason)
    evidence = dict(request_id=request_id, session_id=session, categories=categories,
                    label_ids=sorted(str(item.label_id) for item in labels))
    payload = dict(title=f"Demo review: {tool}", description=reason,
                   requested_by=agent, action_type=tool, risk_level="high", timeout_minutes=2,
                   evidence=dict(summary=reason, source="AgentGate demo", risk_reason=reason,
                                 affected_resources=[endpoint], supporting_data=evidence))
    try:
        created = api.post("/approvals", json=payload).raise_for_status().json()
        approval = str(UUID(created["id"]))
        if created["status"] != "pending":
            return record("deny", "Unexpected initial approval status")
        wait_for_review(api, approval)
        detail = api.get(f"/approvals/{approval}").raise_for_status().json()
        req, result = detail["request"], detail["result"]
        if (req["id"] != approval or req["requested_by"] != agent or req["action_type"] != tool
                or detail["evidence"][0]["supporting_data"] != evidence):
            return record("deny", "Approval does not match request")
        if req["status"] == "pending":
            return record("deny", f"No final decision for {approval}")
        if (req["status"] != "approved" or result["decision"] != "approved"
                or result["request_id"] != approval or not result["reviewer"].strip()):
            return record("deny", f"Review denied or invalid: {approval}")
    except (httpx.HTTPError, ValueError, TypeError, KeyError, IndexError, AttributeError, TimeoutError):
        return record("deny", "Approval unavailable or invalid")
    if not check()["verified"] or sorted(str(x.label_id) for x in store.get_labels(session)) != evidence["label_ids"]:
        return record("deny", "Request context changed during review")
    return record("allow", f"Review approved: {approval}")
