"""Dependency container and development wiring for the AgentGate Gateway.

Reuses existing Phase One modules from Aryan (registry), Sagar/Aryan (identity,
kill switch), Vanshika (provenance), Tripti (audit), and Satya/Archit (policy)
without modifying those modules.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import httpx

from gateway.adapters.base import ToolAdapter
from gateway.adapters.http_adapter import HTTPToolAdapter
from gateway.adapters.mcp_adapter import MCPToolAdapter
from gateway.config import GatewaySettings
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch
from policy.opa_client import LocalPolicyEvaluator, OPAPolicyClient, PolicyEvaluator
from provenance.storage import InMemoryProvenanceStore, ProvenanceStore
from registry.agent_registry import AgentRegistry
from registry.allowlist import MCPAllowlist
from registry.manifest_guard import ManifestGuard
from registry.models import Agent, Tool
from registry.registry_guard import RegistryGuard
from registry.tool_registry import ToolRegistry


def build_default_registry_guard() -> RegistryGuard:
    """Populate an in-memory demo RegistryGuard matching ``integration/flow.py``."""
    agents = AgentRegistry()
    tools = ToolRegistry()
    manifests = ManifestGuard()

    agents.register_agent(Agent(agent_id="agent_001", name="Email Assistant"))
    agents.register_agent(Agent(agent_id="agent_002", name="File Assistant"))

    hashes_path = Path(manifests.base_path) / "trusted_hashes.json"
    hashes = json.loads(hashes_path.read_text(encoding="utf-8"))

    for name, server in [("send_email", "email_server"), ("read_file", "file_server")]:
        tools.register_tool(
            Tool(
                tool_name=name,
                server_id=server,
                version="1.0.0",
                manifest_hash=hashes[name],
            )
        )

    return RegistryGuard(agents, tools, MCPAllowlist(), manifests)


@dataclass
class GatewayDependencies:
    """Injectable collaborators used by ``GatewayService``."""

    settings: GatewaySettings
    identity_store: DevelopmentTokenStore
    kill_switch: KillSwitch
    registry_guard: RegistryGuard
    provenance_store: ProvenanceStore
    policy_evaluator: PolicyEvaluator
    mcp_adapter: ToolAdapter
    http_adapter: ToolAdapter
    approval_client: httpx.Client | None = None
    audit_log_path: str | None = None


def create_default_dev_dependencies(
    settings: GatewaySettings | None = None,
) -> GatewayDependencies:
    """Build development-only default dependencies.

    Uses in-memory stubs for identity, kill switch, registry, and provenance,
    plus ``LocalPolicyEvaluator`` unless ``AGENTGATE_OPA_URL`` is configured.
    Adapters start in ``stub_mode=True`` so no external requests are issued.
    """
    cfg = settings or GatewaySettings()

    if cfg.opa_url:
        policy_evaluator: PolicyEvaluator = OPAPolicyClient(opa_url=cfg.opa_url)
    else:
        policy_evaluator = LocalPolicyEvaluator()

    approval_client: httpx.Client | None = None
    if cfg.approval_api_url:
        approval_client = httpx.Client(
            base_url=cfg.approval_api_url.rstrip("/"),
            timeout=5.0,
            trust_env=False,
        )

    return GatewayDependencies(
        settings=cfg,
        identity_store=DevelopmentTokenStore(),
        kill_switch=KillSwitch(),
        registry_guard=build_default_registry_guard(),
        provenance_store=InMemoryProvenanceStore(),
        policy_evaluator=policy_evaluator,
        mcp_adapter=MCPToolAdapter(stub_mode=True, timeout_seconds=cfg.http_adapter_timeout_seconds),
        http_adapter=HTTPToolAdapter(
            stub_mode=True,
            allowed_schemes=cfg.allowed_http_schemes,
            timeout_seconds=cfg.http_adapter_timeout_seconds,
        ),
        approval_client=approval_client,
        audit_log_path=cfg.audit_log_path,
    )
