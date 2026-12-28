"""Start the development gateway on loopback with one short-lived demo identity."""
from contextlib import ExitStack
import os
from uuid import uuid4

import httpx
import uvicorn

from gateway.adapters import simulation_adapter
from gateway.app import GatewayDependencies, create_app
from identity.auth import DevelopmentTokenStore
from identity.kill_switch import KillSwitch
from integration.demo import manual
from integration.flow import sample_guard
from policy.engine import LocalPolicyEvaluator, OPAPolicyClient
from provenance.config import configured_store


def main():
    agent = "agent_001"
    identity = DevelopmentTokenStore()
    session = str(uuid4())
    with ExitStack() as stack:
        def client(url):
            return stack.enter_context(httpx.Client(base_url=url, timeout=5, trust_env=False))

        opa_url = os.getenv("AGENTGATE_OPA_URL")
        policy = OPAPolicyClient(client(opa_url)) if opa_url else LocalPolicyEvaluator()
        transport = os.getenv("AGENTGATE_TOOL_TRANSPORT", "mcp")
        simulation_adapter(transport)  # Validate the setting at startup.
        deps = GatewayDependencies(
            sample_guard(), identity, KillSwitch(), configured_store(),
            client("http://127.0.0.1:8001"), policy, manual,
            "gateway-audit.jsonl", {session: agent}, transport,
        )
        print("Local development only. Use POST /v1/tool-calls at http://127.0.0.1:8000/docs")
        print("agent_id:", agent, "| session_id:", session, flush=True)
        print("Local demo token:", identity.issue_token(agent, "local-demo", 900), flush=True)
        uvicorn.run(create_app(deps), host="127.0.0.1", port=8000, access_log=False)


if __name__ == "__main__":
    main()
