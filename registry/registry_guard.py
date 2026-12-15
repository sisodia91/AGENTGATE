from registry.agent_registry import AgentRegistry
from registry.tool_registry import ToolRegistry
from registry.allowlist import MCPAllowlist
from registry.manifest_guard import ManifestGuard


class RegistryGuard:

    def __init__(
        self,
        agent_registry: AgentRegistry,
        tool_registry: ToolRegistry,
        allowlist: MCPAllowlist,
        manifest_guard: ManifestGuard
    ):
        self.agent_registry = agent_registry
        self.tool_registry = tool_registry
        self.allowlist = allowlist
        self.manifest_guard = manifest_guard

    def verify_tool_request(
        self,
        agent_id: str,
        tool_name: str,
        endpoint: str,
        manifest: dict
    ):

        # Check 1: Agent verification
        if not self.agent_registry.is_agent_active(agent_id):
            return {
                "verified": False,
                "reason": "Unknown or inactive agent"
            }

        # Check 2: Tool verification
        tool = self.tool_registry.get_tool(tool_name)

        if tool is None or not tool.is_active:
            return {
                "verified": False,
                "reason": "Unknown or inactive tool"
            }

        # Check 3: MCP server verification
        if not self.allowlist.is_server_allowed(
            tool.server_id,
            endpoint
        ):
            return {
                "verified": False,
                "reason": "Untrusted or inactive MCP server"
            }

        # Check 4: Manifest validation
        if not self.manifest_guard.validate_manifest(manifest):
            return {
                "verified": False,
                "reason": "Invalid manifest structure"
            }

        # Check 5: Manifest metadata verification
        if (
            manifest["tool_name"] != tool.tool_name
            or manifest["server_id"] != tool.server_id
            or manifest["version"] != tool.version
        ):
            return {
                "verified": False,
                "reason": "Manifest metadata mismatch"
            }

        # Check 6: SHA-256 verification
        if not self.manifest_guard.verify_manifest(
            manifest,
            tool.manifest_hash
        ):
            return {
                "verified": False,
                "reason": "Manifest integrity verification failed"
            }

        return {
            "verified": True,
            "reason": "All registry security checks passed"
        }