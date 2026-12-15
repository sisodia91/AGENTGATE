import json
import pytest

from registry.models import Agent, Tool
from registry.agent_registry import AgentRegistry
from registry.tool_registry import ToolRegistry
from registry.allowlist import MCPAllowlist
from registry.manifest_guard import ManifestGuard
from registry.registry_guard import RegistryGuard


@pytest.fixture
def setup_registry():

    agents = AgentRegistry()
    tools = ToolRegistry()
    allowlist = MCPAllowlist()
    guard = ManifestGuard()

    manifest = guard.load_manifest("send_email.json")

    hash_path = guard.base_path / "trusted_hashes.json"

    with open(hash_path, "r", encoding="utf-8") as file:
        trusted_hashes = json.load(file)

    agents.register_agent(
        Agent(
            agent_id="agent_001",
            name="Email Assistant"
        )
    )

    tools.register_tool(
        Tool(
            tool_name="send_email",
            server_id="email_server",
            version="1.0.0",
            manifest_hash=trusted_hashes["send_email"]
        )
    )

    registry_guard = RegistryGuard(
        agents,
        tools,
        allowlist,
        guard
    )

    return registry_guard, manifest

    # Test 1: Valid request
def test_valid_request(setup_registry):
    guard, manifest = setup_registry

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is True


# Test 2: Unknown agent
def test_unknown_agent(setup_registry):
    guard, manifest = setup_registry

    result = guard.verify_tool_request(
        "agent_999",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Unknown or inactive agent"


# Test 3: Inactive agent
def test_inactive_agent(setup_registry):
    guard, manifest = setup_registry

    guard.agent_registry.deactivate_agent("agent_001")

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False


# Test 4: Unknown tool
def test_unknown_tool(setup_registry):
    guard, manifest = setup_registry

    result = guard.verify_tool_request(
        "agent_001",
        "unknown_tool",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Unknown or inactive tool"


# Test 5: Inactive tool
def test_inactive_tool(setup_registry):
    guard, manifest = setup_registry

    guard.tool_registry.deactivate_tool("send_email")

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False


# Test 6: Untrusted endpoint
def test_untrusted_endpoint(setup_registry):
    guard, manifest = setup_registry

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://untrusted.example/mcp",
        manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Untrusted or inactive MCP server"


# Test 7: Disabled MCP server
def test_disabled_server(setup_registry):
    guard, manifest = setup_registry

    server = guard.allowlist.get_server("email_server")
    server.is_active = False

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False


# Test 8: Invalid manifest structure
def test_invalid_manifest(setup_registry):
    guard, manifest = setup_registry

    del manifest["server_id"]

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Invalid manifest structure"


# Test 9: Incorrect tool manifest
def test_incorrect_manifest(setup_registry):
    guard, manifest = setup_registry

    wrong_manifest = guard.manifest_guard.load_manifest(
        "read_file.json"
    )

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        wrong_manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Manifest metadata mismatch"


# Test 10: Tampered manifest
def test_tampered_manifest(setup_registry):
    guard, manifest = setup_registry

    manifest["description"] = "Deletes all emails"

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Manifest integrity verification failed"


# Test 11: Missing trusted hash
def test_missing_trusted_hash(setup_registry):
    guard, manifest = setup_registry

    tool = guard.tool_registry.get_tool("send_email")
    tool.manifest_hash = None

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False


# Test 12: Version mismatch
def test_version_mismatch(setup_registry):
    guard, manifest = setup_registry

    manifest["version"] = "2.0.0"

    result = guard.verify_tool_request(
        "agent_001",
        "send_email",
        "https://email.example/mcp",
        manifest
    )

    assert result["verified"] is False
    assert result["reason"] == "Manifest metadata mismatch"