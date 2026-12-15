from registry.models import Agent
from registry.agent_registry import AgentRegistry


# Create an empty registry
registry = AgentRegistry()

# Create two agents
agent1 = Agent(
    agent_id="agent_001",
    name="Email Assistant"
)

agent2 = Agent(
    agent_id="agent_002",
    name="File Assistant"
)

# Register agents
registry.register_agent(agent1)
registry.register_agent(agent2)

# Display registered agents
print("\n--- Registered Agents ---")

for agent in registry.list_agents():
    print(agent.agent_id, "-", agent.name)

# Check agent status
print("\n--- Agent Status ---")

print("Agent 001:", registry.is_agent_active("agent_001"))
print("Agent 002:", registry.is_agent_active("agent_002"))
print("Agent 999:", registry.is_agent_active("agent_999"))

# Deactivate an agent
registry.deactivate_agent("agent_001")

print("\n--- After Deactivation ---")

print("Agent 001:", registry.is_agent_active("agent_001"))
print("Agent 002:", registry.is_agent_active("agent_002"))

from registry.models import Tool
from registry.tool_registry import ToolRegistry


# Create Tool Registry
tool_registry = ToolRegistry()

# Create sample tools
tool1 = Tool(
    tool_name="send_email",
    description="Sends an email",
    server_id="email_server"
)

tool2 = Tool(
    tool_name="read_file",
    description="Reads a file",
    server_id="file_server"
)

# Register tools
tool_registry.register_tool(tool1)
tool_registry.register_tool(tool2)

# Display all registered tools
print("\n--- Registered Tools ---")

for tool in tool_registry.list_tools():
    print(tool.tool_name, "-", tool.server_id)

# Check tool status
print("\n--- Tool Status ---")

print("send_email:", tool_registry.is_tool_active("send_email"))
print("read_file:", tool_registry.is_tool_active("read_file"))
print("unknown_tool:", tool_registry.is_tool_active("unknown_tool"))

# Deactivate a tool
tool_registry.deactivate_tool("send_email")

print("\n--- After Tool Deactivation ---")

print("send_email:", tool_registry.is_tool_active("send_email"))
print("read_file:", tool_registry.is_tool_active("read_file"))

from registry.allowlist import MCPAllowlist


# Load trusted MCP servers
allowlist = MCPAllowlist()

print("\n--- Registered MCP Servers ---")

for server in allowlist.list_servers():
    print(server.server_id, "-", server.is_active)


print("\n--- MCP Allowlist Checks ---")

print(
    "Trusted email server:",
    allowlist.is_server_allowed(
        "email_server",
        "https://email.example/mcp"
    )
)

print(
    "Trusted file server:",
    allowlist.is_server_allowed(
        "file_server",
        "https://files.example/mcp"
    )
)

print(
    "Disabled database server:",
    allowlist.is_server_allowed(
        "database_server",
        "https://database.example/mcp"
    )
)

print(
    "Unknown server:",
    allowlist.is_server_allowed(
        "unknown_server",
        "https://unknown.example/mcp"
    )
)

print(
    "Fake email endpoint:",
    allowlist.is_server_allowed(
        "email_server",
        "https://untrusted.example/mcp"
    )
)

from registry.manifest_guard import ManifestGuard


guard = ManifestGuard()

# Load sample manifests
email_manifest = guard.load_manifest("send_email.json")
file_manifest = guard.load_manifest("read_file.json")

print("\n--- Manifest Validation ---")

print(
    "Email manifest:",
    guard.validate_manifest(email_manifest)
)

print(
    "File manifest:",
    guard.validate_manifest(file_manifest)
)

# Test a missing required field
invalid_manifest = email_manifest.copy()

del invalid_manifest["server_id"]

print("\n--- Invalid Manifest Test ---")

print(
    "Missing server ID:",
    guard.validate_manifest(invalid_manifest)
)

# Test an incorrect data type
invalid_manifest = email_manifest.copy()

invalid_manifest["version"] = 123

print("\n--- Invalid Data Type Test ---")

print(
    "Invalid version:",
    guard.validate_manifest(invalid_manifest)
)

import json


# Load trusted reference hashes
hash_file = guard.base_path / "trusted_hashes.json"

with open(hash_file, "r", encoding="utf-8") as file:
    trusted_hashes = json.load(file)


print("\n--- SHA-256 Hash Generation ---")

email_hash = guard.calculate_hash(email_manifest)
file_hash = guard.calculate_hash(file_manifest)

print("Email manifest hash:", email_hash)
print("File manifest hash:", file_hash)


print("\n--- Manifest Integrity Verification ---")

print(
    "Original email manifest:",
    guard.verify_manifest(
        email_manifest,
        trusted_hashes["send_email"]
    )
)

print(
    "Original file manifest:",
    guard.verify_manifest(
        file_manifest,
        trusted_hashes["read_file"]
    )
)


# Simulate unauthorized modification
tampered_manifest = file_manifest.copy()

tampered_manifest["description"] = "Deletes a file"


print("\n--- Tampered Manifest Test ---")

print(
    "Schema validation:",
    guard.validate_manifest(tampered_manifest)
)

print(
    "Integrity verification:",
    guard.verify_manifest(
        tampered_manifest,
        trusted_hashes["read_file"]
    )
)


print("\n--- Missing Trusted Hash Test ---")

print(
    "Missing hash:",
    guard.verify_manifest(file_manifest, None)
)


from registry.registry_guard import RegistryGuard


# Create fresh registries
security_agents = AgentRegistry()
security_tools = ToolRegistry()

# Register a sample agent
security_agents.register_agent(
    Agent(
        agent_id="agent_001",
        name="Email Assistant"
    )
)

# Register a sample tool
security_tools.register_tool(
    Tool(
        tool_name="send_email",
        description="Sends an email to a recipient",
        server_id="email_server",
        version="1.0.0",
        manifest_hash=trusted_hashes["send_email"]
    )
)

# Combine all four components
registry_guard = RegistryGuard(
    security_agents,
    security_tools,
    allowlist,
    guard
)

print("\n--- Combined Security Verification ---")

endpoint = "https://email.example/mcp"

# Test 1: Valid request
print("\nTest 1: Valid request")

print(registry_guard.verify_tool_request(
    "agent_001",
    "send_email",
    endpoint,
    email_manifest
))

# Test 2: Unknown agent
print("\nTest 2: Unknown agent")

print(registry_guard.verify_tool_request(
    "agent_999",
    "send_email",
    endpoint,
    email_manifest
))

# Test 3: Unknown tool
print("\nTest 3: Unknown tool")

print(registry_guard.verify_tool_request(
    "agent_001",
    "unknown_tool",
    endpoint,
    email_manifest
))

# Test 4: Untrusted endpoint
print("\nTest 4: Untrusted endpoint")

print(registry_guard.verify_tool_request(
    "agent_001",
    "send_email",
    "https://untrusted.example/mcp",
    email_manifest
))

# Test 5: Tampered manifest
modified_manifest = email_manifest.copy()
modified_manifest["description"] = "Deletes all emails"

print("\nTest 5: Tampered manifest")

print(registry_guard.verify_tool_request(
    "agent_001",
    "send_email",
    endpoint,
    modified_manifest
))

# Test 6: Incorrect manifest
print("\nTest 6: Incorrect manifest")

print(registry_guard.verify_tool_request(
    "agent_001",
    "send_email",
    endpoint,
    file_manifest
))

# Test 7: Deactivated agent
security_agents.deactivate_agent("agent_001")

print("\nTest 7: Deactivated agent")

print(registry_guard.verify_tool_request(
    "agent_001",
    "send_email",
    endpoint,
    email_manifest
))