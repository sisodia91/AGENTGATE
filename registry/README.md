# AgentGate — Registry and Manifest Guard

**Developer:** Aryan
**Language:** Python 3.12.10
**Status:** Individual development and unit testing completed

## Overview

The Registry and Manifest Guard module provides security
verification for AI agents, tools, and MCP servers before
tool execution proceeds.

## Features

- Agent registration and management
- Tool registration and management
- Trusted MCP server allowlist
- JSON Schema-based manifest validation
- SHA-256 manifest hashing
- Manifest tampering detection
- Combined registry security verification
- CycloneDX SBOM generation
- Automated unit testing

## File Structure

| File | Purpose |
|---|---|
| models.py | Defines data models |
| agent_registry.py | Manages AI agents |
| tool_registry.py | Manages registered tools |
| allowlist.py | Verifies trusted MCP servers |
| allowlist.json | Stores trusted server configuration |
| manifest_schema.json | Defines manifest validation rules |
| manifest_guard.py | Validates manifests and verifies hashes |
| trusted_hashes.json | Stores trusted reference hashes |
| registry_guard.py | Combines all registry security checks |
| manifests/ | Contains sample tool manifests |
| demo.py | Demonstrates module functionality |
| sbom.json | Software Bill of Materials |
| requirements.txt | Python dependencies |

## Security Verification Flow

1. Verify that the agent is registered and active.
2. Verify that the tool is registered and active.
3. Verify the trusted MCP server and endpoint.
4. Validate the manifest structure.
5. Verify manifest metadata.
6. Verify SHA-256 manifest integrity.
7. Return the verification result and reason.

## Installation

Run from the AGENTGATE project root:

```bash
python -m pip install -r registry/requirements.txt
```

## Run Demonstration

```bash
python -m registry.demo
```

## Run Automated Tests

```bash
python -m pytest tests/unit -v
```

## Testing Results

| Component | Passed |
|---|---:|
| Agent Registry | 7 |
| Tool Registry | 7 |
| MCP Allowlist | 9 |
| Manifest Guard | 15 |
| Combined Registry Guard | 12 |
| Total | 50 |

All 50 unit tests passed in 2.54 seconds.

## SBOM

- Format: CycloneDX
- Specification: 1.6
- Components: 38

## Integration Interface

RegistryGuard.verify_tool_request(
    agent_id, tool_name, endpoint, manifest
)

Returns a verification status and reason.

## Current Limitations

- Registry records are stored in memory.
- Sample MCP endpoints are used.
- Trusted hashes require secure storage.
- Production-level security has not been established.
- Team integration and combined system testing are pending.

## Next Phase

Integrate the Registry and Manifest Guard with the Gateway
and other AgentGate security modules.