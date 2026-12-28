# AgentGate — Identity and Credential Security

## Overview

This module provides a Phase One development proof of concept
for agent authentication, kill-switch management and credential
security design.

Assigned module scope: Sagar.
Interim implementation and integration: Aryan.

## Module Structure

| File | Responsibility |
|---|---|
| models.py | Agent identity data model |
| auth.py | Development token issuance and validation |
| kill_switch.py | Individual and global agent blocking |
| credential_security.md | Credential handling design |
| demo.py | Independent identity demonstration |

## Authentication

The development authentication service validates:

- Token availability
- Token validity
- Token expiration
- Agent identity matching

Development tokens are generated using Python's secrets module.
Token hashes and associated identities are held in memory.

The production design will use Keycloak and OIDC.
The development token issuer must not be exposed as a public
authentication endpoint.

## Kill Switch

The kill switch supports:

- Stopping an individual agent.
- Resuming an individual agent.
- Stopping all agents.
- Removing the global stop state.

These operations are intended for trusted administrators,
separate from the normal agent request interface.

Removing a global stop does not remove individual stop states.

The current implementation is process-local. It does not
persist stop states across restarts or cancel running actions.

## Credential Security

Refer to credential_security.md for the proposed secure
credential retrieval and injection workflow.

Vault or OpenBao integration is planned.
No real tool credentials are retrieved by the demonstration.

## Integration Flow

1. Authenticate the requesting agent.
2. Check the kill-switch state.
3. Verify the registry and manifest.
4. Retrieve provenance information.
5. Evaluate temporary policy rules.
6. Obtain human approval when required.
7. Recheck authentication, kill-switch, registry and provenance.
8. Record the final decision in the audit log.

## Run the Demo

```cmd
python -m identity.demo
```

## Run Unit Tests

```cmd
python -m pytest tests/unit/identity -v
```

This suite covers token validation, expiry, identity binding, and agent/global stops.

## Run Integration Tests

```cmd
python -m pytest tests/integration/test_four_modules.py -v
```

The integration suite includes changes during human review and unavailable dependencies.

## Remaining Integration Requirements

- The local Gateway calls this identity service and checks stops before and after review.
- The operator interface proposal is in [kill_switch_interface.md](kill_switch_interface.md).
- Integrate Keycloak/OIDC authentication.
- Introduce persistent, authenticated kill-switch management.
- Integrate Vault or OpenBao.
- Test credential injection and actual tool execution.

## Status

Phase One identity proof of concept implemented.
Credential security design documented.
Unit tests and development integration completed.