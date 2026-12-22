# Credential Security Design

## Objective

Protect tool credentials such as API keys, access tokens
and database passwords from exposure to AI agents.

## Phase One Approach

Credential handling is documented as a design.
The development demo does not retrieve real credentials
or execute external tools.

## Proposed Credential Flow

1. The agent submits a tool request.
2. The gateway authenticates the agent.
3. The kill switch checks whether the agent is blocked.
4. Registry Guard validates the requested tool.
5. Provenance information is retrieved.
6. The policy engine evaluates the request.
7. Human approval is obtained when required.
8. The gateway confirms a final allow decision and
   rechecks relevant security conditions.
9. The trusted tool adapter retrieves the minimum
   required credential from the credential store.
10. The adapter executes the permitted action.
11. The outcome is recorded in the audit log.

## Credential Protection Rules

- Agents must never receive tool secrets.
- Credentials must never be hardcoded in source code.
- Secrets must never be committed to GitHub.
- Credentials must never be included in manifests,
  request arguments, approval evidence or audit logs.
- Credentials must only be retrieved after a valid
  final allow decision.
- Pending, denied and timed-out requests must not
  receive credentials.
- Tool credentials must be scoped to the permitted action.
- Credential rotation and revocation must be supported
  by the production design.

## Proposed Production Technologies

- Vault or OpenBao for protected credential storage.
- Keycloak and OIDC for agent identity and authentication.

These services are planned integrations and are not
currently connected to the Phase One development stub.

## Example

An agent requests the send_email tool.

If the request is approved, the trusted email adapter
retrieves the required credential internally.

The agent receives only the permitted execution result.
The credential is never returned to the agent.

## Current Limitations

Real credential retrieval, injection, rotation and
external tool execution have not yet been implemented.