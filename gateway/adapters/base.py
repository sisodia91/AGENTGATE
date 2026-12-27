"""Shared contracts and fail-closed allow-decision gate for tool adapters.

Per ``identity/credential_security.md``:
- Tool credentials must NEVER be returned to agents or logged.
- Credentials may ONLY be retrieved after an explicit final ``allow`` decision.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class AdapterExecutionError(Exception):
    """Raised when a tool adapter rejects or fails to execute a call."""


class UnauthorizedExecutionError(AdapterExecutionError):
    """Raised if an adapter is invoked without an explicit final ``allow`` decision."""


class CredentialProvider(Protocol):
    """Optional post-allow credential lookup contract (Vault/OpenBao placeholder).

    Phase One provides NO real secret store implementation. Implementations must
    scope credentials strictly to the permitted tool call and must never return
    secrets back to the requesting agent.
    """

    def get_headers(self, tool_name: str, server_id: str) -> dict[str, str]:
        ...


@dataclass(frozen=True)
class AdapterCallRequest:
    """Validated call passed to an MCP or HTTP adapter after Gateway approval."""

    request_id: str
    agent_id: str
    session_id: str
    tool_name: str
    server_id: str
    endpoint: str
    arguments: dict[str, Any] = field(default_factory=dict)
    decision: str = "deny"


@dataclass(frozen=True)
class AdapterCallResult:
    """Sanitized result returned from a tool adapter (must never contain secrets)."""

    adapter_type: str
    tool_name: str
    status: str
    output: dict[str, Any] = field(default_factory=dict)
    is_stub: bool = False


class ToolAdapter(Protocol):
    """Common interface implemented by HTTP and MCP tool-call adapters."""

    adapter_type: str

    async def execute(self, call: AdapterCallRequest) -> AdapterCallResult:
        ...


def require_allow_decision(call: AdapterCallRequest) -> None:
    """Fail-closed guard ensuring adapters execute ONLY after final ``allow``."""
    if call.decision != "allow":
        raise UnauthorizedExecutionError(
            f"Refusing to execute '{call.tool_name}': final decision is '{call.decision}', not 'allow'"
        )
