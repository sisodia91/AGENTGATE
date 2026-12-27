"""Tool-call adapter foundations for MCP and HTTP communication."""

from gateway.adapters.base import (
    AdapterCallRequest,
    AdapterCallResult,
    AdapterExecutionError,
    CredentialProvider,
    ToolAdapter,
    UnauthorizedExecutionError,
    require_allow_decision,
)
from gateway.adapters.http_adapter import HTTPToolAdapter
from gateway.adapters.mcp_adapter import MCPServerConfig, MCPToolAdapter, list_supported_transports

__all__ = [
    "AdapterCallRequest",
    "AdapterCallResult",
    "AdapterExecutionError",
    "CredentialProvider",
    "HTTPToolAdapter",
    "MCPServerConfig",
    "MCPToolAdapter",
    "ToolAdapter",
    "UnauthorizedExecutionError",
    "list_supported_transports",
    "require_allow_decision",
]
