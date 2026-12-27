"""AgentGate Gateway and MCP Communication module.

Phase One owner: Ajith / Archit (arcgod-design).
Note: Development defaults use in-memory stubs for identity, kill switch,
registry, provenance, and the Policy Engine local fallback unless configured
with live services. No external tools are executed by default.
"""

from gateway.app import app, create_app
from gateway.config import GatewaySettings
from gateway.dependencies import GatewayDependencies, create_default_dev_dependencies
from gateway.models import (
    AdapterStatus,
    ErrorResponse,
    GatewayHealthResponse,
    ToolCallDecision,
    ToolCallRequest,
    ToolSummary,
)
from gateway.service import GatewayResult, GatewayService

__all__ = [
    "AdapterStatus",
    "ErrorResponse",
    "GatewayDependencies",
    "GatewayHealthResponse",
    "GatewayResult",
    "GatewayService",
    "GatewaySettings",
    "ToolCallDecision",
    "ToolCallRequest",
    "ToolSummary",
    "app",
    "create_app",
    "create_default_dev_dependencies",
]
