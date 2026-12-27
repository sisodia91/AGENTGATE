"""Pydantic request, decision, and error models for the AgentGate Gateway."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from policy.schemas import Decision, RiskFactorInput


class ToolCallRequest(BaseModel):
    """Incoming AI agent tool-call request submitted to ``POST /v1/tool-calls``."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str = Field(min_length=1, max_length=128)
    endpoint: str | None = Field(
        default=None,
        max_length=512,
        description="Optional MCP/HTTP endpoint; resolved from registry allowlist if omitted.",
    )
    manifest: dict[str, Any] | None = Field(
        default=None,
        description="Optional tool manifest dictionary for RegistryGuard SHA-256 verification.",
    )
    risk_factors: RiskFactorInput | None = Field(
        default=None,
        description="Optional normalized 5-factor risk hints forwarded to the Policy Engine.",
    )
    metadata: dict[str, Any] = Field(
        default_factory=dict,
        description="Non-secret supplementary context. Never include tokens, passwords, or API keys.",
    )

    @field_validator("agent_id", "tool_name", "session_id")
    @classmethod
    def _reject_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Field must not be blank or whitespace-only")
        return stripped

    @field_validator("endpoint")
    @classmethod
    def _strip_endpoint(cls, value: str | None) -> str | None:
        if value is None:
            return None
        stripped = value.strip()
        if not stripped:
            raise ValueError("endpoint must not be blank when provided")
        return stripped


class ToolCallDecision(BaseModel):
    """Structured security decision returned for every evaluated tool request."""

    model_config = ConfigDict(extra="forbid")

    request_id: str
    session_id: str
    agent_id: str
    tool_name: str
    decision: Decision
    reason: str
    error_code: str | None = None
    risk_tier: int | None = Field(default=None, ge=0, le=3)
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    provenance_labels: list[str] = Field(default_factory=list)
    matched_rules: list[str] = Field(default_factory=list)
    policy_evaluator_mode: str | None = None
    policy_config_status: str | None = None
    approval_id: str | None = None
    approval_status: str | None = None
    audit_hash: str | None = None
    tool_executed: bool = False
    execution_result: dict[str, Any] | None = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ErrorResponse(BaseModel):
    """Structured error response returned on validation, routing, or server failures."""

    model_config = ConfigDict(extra="forbid")

    error_code: str
    message: str
    request_id: str
    details: list[dict[str, Any]] = Field(default_factory=list)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ToolSummary(BaseModel):
    """Read-only summary of a registered tool exposed on ``GET /tools``."""

    model_config = ConfigDict(extra="forbid")

    tool_name: str
    server_id: str
    version: str
    description: str = ""
    is_active: bool = True
    endpoint: str | None = None


class AdapterStatus(BaseModel):
    """Read-only status metadata for configured tool-call adapters."""

    model_config = ConfigDict(extra="forbid")

    name: str
    protocol: Literal["mcp", "http"]
    status: Literal["foundation_stub", "configured"]
    description: str


class GatewayHealthResponse(BaseModel):
    """Response model for ``GET /health``."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["healthy", "degraded"]
    service: str
    version: str
    environment: str
    auth_required: bool
    policy_mode: str
    execute_tools_on_allow: bool
    registered_tools: int
    notes: list[str] = Field(default_factory=list)
