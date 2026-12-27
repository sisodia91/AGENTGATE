"""Pydantic data models for the AgentGate Policy Engine input and output.

Decision strings intentionally match ``audit.schema.VALID_DECISIONS``:
("allow", "deny", "require_approval").
"""

from datetime import datetime, timezone
from enum import IntEnum
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Decision = Literal["allow", "deny", "require_approval"]

# Known provenance label categories aligned with provenance.models.LabelCategory.
KNOWN_PROVENANCE_CATEGORIES = frozenset(
    {
        "prompt_injection",
        "untrusted_user_input",
        "untrusted_tool_output",
        "external_content",
        "unknown",
    }
)


class RiskTier(IntEnum):
    """Proposed risk tiers (0 = lowest, 3 = highest). Pending project-lead approval."""

    TIER_0_LOW = 0
    TIER_1_MODERATE = 1
    TIER_2_HIGH = 2
    TIER_3_CRITICAL = 3


class RiskFactorInput(BaseModel):
    """Normalized inputs for the five AgentGate risk factors.

    Values are optional so callers can omit unavailable signals; the scorer
    applies explicit conservative defaults (recorded in the breakdown) and
    flags missing factors instead of silently treating them as zero risk.

    Directionality (all normalized to [0.0, 1.0]):
    - ``reversibility_risk``: 0.0 = easily reversible/read-only, 1.0 = irreversible
    - ``blast_radius_risk``: 0.0 = isolated/local single item, 1.0 = org-wide/external
    - ``evidence_confidence``: 1.0 = strong verified evidence, 0.0 = no evidence
      (converted to risk as ``1.0 - evidence_confidence``)
    - ``legal_weight_risk``: 0.0 = no legal/compliance/PII exposure, 1.0 = high legal impact
    - ``input_trust``: 1.0 = fully trusted internal input, 0.0 = untrusted input
      (converted to risk as ``1.0 - input_trust``)
    """

    model_config = ConfigDict(extra="forbid")

    reversibility_risk: float | None = Field(default=None, ge=0.0, le=1.0)
    blast_radius_risk: float | None = Field(default=None, ge=0.0, le=1.0)
    evidence_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    legal_weight_risk: float | None = Field(default=None, ge=0.0, le=1.0)
    input_trust: float | None = Field(default=None, ge=0.0, le=1.0)


class PolicyMetadata(BaseModel):
    """Contextual trust, identity, provenance, and risk metadata sent to policy."""

    model_config = ConfigDict(extra="forbid")

    provenance_labels: list[str] = Field(
        default_factory=list,
        description="Session-level untrusted-content label categories from Provenance.",
    )
    identity_verified: bool = Field(
        default=True,
        description="Defense-in-depth flag confirming agent identity passed verification.",
    )
    kill_switch_active: bool = Field(
        default=False,
        description="Defense-in-depth flag indicating an individual or global kill switch stop.",
    )
    registry_verified: bool = Field(
        default=True,
        description="Defense-in-depth flag confirming registry, allowlist, and manifest checks passed.",
    )
    server_id: str | None = Field(default=None, max_length=128)
    tool_version: str | None = Field(default=None, max_length=64)
    tool_registered: bool = True
    is_external_action: bool = Field(
        default=False,
        description="True when the tool sends data or performs effects outside the local trust boundary.",
    )
    risk_factors: RiskFactorInput = Field(default_factory=RiskFactorInput)
    request_id: str | None = Field(default=None, max_length=128)
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    extra: dict[str, Any] = Field(
        default_factory=dict,
        description="Non-secret supplementary metadata (must never contain credentials or tokens).",
    )


class PolicyInput(BaseModel):
    """Input document sent to OPA (``input``) or the local development evaluator."""

    model_config = ConfigDict(extra="forbid")

    agent_id: str = Field(min_length=1, max_length=128)
    tool: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    session_id: str = Field(min_length=1, max_length=128)
    metadata: PolicyMetadata = Field(default_factory=PolicyMetadata)

    def to_opa_input(self) -> dict[str, Any]:
        """Serialize to a JSON-safe dict suitable for OPA ``POST /v1/data/...``."""
        return {"input": self.model_dump(mode="json")}


class RiskFactorBreakdown(BaseModel):
    """Transparent per-factor risk score and weighted contribution."""

    model_config = ConfigDict(extra="forbid")

    factor: str
    raw_value: float | None = None
    risk_score: float = Field(ge=0.0, le=1.0)
    weight: float = Field(ge=0.0, le=1.0)
    weighted_contribution: float = Field(ge=0.0, le=1.0)
    used_default: bool = False
    note: str = ""


class PolicyDecision(BaseModel):
    """Structured output returned by the AgentGate Policy Engine."""

    model_config = ConfigDict(extra="forbid")

    decision: Decision
    reason: str = Field(min_length=1)
    risk_tier: RiskTier
    risk_score: float | None = Field(default=None, ge=0.0, le=1.0)
    matched_rules: list[str] = Field(default_factory=list)
    hard_override: bool = False
    hard_override_reason: str | None = None
    factor_breakdown: list[RiskFactorBreakdown] = Field(default_factory=list)
    missing_factors: list[str] = Field(default_factory=list)
    config_status: str = Field(
        default="PROPOSED_PENDING_PROJECT_LEAD_APPROVAL",
        description="Marks whether weights and thresholds have been approved.",
    )
    evaluator_mode: str = Field(
        default="local_dev_fallback",
        description="'opa' when decided by live OPA, or 'local_dev_fallback' when using Python dev evaluator.",
    )
    requires_approval_reason: str | None = None
    open_decisions: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_override_fields(self) -> "PolicyDecision":
        if self.hard_override and not self.hard_override_reason:
            self.hard_override_reason = self.reason
        if self.decision == "require_approval" and not self.requires_approval_reason:
            self.requires_approval_reason = self.reason
        return self
