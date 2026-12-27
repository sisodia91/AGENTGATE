"""Transparent 5-factor risk scorer for AgentGate.

All weights, thresholds, and fallback defaults are loaded from
``policy/scoring_config.json`` and explicitly flagged as
``PROPOSED_PENDING_PROJECT_LEAD_APPROVAL`` until approved by the project lead.
"""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, model_validator

from policy.schemas import (
    Decision,
    PolicyMetadata,
    RiskFactorBreakdown,
    RiskFactorInput,
    RiskTier,
)

CONFIG_STATUS_PROPOSED = "PROPOSED_PENDING_PROJECT_LEAD_APPROVAL"
DEFAULT_CONFIG_PATH = Path(__file__).parent / "scoring_config.json"

REQUIRED_FACTORS = (
    "reversibility",
    "blast_radius",
    "evidence_confidence",
    "legal_weight",
    "input_trust",
)


class TierThresholds(BaseModel):
    """Monotonic lower bounds on [0.0, 1.0] mapping composite risk score to tiers."""

    model_config = ConfigDict(extra="forbid")

    tier_1_min: float = Field(gt=0.0, lt=1.0)
    tier_2_min: float = Field(gt=0.0, lt=1.0)
    tier_3_min: float = Field(gt=0.0, le=1.0)

    @model_validator(mode="after")
    def _validate_order(self) -> "TierThresholds":
        if not (self.tier_1_min < self.tier_2_min < self.tier_3_min):
            raise ValueError(
                "Tier thresholds must strictly increase: tier_1_min < tier_2_min < tier_3_min"
            )
        return self


class ToolPolicyBaseline(BaseModel):
    """Baseline policy metadata for a known demonstration tool."""

    model_config = ConfigDict(extra="forbid")

    is_external_action: bool = False
    baseline_risk_factors: RiskFactorInput = Field(default_factory=RiskFactorInput)
    always_require_approval: bool = False
    require_approval_on_any_taint: bool = True


class ScoringConfig(BaseModel):
    """Validated scoring configuration (proposed pending project-lead approval)."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    warning: str = Field(default="", alias="_warning")
    config_version: str
    status: str = CONFIG_STATUS_PROPOSED
    weights: dict[str, float]
    tier_thresholds: TierThresholds
    tier_decisions: dict[str, Decision]
    missing_factor_risk_defaults: dict[str, float]
    provenance_input_trust_caps: dict[str, float] = Field(default_factory=dict)
    known_tools: dict[str, ToolPolicyBaseline] = Field(default_factory=dict)
    hard_override_labels: list[str] = Field(default_factory=list)
    taint_labels_forcing_approval: list[str] = Field(default_factory=list)
    open_decisions: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_factors_and_weights(self) -> "ScoringConfig":
        if set(self.weights.keys()) != set(REQUIRED_FACTORS):
            raise ValueError(
                f"weights must contain exactly {REQUIRED_FACTORS}, got {sorted(self.weights.keys())}"
            )
        if any(w < 0.0 or w > 1.0 for w in self.weights.values()):
            raise ValueError("Each factor weight must be in [0.0, 1.0]")
        total = sum(self.weights.values())
        if not math.isclose(total, 1.0, rel_tol=1e-6, abs_tol=1e-6):
            raise ValueError(f"Factor weights must sum to 1.0, got {total:.6f}")

        if set(self.missing_factor_risk_defaults.keys()) != set(REQUIRED_FACTORS):
            raise ValueError(
                f"missing_factor_risk_defaults must contain exactly {REQUIRED_FACTORS}"
            )
        if any(v < 0.0 or v > 1.0 for v in self.missing_factor_risk_defaults.values()):
            raise ValueError("Missing-factor risk defaults must be in [0.0, 1.0]")

        expected_tiers = {"0", "1", "2", "3"}
        if set(self.tier_decisions.keys()) != expected_tiers:
            raise ValueError("tier_decisions must define keys '0', '1', '2', and '3'")
        return self


def load_scoring_config(path: Path | str | None = None) -> ScoringConfig:
    """Load and validate a scoring configuration JSON file."""
    config_path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    raw = json.loads(config_path.read_text(encoding="utf-8"))
    return ScoringConfig.model_validate(raw)


class ScoringResult(BaseModel):
    """Aggregate result returned by ``RiskScorer.score``."""

    model_config = ConfigDict(extra="forbid")

    risk_score: float = Field(ge=0.0, le=1.0)
    risk_tier: RiskTier
    suggested_decision: Decision
    breakdown: list[RiskFactorBreakdown]
    missing_factors: list[str]
    config_status: str
    open_decisions: list[str]


class RiskScorer:
    """Transparent, explainable five-factor risk scorer."""

    def __init__(self, config: ScoringConfig | None = None) -> None:
        self.config = config or load_scoring_config()

    def _effective_factors(
        self,
        tool_name: str,
        metadata: PolicyMetadata,
    ) -> tuple[RiskFactorInput, dict[str, Any]]:
        """Merge explicit caller signals with known-tool baselines and provenance caps."""
        provided = metadata.risk_factors
        baseline_cfg = self.config.known_tools.get(tool_name)
        baseline = baseline_cfg.baseline_risk_factors if baseline_cfg else RiskFactorInput()

        def pick(field_name: str) -> float | None:
            val = getattr(provided, field_name)
            if val is not None:
                return val
            return getattr(baseline, field_name)

        rev = pick("reversibility_risk")
        blast = pick("blast_radius_risk")
        conf = pick("evidence_confidence")
        legal = pick("legal_weight_risk")
        trust = pick("input_trust")

        notes: dict[str, str] = {}
        # Cap input_trust based on worst provenance label present in session.
        for label in metadata.provenance_labels:
            if label in self.config.provenance_input_trust_caps:
                cap = self.config.provenance_input_trust_caps[label]
                if trust is None or cap < trust:
                    trust = cap
                    notes["input_trust"] = f"Capped at {cap:.2f} by provenance label '{label}'"

        return (
            RiskFactorInput(
                reversibility_risk=rev,
                blast_radius_risk=blast,
                evidence_confidence=conf,
                legal_weight_risk=legal,
                input_trust=trust,
            ),
            notes,
        )

    def tier_for_score(self, score: float) -> RiskTier:
        t = self.config.tier_thresholds
        if score >= t.tier_3_min:
            return RiskTier.TIER_3_CRITICAL
        if score >= t.tier_2_min:
            return RiskTier.TIER_2_HIGH
        if score >= t.tier_1_min:
            return RiskTier.TIER_1_MODERATE
        return RiskTier.TIER_0_LOW

    def score(self, tool_name: str, metadata: PolicyMetadata) -> ScoringResult:
        factors, notes = self._effective_factors(tool_name, metadata)
        breakdown: list[RiskFactorBreakdown] = []
        missing_factors: list[str] = []

        factor_specs = (
            ("reversibility", factors.reversibility_risk, False),
            ("blast_radius", factors.blast_radius_risk, False),
            ("evidence_confidence", factors.evidence_confidence, True),
            ("legal_weight", factors.legal_weight_risk, False),
            ("input_trust", factors.input_trust, True),
        )

        total_score = 0.0
        for name, raw_val, invert in factor_specs:
            weight = self.config.weights[name]
            used_default = raw_val is None
            if used_default:
                missing_factors.append(name)
                risk_score = self.config.missing_factor_risk_defaults[name]
                note = f"Signal missing; applied proposed conservative default ({risk_score:.2f})"
            else:
                risk_score = (1.0 - raw_val) if invert else raw_val
                note = notes.get(
                    name,
                    "Inverted confidence/trust signal (1 - value)" if invert else "Direct risk signal",
                )

            contribution = round(risk_score * weight, 6)
            total_score += risk_score * weight
            breakdown.append(
                RiskFactorBreakdown(
                    factor=name,
                    raw_value=raw_val,
                    risk_score=round(risk_score, 6),
                    weight=weight,
                    weighted_contribution=contribution,
                    used_default=used_default,
                    note=note,
                )
            )

        composite = round(min(1.0, max(0.0, total_score)), 6)
        tier = self.tier_for_score(composite)
        suggested = self.config.tier_decisions[str(int(tier))]

        return ScoringResult(
            risk_score=composite,
            risk_tier=tier,
            suggested_decision=suggested,
            breakdown=breakdown,
            missing_factors=missing_factors,
            config_status=self.config.status,
            open_decisions=list(self.config.open_decisions),
        )
