"""AgentGate Policy Engine and Risk Assessment module.

Phase One owner: Satya (implemented by Archit / arcgod-design).
Note: Scoring weights, tier thresholds, and policy defaults in
``policy/scoring_config.json`` are PROPOSED values pending project-lead
approval. They must not be treated as approved production policy.
"""

from policy.opa_client import (
    LocalPolicyEvaluator,
    OPAPolicyClient,
    PolicyEvaluationError,
    PolicyEvaluator,
)
from policy.schemas import (
    Decision,
    PolicyDecision,
    PolicyInput,
    PolicyMetadata,
    RiskFactorBreakdown,
    RiskFactorInput,
    RiskTier,
)
from policy.scoring import (
    CONFIG_STATUS_PROPOSED,
    RiskScorer,
    ScoringConfig,
    load_scoring_config,
)

__all__ = [
    "CONFIG_STATUS_PROPOSED",
    "Decision",
    "LocalPolicyEvaluator",
    "OPAPolicyClient",
    "PolicyDecision",
    "PolicyEvaluationError",
    "PolicyEvaluator",
    "PolicyInput",
    "PolicyMetadata",
    "RiskFactorBreakdown",
    "RiskFactorInput",
    "RiskScorer",
    "RiskTier",
    "ScoringConfig",
    "load_scoring_config",
]
