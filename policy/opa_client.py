"""OPA HTTP client and clearly labelled local development fallback evaluator.

Both implementations satisfy the ``PolicyEvaluator`` protocol and return a
structured ``PolicyDecision`` using the shared decisions
("allow", "deny", "require_approval").
"""

from __future__ import annotations

from typing import Protocol

import httpx

from policy.schemas import PolicyDecision, PolicyInput, RiskTier
from policy.scoring import RiskScorer, ScoringConfig, load_scoring_config


class PolicyEvaluationError(Exception):
    """Raised when policy evaluation fails and strict mode is requested."""


class PolicyEvaluator(Protocol):
    """Contract used by the Gateway to obtain policy decisions."""

    def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        ...


class OPAPolicyClient:
    """Client for a live Open Policy Agent (OPA) server.

    Posts ``{"input": ...}`` to ``{opa_url}/v1/data/{decision_path}``.
    By default, fails closed (returns ``decision="deny"``) on network errors,
    timeouts, non-200 HTTP responses, or malformed payloads.
    """

    def __init__(
        self,
        opa_url: str = "http://127.0.0.1:8181",
        decision_path: str = "agentgate/policy/result",
        timeout_seconds: float = 3.0,
        client: httpx.Client | None = None,
        fail_closed: bool = True,
    ) -> None:
        self.opa_url = opa_url.rstrip("/")
        self.decision_path = decision_path.strip("/")
        self.timeout_seconds = timeout_seconds
        self._client = client
        self.fail_closed = fail_closed

    @property
    def endpoint(self) -> str:
        return f"{self.opa_url}/v1/data/{self.decision_path}"

    def _fail_result(self, reason: str) -> PolicyDecision:
        if not self.fail_closed:
            raise PolicyEvaluationError(reason)
        return PolicyDecision(
            decision="deny",
            reason=f"OPA policy evaluation unavailable (fail-closed): {reason}",
            risk_tier=RiskTier.TIER_3_CRITICAL,
            risk_score=None,
            matched_rules=["opa_unavailable_fail_closed"],
            hard_override=True,
            hard_override_reason=reason,
            evaluator_mode="opa",
        )

    def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        payload = policy_input.to_opa_input()
        try:
            if self._client is not None:
                response = self._client.post(
                    self.endpoint,
                    json=payload,
                    timeout=self.timeout_seconds,
                )
            else:
                with httpx.Client(trust_env=False) as client:
                    response = client.post(
                        self.endpoint,
                        json=payload,
                        timeout=self.timeout_seconds,
                    )
            response.raise_for_status()
            body = response.json()
        except (httpx.HTTPError, ValueError) as error:
            return self._fail_result(str(error))

        result = body.get("result") if isinstance(body, dict) else None
        if not isinstance(result, dict):
            return self._fail_result("OPA response did not contain a valid 'result' object")

        try:
            result.setdefault("evaluator_mode", "opa")
            return PolicyDecision.model_validate(result)
        except Exception as error:
            return self._fail_result(f"Invalid OPA decision payload: {error}")


class LocalPolicyEvaluator:
    """DEVELOPMENT-ONLY local Python policy evaluator mirroring ``policy/rego/agentgate_policy.rego``.

    Used when an OPA server is not running in Phase One local development or
    pytest runs. Every returned decision explicitly sets
    ``evaluator_mode="local_dev_fallback"`` and marks unapproved scoring config.
    """

    def __init__(self, config: ScoringConfig | None = None) -> None:
        self.config = config or load_scoring_config()
        self.scorer = RiskScorer(self.config)

    def evaluate(self, policy_input: PolicyInput) -> PolicyDecision:
        meta = policy_input.metadata
        labels = set(meta.provenance_labels)
        tool_cfg = self.config.known_tools.get(policy_input.tool)

        deny_rules: list[str] = []
        deny_reasons: list[str] = []

        # 1. Hard overrides (non-compensatory fail-closed checks)
        if not meta.identity_verified:
            deny_rules.append("hard_deny_identity_unverified")
            deny_reasons.append("Agent identity has not been verified")

        if meta.kill_switch_active:
            deny_rules.append("hard_deny_kill_switch_active")
            deny_reasons.append("Kill switch is active for this agent or globally")

        if not meta.registry_verified:
            deny_rules.append("hard_deny_registry_unverified")
            deny_reasons.append("Registry, allowlist, or manifest verification failed")

        if not meta.tool_registered or tool_cfg is None:
            deny_rules.append("hard_deny_unknown_tool")
            deny_reasons.append(f"Tool '{policy_input.tool}' is unknown or has no policy entry")

        blocked_labels = sorted(labels.intersection(self.config.hard_override_labels))
        if blocked_labels:
            deny_rules.append("hard_deny_prompt_injection")
            deny_reasons.append(
                f"Blocked provenance label(s) detected: {', '.join(blocked_labels)}"
            )

        scoring = self.scorer.score(policy_input.tool, meta)

        if deny_rules:
            return PolicyDecision(
                decision="deny",
                reason="; ".join(deny_reasons),
                risk_tier=RiskTier.TIER_3_CRITICAL,
                risk_score=scoring.risk_score,
                matched_rules=deny_rules,
                hard_override=True,
                hard_override_reason="; ".join(deny_reasons),
                factor_breakdown=scoring.breakdown,
                missing_factors=scoring.missing_factors,
                config_status=scoring.config_status,
                evaluator_mode="local_dev_fallback",
                open_decisions=scoring.open_decisions,
            )

        # 2. Tier 3 critical score denies even without explicit hard-override label
        if scoring.suggested_decision == "deny":
            return PolicyDecision(
                decision="deny",
                reason=(
                    f"Composite risk score {scoring.risk_score:.3f} reached "
                    f"Tier {int(scoring.risk_tier)} (proposed deny threshold)"
                ),
                risk_tier=scoring.risk_tier,
                risk_score=scoring.risk_score,
                matched_rules=[f"risk_tier_{int(scoring.risk_tier)}_deny"],
                hard_override=False,
                factor_breakdown=scoring.breakdown,
                missing_factors=scoring.missing_factors,
                config_status=scoring.config_status,
                evaluator_mode="local_dev_fallback",
                open_decisions=scoring.open_decisions,
            )

        # 3. Approval overrides (taint labels or always-review external tools)
        approval_rules: list[str] = []
        approval_reasons: list[str] = []

        taint_labels = sorted(labels.intersection(self.config.taint_labels_forcing_approval))
        is_external = meta.is_external_action or (tool_cfg is not None and tool_cfg.is_external_action)

        if taint_labels and (
            is_external or (tool_cfg is not None and tool_cfg.require_approval_on_any_taint)
        ):
            approval_rules.append("override_require_approval_tainted_session")
            approval_reasons.append(
                f"Session carries untrusted provenance label(s): {', '.join(taint_labels)}"
            )

        if tool_cfg is not None and tool_cfg.always_require_approval:
            approval_rules.append("override_require_approval_tool_policy")
            approval_reasons.append(
                f"Tool '{policy_input.tool}' requires human approval by baseline policy"
            )

        if scoring.suggested_decision == "require_approval":
            approval_rules.append(f"risk_tier_{int(scoring.risk_tier)}_require_approval")
            approval_reasons.append(
                f"Composite risk score {scoring.risk_score:.3f} reached "
                f"Tier {int(scoring.risk_tier)} (proposed require_approval threshold)"
            )

        if approval_rules:
            return PolicyDecision(
                decision="require_approval",
                reason="; ".join(approval_reasons),
                risk_tier=scoring.risk_tier,
                risk_score=scoring.risk_score,
                matched_rules=approval_rules,
                hard_override=any(r.startswith("override_") for r in approval_rules),
                hard_override_reason=(
                    "; ".join(approval_reasons)
                    if any(r.startswith("override_") for r in approval_rules)
                    else None
                ),
                factor_breakdown=scoring.breakdown,
                missing_factors=scoring.missing_factors,
                config_status=scoring.config_status,
                evaluator_mode="local_dev_fallback",
                open_decisions=scoring.open_decisions,
            )

        # 4. Permitted action (Tier 0 / Tier 1 with no deny or approval overrides)
        return PolicyDecision(
            decision="allow",
            reason=(
                f"Tool '{policy_input.tool}' permitted with composite risk score "
                f"{scoring.risk_score:.3f} (Tier {int(scoring.risk_tier)})"
            ),
            risk_tier=scoring.risk_tier,
            risk_score=scoring.risk_score,
            matched_rules=[f"risk_tier_{int(scoring.risk_tier)}_allow"],
            hard_override=False,
            factor_breakdown=scoring.breakdown,
            missing_factors=scoring.missing_factors,
            config_status=scoring.config_status,
            evaluator_mode="local_dev_fallback",
            open_decisions=scoring.open_decisions,
        )
