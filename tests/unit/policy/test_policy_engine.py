"""Unit tests for the AgentGate Policy Engine and Risk Scorer.

All requests, sessions, and policy payloads in this file are MOCK DATA ONLY.
Uses ``LocalPolicyEvaluator`` (clearly labelled development fallback) and
``httpx.MockTransport`` for ``OPAPolicyClient`` — no external network calls.
"""

import json
from pathlib import Path

import httpx
import pytest
from pydantic import ValidationError

from audit.schema import VALID_DECISIONS
from policy.opa_client import LocalPolicyEvaluator, OPAPolicyClient, PolicyEvaluationError
from policy.schemas import PolicyDecision, PolicyInput, PolicyMetadata, RiskFactorInput, RiskTier
from policy.scoring import CONFIG_STATUS_PROPOSED, RiskScorer, ScoringConfig, load_scoring_config

REPO_ROOT = Path(__file__).resolve().parents[3]


def _make_input(
    *,
    agent_id: str = "mock-agent-1",
    tool: str = "read_file",
    arguments: dict | None = None,
    session_id: str = "mock-session-1",
    provenance_labels: list[str] | None = None,
    identity_verified: bool = True,
    kill_switch_active: bool = False,
    registry_verified: bool = True,
    tool_registered: bool = True,
    is_external_action: bool = False,
    risk_factors: RiskFactorInput | None = None,
) -> PolicyInput:
    return PolicyInput(
        agent_id=agent_id,
        tool=tool,
        arguments=arguments if arguments is not None else {"file_path": "/workspace/mock.txt"},
        session_id=session_id,
        metadata=PolicyMetadata(
            provenance_labels=provenance_labels or [],
            identity_verified=identity_verified,
            kill_switch_active=kill_switch_active,
            registry_verified=registry_verified,
            tool_registered=tool_registered,
            is_external_action=is_external_action,
            risk_factors=risk_factors or RiskFactorInput(),
        ),
    )


# ---------------------------------------------------------------------------
# Configuration & drift tests
# ---------------------------------------------------------------------------


def test_scoring_config_is_marked_proposed():
    cfg = load_scoring_config()
    assert cfg.status == CONFIG_STATUS_PROPOSED
    assert len(cfg.open_decisions) >= 1
    assert sum(cfg.weights.values()) == pytest.approx(1.0)


def test_scoring_config_and_rego_data_are_in_sync():
    cfg_raw = json.loads((REPO_ROOT / "policy" / "scoring_config.json").read_text(encoding="utf-8"))
    rego_raw = json.loads((REPO_ROOT / "policy" / "rego" / "data.json").read_text(encoding="utf-8"))
    cfg_without_warning = {k: v for k, v in cfg_raw.items() if k != "_warning"}
    assert rego_raw["agentgate"]["config"] == cfg_without_warning


def test_invalid_weights_sum_is_rejected():
    raw = json.loads((REPO_ROOT / "policy" / "scoring_config.json").read_text(encoding="utf-8"))
    raw["weights"]["reversibility"] = 0.90
    with pytest.raises(ValidationError, match="sum to 1.0"):
        ScoringConfig.model_validate(raw)


def test_non_monotonic_thresholds_are_rejected():
    raw = json.loads((REPO_ROOT / "policy" / "scoring_config.json").read_text(encoding="utf-8"))
    raw["tier_thresholds"]["tier_2_min"] = 0.20
    with pytest.raises(ValidationError, match="strictly increase"):
        ScoringConfig.model_validate(raw)


def test_decision_vocabulary_matches_audit_schema():
    evaluator = LocalPolicyEvaluator()
    for policy_input in [
        _make_input(tool="read_file"),
        _make_input(tool="send_email", arguments={"recipient": "a@example.com", "subject": "s", "body": "b"}),
        _make_input(tool="read_file", provenance_labels=["prompt_injection"]),
    ]:
        result = evaluator.evaluate(policy_input)
        assert result.decision in VALID_DECISIONS


# ---------------------------------------------------------------------------
# Risk scoring tests
# ---------------------------------------------------------------------------


def test_clean_read_file_scores_tier_0_and_allows():
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(_make_input(tool="read_file"))
    assert result.decision == "allow"
    assert result.risk_tier == RiskTier.TIER_0_LOW
    assert result.risk_score == pytest.approx(0.0875, abs=1e-4)
    assert result.hard_override is False
    assert result.evaluator_mode == "local_dev_fallback"
    assert result.config_status == CONFIG_STATUS_PROPOSED
    assert len(result.factor_breakdown) == 5
    assert result.missing_factors == []


def test_factor_inversion_for_confidence_and_trust():
    scorer = RiskScorer()
    meta = PolicyMetadata(
        risk_factors=RiskFactorInput(
            reversibility_risk=0.0,
            blast_radius_risk=0.0,
            evidence_confidence=1.0,  # high confidence -> 0.0 risk
            legal_weight_risk=0.0,
            input_trust=1.0,          # high trust -> 0.0 risk
        )
    )
    res = scorer.score("read_file", meta)
    assert res.risk_score == 0.0
    assert res.risk_tier == RiskTier.TIER_0_LOW

    low_trust_meta = PolicyMetadata(
        risk_factors=RiskFactorInput(
            reversibility_risk=0.0,
            blast_radius_risk=0.0,
            evidence_confidence=0.0,  # no confidence -> 1.0 risk (weight 0.15)
            legal_weight_risk=0.0,
            input_trust=0.0,          # untrusted -> 1.0 risk (weight 0.15)
        )
    )
    res2 = scorer.score("read_file", low_trust_meta)
    assert res2.risk_score == pytest.approx(0.30, abs=1e-6)
    assert res2.risk_tier == RiskTier.TIER_1_MODERATE


def test_missing_factors_use_conservative_default_not_zero():
    scorer = RiskScorer()
    res = scorer.score("unregistered_new_tool", PolicyMetadata())
    assert set(res.missing_factors) == {
        "reversibility",
        "blast_radius",
        "evidence_confidence",
        "legal_weight",
        "input_trust",
    }
    assert res.risk_score == pytest.approx(0.50, abs=1e-6)
    assert res.risk_tier == RiskTier.TIER_2_HIGH
    assert all(item.used_default for item in res.breakdown)


def test_provenance_caps_input_trust_strictest_wins():
    scorer = RiskScorer()
    meta = PolicyMetadata(
        provenance_labels=["external_content", "untrusted_tool_output"],
        risk_factors=RiskFactorInput(input_trust=0.95),
    )
    res = scorer.score("read_file", meta)
    trust_item = next(item for item in res.breakdown if item.factor == "input_trust")
    assert trust_item.raw_value == pytest.approx(0.20)
    assert trust_item.risk_score == pytest.approx(0.80)


# ---------------------------------------------------------------------------
# Policy outcome tests (allow, deny, require_approval, hard overrides)
# ---------------------------------------------------------------------------


def test_send_email_clean_requires_approval():
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(
        _make_input(
            tool="send_email",
            arguments={"recipient": "mock@example.com", "subject": "Hi", "body": "Mock body"},
            is_external_action=True,
        )
    )
    assert result.decision == "require_approval"
    assert result.risk_tier == RiskTier.TIER_2_HIGH
    assert result.hard_override is True
    assert result.requires_approval_reason is not None


@pytest.mark.parametrize(
    "label",
    ["external_content", "untrusted_user_input", "untrusted_tool_output", "unknown"],
)
def test_tainted_read_file_requires_approval(label):
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(_make_input(tool="read_file", provenance_labels=[label]))
    assert result.decision == "require_approval"
    assert "override_require_approval_tainted_session" in result.matched_rules


def test_prompt_injection_hard_denies_even_read_file():
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(_make_input(tool="read_file", provenance_labels=["prompt_injection"]))
    assert result.decision == "deny"
    assert result.risk_tier == RiskTier.TIER_3_CRITICAL
    assert result.hard_override is True
    assert "hard_deny_prompt_injection" in result.matched_rules


def test_unknown_tool_hard_denies():
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(_make_input(tool="delete_all_records", tool_registered=False))
    assert result.decision == "deny"
    assert result.hard_override is True
    assert "hard_deny_unknown_tool" in result.matched_rules


def test_critical_composite_score_denies_without_hard_override():
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(
        _make_input(
            tool="send_email",
            arguments={"recipient": "ext@example.com", "subject": "Secret", "body": "Mock"},
            is_external_action=True,
            risk_factors=RiskFactorInput(
                reversibility_risk=1.0,
                blast_radius_risk=1.0,
                evidence_confidence=0.1,
                legal_weight_risk=1.0,
                input_trust=0.1,
            ),
        )
    )
    assert result.decision == "deny"
    assert result.risk_tier == RiskTier.TIER_3_CRITICAL
    assert result.hard_override is False
    assert result.risk_score >= 0.75


@pytest.mark.parametrize(
    "kwargs, expected_rule",
    [
        ({"identity_verified": False}, "hard_deny_identity_unverified"),
        ({"kill_switch_active": True}, "hard_deny_kill_switch_active"),
        ({"registry_verified": False}, "hard_deny_registry_unverified"),
    ],
)
def test_defense_in_depth_hard_denies(kwargs, expected_rule):
    evaluator = LocalPolicyEvaluator()
    result = evaluator.evaluate(_make_input(tool="read_file", **kwargs))
    assert result.decision == "deny"
    assert result.hard_override is True
    assert expected_rule in result.matched_rules


# ---------------------------------------------------------------------------
# Schema validation & OPA client tests
# ---------------------------------------------------------------------------


def test_policy_input_rejects_extra_fields_and_out_of_range_factors():
    with pytest.raises(ValidationError):
        PolicyInput(
            agent_id="mock-agent",
            tool="read_file",
            arguments={},
            session_id="mock-session",
            unexpected="boom",  # type: ignore[call-arg]
        )

    with pytest.raises(ValidationError):
        RiskFactorInput(reversibility_risk=1.5)


def test_opa_client_posts_input_and_parses_decision():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "result": {
                    "decision": "allow",
                    "reason": "Permitted by mock OPA",
                    "risk_tier": 0,
                    "risk_score": 0.0875,
                    "matched_rules": ["risk_tier_0_allow"],
                    "hard_override": False,
                }
            },
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as http_client:
        opa = OPAPolicyClient(opa_url="http://opa.local:8181", client=http_client)
        decision = opa.evaluate(_make_input(tool="read_file"))

    assert captured["url"] == "http://opa.local:8181/v1/data/agentgate/policy/result"
    assert captured["body"]["input"]["tool"] == "read_file"
    assert isinstance(decision, PolicyDecision)
    assert decision.decision == "allow"
    assert decision.evaluator_mode == "opa"


def test_opa_client_fails_closed_on_outage_or_invalid_response():
    def offline(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("OPA unreachable")

    with httpx.Client(transport=httpx.MockTransport(offline)) as http_client:
        opa = OPAPolicyClient(opa_url="http://opa.local:8181", client=http_client)
        decision = opa.evaluate(_make_input(tool="read_file"))
        assert decision.decision == "deny"
        assert decision.hard_override is True
        assert "opa_unavailable_fail_closed" in decision.matched_rules

        opa_strict = OPAPolicyClient(
            opa_url="http://opa.local:8181",
            client=http_client,
            fail_closed=False,
        )
        with pytest.raises(PolicyEvaluationError):
            opa_strict.evaluate(_make_input(tool="read_file"))

    def bad_payload(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"result": {"decision": "maybe"}})

    with httpx.Client(transport=httpx.MockTransport(bad_payload)) as http_client:
        opa = OPAPolicyClient(opa_url="http://opa.local:8181", client=http_client)
        decision = opa.evaluate(_make_input(tool="read_file"))
        assert decision.decision == "deny"
