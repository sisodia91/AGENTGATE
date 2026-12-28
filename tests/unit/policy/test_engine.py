import pytest

from policy.engine import CONFIG, LocalPolicyEvaluator, policy_input


@pytest.mark.parametrize(("factor", "expected"), [(0.249, "allow"), (0.25, "require_approval"),
                                                  (0.50, "require_approval"), (0.75, "deny")])
def test_tiers(factor, expected):
    context = {"blocked": False, "needs_review": False,
               "factors": dict.fromkeys(CONFIG["weights"], factor)}
    assert LocalPolicyEvaluator().decide(context) == expected


@pytest.mark.parametrize(("labels", "expected"), [([], "allow"), (["external_content"], "require_approval"),
                                                 (["prompt_injection"], "deny")])
def test_provenance(labels, expected):
    context = policy_input("read_file", labels, {"file_path": "demo/readme.txt"})
    assert LocalPolicyEvaluator().decide(context) == expected
