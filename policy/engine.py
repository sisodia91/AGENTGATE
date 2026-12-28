"""Phase One development policy and an optional, fail-closed OPA client."""
import json
from pathlib import Path

import httpx

CONFIG = json.loads((Path(__file__).parent / "rego/data.json").read_text())["agentgate_demo"]


def policy_input(tool, categories, arguments):
    # Only a known mock fixture may be requested in the file-read demonstration.
    blocked = (tool not in CONFIG["profiles"] or "prompt_injection" in categories or
               (tool == "read_file" and arguments.get("file_path") != "demo/readme.txt"))
    factors = CONFIG["profiles"].get(tool, {}).copy()
    floors = [CONFIG["distrust_floor"].get(label, 1) for label in categories]
    if floors:
        factors["input_distrust"] = max(factors.get("input_distrust", CONFIG["missing"]), *floors)
    return {"blocked": blocked, "needs_review": tool == "send_email" or bool(categories),
            "factors": factors}


class LocalPolicyEvaluator:
    def decide(self, context):
        if context["blocked"]:
            return "deny"
        score = sum(weight * context["factors"].get(key, CONFIG["missing"])
                    for key, weight in CONFIG["weights"].items())
        first, _, highest = CONFIG["tiers"]
        if score >= highest:
            return "deny"
        if context["needs_review"] or score >= first:
            return "require_approval"
        return "allow"


class OPAPolicyClient:
    def __init__(self, client: httpx.Client):
        self.client = client

    def decide(self, context):
        try:
            response = self.client.post("/v1/data/agentgate/policy/result", json={"input": context})
            decision = response.raise_for_status().json()["result"]
        except (httpx.HTTPError, KeyError, TypeError, ValueError):
            return "deny"
        if decision in ("allow", "deny", "require_approval"):
            return decision
        return "deny"
