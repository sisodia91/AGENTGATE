"""Core orchestration logic for the AgentGate Gateway service."""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError as JsonSchemaValidationError

from audit import log as audit_log
from audit.schema import AuditEvent
from gateway.adapters.base import AdapterCallRequest, AdapterExecutionError
from gateway.dependencies import GatewayDependencies
from gateway.logging_utils import get_gateway_logger, log_event
from gateway.models import ToolCallDecision, ToolCallRequest
from identity.auth import AuthenticationError
from policy.schemas import PolicyInput, PolicyMetadata, RiskFactorInput

SAFE_TOOL_FILENAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")


@dataclass(frozen=True)
class GatewayResult:
    """Pairs an HTTP status code with a structured ``ToolCallDecision``."""

    status_code: int
    payload: ToolCallDecision


def extract_bearer_token(authorization_header: str | None) -> str | None:
    """Extract a bearer token from an ``Authorization`` header without logging it."""
    if not authorization_header:
        return None
    parts = authorization_header.strip().split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "bearer":
        return None
    token = parts[1].strip()
    return token or None


class GatewayService:
    """Coordinates validation, identity, kill switch, registry, provenance, policy, and audit."""

    def __init__(
        self,
        deps: GatewayDependencies,
        logger: logging.Logger | None = None,
    ) -> None:
        self.deps = deps
        self.logger = logger or get_gateway_logger()

    @property
    def _audit_path(self) -> str:
        return self.deps.audit_log_path or self.deps.settings.audit_log_path

    def _record_audit(
        self,
        *,
        request_id: str,
        session_id: str,
        agent_id: str,
        tool_name: str,
        decision: str,
        reason: str,
    ) -> str:
        path = Path(self._audit_path)
        if path.parent and str(path.parent) != ".":
            path.parent.mkdir(parents=True, exist_ok=True)
        record = audit_log.append(
            str(path),
            AuditEvent(
                agent=agent_id,
                tool=tool_name,
                decision=decision,
                session_id=session_id,
                request_id=request_id,
                reason=reason,
            ),
        )
        return str(record.get("hash", ""))

    def _deny(
        self,
        *,
        status_code: int,
        request_id: str,
        request: ToolCallRequest,
        reason: str,
        error_code: str,
        provenance_labels: list[str] | None = None,
        risk_tier: int | None = None,
        risk_score: float | None = None,
        matched_rules: list[str] | None = None,
        policy_evaluator_mode: str | None = None,
        policy_config_status: str | None = None,
    ) -> GatewayResult:
        audit_hash = self._record_audit(
            request_id=request_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision="deny",
            reason=reason,
        )
        decision = ToolCallDecision(
            request_id=request_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision="deny",
            reason=reason,
            error_code=error_code,
            risk_tier=risk_tier,
            risk_score=risk_score,
            provenance_labels=provenance_labels or [],
            matched_rules=matched_rules or [],
            policy_evaluator_mode=policy_evaluator_mode,
            policy_config_status=policy_config_status,
            audit_hash=audit_hash,
            tool_executed=False,
        )
        log_event(
            self.logger,
            "tool_call_decision",
            request_id=request_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision="deny",
            error_code=error_code,
            status_code=status_code,
            risk_tier=risk_tier,
        )
        return GatewayResult(status_code=status_code, payload=decision)

    def _check_identity_and_kill_switch(
        self,
        agent_id: str,
        token: str | None,
    ) -> tuple[str | None, str | None]:
        """Return ``(error_code, message)`` on failure, else ``(None, None)``."""
        if self.deps.settings.require_auth:
            # Guard against non-string truthy tokens (reported bug in identity/auth.py).
            if token is not None and not isinstance(token, str):
                return "AUTH_FAILED", "Authentication failed: Invalid token"
            try:
                self.deps.identity_store.authenticate(token, agent_id)
            except AuthenticationError as error:
                return "AUTH_FAILED", f"Authentication failed: {error}"

        stop_state = self.deps.kill_switch.get_state(agent_id)
        if stop_state.is_stopped:
            reason = stop_state.reason or "Agent stopped by administrator"
            return "KILL_SWITCH_ACTIVE", f"Kill switch active: {reason}"

        return None, None

    def _resolve_manifest(self, request: ToolCallRequest) -> dict[str, Any] | None:
        if request.manifest is not None:
            return request.manifest
        if not self.deps.settings.dev_manifest_fallback:
            return None
        if not SAFE_TOOL_FILENAME_RE.fullmatch(request.tool_name):
            return None
        try:
            return self.deps.registry_guard.manifest_guard.load_manifest(
                f"{request.tool_name}.json"
            )
        except (OSError, ValueError):
            return None

    def _validate_tool_arguments(
        self,
        manifest: dict[str, Any],
        arguments: dict[str, Any],
    ) -> str | None:
        schema = manifest.get("input_schema")
        if not isinstance(schema, dict):
            return "Manifest input_schema is missing or invalid"
        try:
            Draft202012Validator.check_schema(schema)
            Draft202012Validator(schema).validate(arguments)
            return None
        except (JsonSchemaValidationError, SchemaError) as error:
            return f"Invalid tool arguments: {error.message}"

    def _submit_approval_request(
        self,
        *,
        request_id: str,
        request: ToolCallRequest,
        endpoint: str,
        reason: str,
        categories: list[str],
        label_ids: list[str],
        risk_tier: int,
    ) -> tuple[str, str]:
        assert self.deps.approval_client is not None
        risk_level = "critical" if risk_tier >= 3 else "high" if risk_tier == 2 else "medium"
        payload = {
            "title": f"Gateway review: {request.tool_name}",
            "description": reason,
            "requested_by": request.agent_id,
            "action_type": request.tool_name,
            "risk_level": risk_level,
            "timeout_minutes": self.deps.settings.approval_timeout_minutes,
            "evidence": {
                "summary": reason,
                "source": "AgentGate Gateway",
                "risk_reason": reason,
                "affected_resources": [endpoint],
                "supporting_data": {
                    "request_id": request_id,
                    "session_id": request.session_id,
                    "categories": categories,
                    "label_ids": label_ids,
                    "risk_tier": risk_tier,
                },
            },
        }
        response = self.deps.approval_client.post("/approvals", json=payload)
        response.raise_for_status()
        created = response.json()
        approval_id = str(UUID(created["id"]))
        status_value = str(created.get("status", "pending"))
        if status_value != "pending":
            raise ValueError(f"Unexpected initial approval status: {status_value}")
        return approval_id, status_value

    async def evaluate_tool_call(
        self,
        request: ToolCallRequest,
        *,
        bearer_token: str | None = None,
        request_id: str | None = None,
    ) -> GatewayResult:
        """Evaluate an incoming tool-call request end-to-end and return a structured decision."""
        req_id = request_id or str(uuid4())
        guard = self.deps.registry_guard

        # 1. Authentication & kill switch (fail before revealing tool metadata)
        failure_code, failure_reason = self._check_identity_and_kill_switch(
            request.agent_id, bearer_token
        )
        if failure_code is not None and failure_reason is not None:
            status_code = 401 if failure_code == "AUTH_FAILED" else 403
            return self._deny(
                status_code=status_code,
                request_id=req_id,
                request=request,
                reason=failure_reason,
                error_code=failure_code,
            )

        # 2. Agent registry check
        if not guard.agent_registry.is_agent_active(request.agent_id):
            return self._deny(
                status_code=403,
                request_id=req_id,
                request=request,
                reason="Unknown or inactive agent",
                error_code="UNKNOWN_AGENT",
            )

        # 3. Tool lookup (explicit 404 for unknown/inactive tools)
        tool = guard.tool_registry.get_tool(request.tool_name)
        if tool is None or not tool.is_active:
            return self._deny(
                status_code=404,
                request_id=req_id,
                request=request,
                reason=f"Unknown or inactive tool: {request.tool_name}",
                error_code="UNKNOWN_TOOL",
            )

        # 4. Resolve and verify endpoint against allowlist
        server = guard.allowlist.get_server(tool.server_id)
        endpoint = request.endpoint or (server.endpoint if server and server.is_active else None)
        if not endpoint:
            return self._deny(
                status_code=403,
                request_id=req_id,
                request=request,
                reason="Untrusted or inactive MCP server",
                error_code="UNTRUSTED_SERVER",
            )

        # 5. Resolve and verify manifest + SHA-256 hash via RegistryGuard
        manifest = self._resolve_manifest(request)
        if manifest is None:
            return self._deny(
                status_code=403,
                request_id=req_id,
                request=request,
                reason="Missing tool manifest for integrity verification",
                error_code="MISSING_MANIFEST",
            )

        checked = guard.verify_tool_request(
            request.agent_id,
            request.tool_name,
            endpoint,
            manifest,
        )
        if not checked.get("verified"):
            return self._deny(
                status_code=403,
                request_id=req_id,
                request=request,
                reason=str(checked.get("reason", "Registry verification failed")),
                error_code="REGISTRY_VERIFICATION_FAILED",
            )

        # 6. Validate tool arguments against verified manifest input_schema
        arg_error = self._validate_tool_arguments(manifest, request.arguments)
        if arg_error is not None:
            return self._deny(
                status_code=422,
                request_id=req_id,
                request=request,
                reason=arg_error,
                error_code="INVALID_TOOL_ARGUMENTS",
            )

        # 7. Retrieve session provenance labels
        labels = self.deps.provenance_store.get_labels(request.session_id)
        categories = sorted({item.category.value for item in labels})
        label_ids = sorted(str(item.label_id) for item in labels)

        # 8. Evaluate policy engine
        is_external = request.tool_name == "send_email" or bool(
            request.metadata.get("is_external_action", False)
        )
        policy_input = PolicyInput(
            agent_id=request.agent_id,
            tool=request.tool_name,
            arguments=request.arguments,
            session_id=request.session_id,
            metadata=PolicyMetadata(
                provenance_labels=categories,
                identity_verified=True,
                kill_switch_active=False,
                registry_verified=True,
                server_id=tool.server_id,
                tool_version=tool.version,
                tool_registered=True,
                is_external_action=is_external,
                risk_factors=request.risk_factors or RiskFactorInput(),
                request_id=req_id,
                extra=dict(request.metadata),
            ),
        )
        policy_decision = self.deps.policy_evaluator.evaluate(policy_input)

        # 9. Handle policy outcomes
        if policy_decision.decision == "deny":
            return self._deny(
                status_code=403,
                request_id=req_id,
                request=request,
                reason=policy_decision.reason,
                error_code="POLICY_DENIED",
                provenance_labels=categories,
                risk_tier=int(policy_decision.risk_tier),
                risk_score=policy_decision.risk_score,
                matched_rules=list(policy_decision.matched_rules),
                policy_evaluator_mode=policy_decision.evaluator_mode,
                policy_config_status=policy_decision.config_status,
            )

        if policy_decision.decision == "require_approval":
            approval_id: str | None = None
            approval_status: str | None = None

            audit_hash = self._record_audit(
                request_id=req_id,
                session_id=request.session_id,
                agent_id=request.agent_id,
                tool_name=request.tool_name,
                decision="require_approval",
                reason=policy_decision.reason,
            )

            if self.deps.approval_client is not None:
                try:
                    approval_id, approval_status = self._submit_approval_request(
                        request_id=req_id,
                        request=request,
                        endpoint=endpoint,
                        reason=policy_decision.reason,
                        categories=categories,
                        label_ids=label_ids,
                        risk_tier=int(policy_decision.risk_tier),
                    )
                except (httpx.HTTPError, ValueError, KeyError, TypeError):
                    return self._deny(
                        status_code=503,
                        request_id=req_id,
                        request=request,
                        reason="Approval service unavailable; failing closed",
                        error_code="APPROVAL_UNAVAILABLE",
                        provenance_labels=categories,
                        risk_tier=int(policy_decision.risk_tier),
                        risk_score=policy_decision.risk_score,
                        matched_rules=list(policy_decision.matched_rules),
                        policy_evaluator_mode=policy_decision.evaluator_mode,
                        policy_config_status=policy_decision.config_status,
                    )

            payload = ToolCallDecision(
                request_id=req_id,
                session_id=request.session_id,
                agent_id=request.agent_id,
                tool_name=request.tool_name,
                decision="require_approval",
                reason=policy_decision.reason,
                risk_tier=int(policy_decision.risk_tier),
                risk_score=policy_decision.risk_score,
                provenance_labels=categories,
                matched_rules=list(policy_decision.matched_rules),
                policy_evaluator_mode=policy_decision.evaluator_mode,
                policy_config_status=policy_decision.config_status,
                approval_id=approval_id,
                approval_status=approval_status,
                audit_hash=audit_hash,
                tool_executed=False,
            )
            log_event(
                self.logger,
                "tool_call_decision",
                request_id=req_id,
                session_id=request.session_id,
                agent_id=request.agent_id,
                tool_name=request.tool_name,
                decision="require_approval",
                risk_tier=int(policy_decision.risk_tier),
                approval_id=approval_id,
            )
            return GatewayResult(status_code=200, payload=payload)

        # 10. Allowed: optionally invoke adapter (strictly gated on decision == "allow")
        tool_executed = False
        execution_result: dict[str, Any] | None = None
        if self.deps.settings.execute_tools_on_allow:
            adapter = (
                self.deps.mcp_adapter
                if endpoint.lower().endswith("/mcp") or "mcp" in endpoint.lower()
                else self.deps.http_adapter
            )
            try:
                adapter_result = await adapter.execute(
                    AdapterCallRequest(
                        request_id=req_id,
                        agent_id=request.agent_id,
                        session_id=request.session_id,
                        tool_name=request.tool_name,
                        server_id=tool.server_id,
                        endpoint=endpoint,
                        arguments=request.arguments,
                        decision="allow",
                    )
                )
                tool_executed = True
                execution_result = {
                    "adapter_type": adapter_result.adapter_type,
                    "status": adapter_result.status,
                    "is_stub": adapter_result.is_stub,
                    "output": adapter_result.output,
                }
            except AdapterExecutionError as error:
                return self._deny(
                    status_code=502,
                    request_id=req_id,
                    request=request,
                    reason=f"Tool adapter execution failed: {error}",
                    error_code="ADAPTER_EXECUTION_FAILED",
                    provenance_labels=categories,
                    risk_tier=int(policy_decision.risk_tier),
                    risk_score=policy_decision.risk_score,
                    matched_rules=list(policy_decision.matched_rules),
                    policy_evaluator_mode=policy_decision.evaluator_mode,
                    policy_config_status=policy_decision.config_status,
                )

        audit_hash = self._record_audit(
            request_id=req_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision="allow",
            reason=policy_decision.reason,
        )
        payload = ToolCallDecision(
            request_id=req_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision="allow",
            reason=policy_decision.reason,
            risk_tier=int(policy_decision.risk_tier),
            risk_score=policy_decision.risk_score,
            provenance_labels=categories,
            matched_rules=list(policy_decision.matched_rules),
            policy_evaluator_mode=policy_decision.evaluator_mode,
            policy_config_status=policy_decision.config_status,
            audit_hash=audit_hash,
            tool_executed=tool_executed,
            execution_result=execution_result,
        )
        log_event(
            self.logger,
            "tool_call_decision",
            request_id=req_id,
            session_id=request.session_id,
            agent_id=request.agent_id,
            tool_name=request.tool_name,
            decision="allow",
            risk_tier=int(policy_decision.risk_tier),
            tool_executed=tool_executed,
        )
        return GatewayResult(status_code=200, payload=payload)
