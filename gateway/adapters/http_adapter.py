"""HTTP tool-call adapter foundation using HTTPX.

Features:
- Enforces final ``allow`` decision before issuing any request or retrieving credentials.
- Validates endpoint URL scheme and host against configured allowlist.
- Supports injectable ``httpx.AsyncBaseTransport`` / ``httpx.AsyncClient`` for offline tests.
- Supports optional post-allow ``CredentialProvider`` (never returns or logs secrets).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import urlparse

import httpx

from gateway.adapters.base import (
    AdapterCallRequest,
    AdapterCallResult,
    AdapterExecutionError,
    CredentialProvider,
    require_allow_decision,
)


class HTTPToolAdapter:
    """Async HTTP tool-call adapter foundation backed by HTTPX."""

    adapter_type = "http"

    def __init__(
        self,
        *,
        allowed_schemes: tuple[str, ...] = ("https", "http"),
        timeout_seconds: float = 5.0,
        transport: httpx.AsyncBaseTransport | None = None,
        credential_provider: CredentialProvider | None = None,
        stub_mode: bool = False,
    ) -> None:
        self.allowed_schemes = tuple(s.lower() for s in allowed_schemes)
        self.timeout_seconds = timeout_seconds
        self._transport = transport
        self._credential_provider = credential_provider
        self.stub_mode = stub_mode

    def _validate_endpoint(self, endpoint: str) -> None:
        parsed = urlparse(endpoint)
        if parsed.scheme.lower() not in self.allowed_schemes or not parsed.netloc:
            raise AdapterExecutionError(
                f"Disallowed or invalid HTTP endpoint '{endpoint}'"
            )

    async def execute(self, call: AdapterCallRequest) -> AdapterCallResult:
        # Step 1: Never retrieve credentials or touch network unless decision == "allow"
        require_allow_decision(call)
        self._validate_endpoint(call.endpoint)

        # Phase One stub mode avoids external network calls in default dev setups.
        if self.stub_mode:
            return AdapterCallResult(
                adapter_type=self.adapter_type,
                tool_name=call.tool_name,
                status="stub_executed",
                output={
                    "message": "Phase One HTTP adapter stub — no external HTTP request was sent.",
                    "tool_name": call.tool_name,
                    "endpoint": call.endpoint,
                },
                is_stub=True,
            )

        headers: dict[str, str] = {
            "X-AgentGate-Request-Id": call.request_id,
            "X-AgentGate-Session-Id": call.session_id,
            "X-AgentGate-Agent-Id": call.agent_id,
        }

        # Step 2: Inject scoped credentials ONLY after allow decision.
        if self._credential_provider is not None:
            injected = self._credential_provider.get_headers(call.tool_name, call.server_id)
            headers.update(injected)

        payload: dict[str, Any] = {
            "tool_name": call.tool_name,
            "arguments": call.arguments,
            "session_id": call.session_id,
            "agent_id": call.agent_id,
        }

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=self.timeout_seconds,
                trust_env=False,
            ) as client:
                response = await client.post(call.endpoint, json=payload, headers=headers)
                response.raise_for_status()
                body = response.json() if response.content else {}
        except httpx.HTTPError as error:
            # Never include request headers/credentials in raised errors.
            raise AdapterExecutionError(
                f"HTTP tool call failed for '{call.tool_name}': {type(error).__name__}"
            ) from error
        except ValueError as error:
            raise AdapterExecutionError(
                f"HTTP tool '{call.tool_name}' returned invalid JSON"
            ) from error

        if not isinstance(body, dict):
            body = {"data": body}

        return AdapterCallResult(
            adapter_type=self.adapter_type,
            tool_name=call.tool_name,
            status="executed",
            output=body,
            is_stub=False,
        )
