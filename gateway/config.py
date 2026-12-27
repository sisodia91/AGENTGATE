"""Environment-driven configuration for the AgentGate Gateway.

Never store credentials, API keys, or tokens in this file or commit ``.env``.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class GatewaySettings:
    """Runtime settings for the FastAPI gateway foundation."""

    service_name: str = "AgentGate Gateway API"
    version: str = "0.1.0"
    environment: str = field(default_factory=lambda: os.getenv("AGENTGATE_ENV", "development"))
    host: str = field(default_factory=lambda: os.getenv("AGENTGATE_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("AGENTGATE_PORT", "8000")))
    audit_log_path: str = field(
        default_factory=lambda: os.getenv("AGENTGATE_AUDIT_LOG_PATH", "gateway-audit.jsonl")
    )
    require_auth: bool = field(default_factory=lambda: _env_bool("AGENTGATE_REQUIRE_AUTH", True))
    opa_url: str | None = field(default_factory=lambda: os.getenv("AGENTGATE_OPA_URL") or None)
    approval_api_url: str | None = field(
        default_factory=lambda: os.getenv("AGENTGATE_APPROVAL_API_URL") or None
    )
    approval_timeout_minutes: int = field(
        default_factory=lambda: int(os.getenv("AGENTGATE_APPROVAL_TIMEOUT_MINUTES", "5"))
    )
    http_adapter_timeout_seconds: float = field(
        default_factory=lambda: float(os.getenv("AGENTGATE_HTTP_TIMEOUT_SECONDS", "5.0"))
    )
    allowed_http_schemes: tuple[str, ...] = ("https", "http")
    execute_tools_on_allow: bool = field(
        default_factory=lambda: _env_bool("AGENTGATE_EXECUTE_TOOLS", False)
    )
    dev_manifest_fallback: bool = field(
        default_factory=lambda: _env_bool("AGENTGATE_DEV_MANIFEST_FALLBACK", True)
    )
