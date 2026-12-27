"""Basic structured logging with automatic secret/token redaction."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

REDACTED = "[REDACTED]"

SENSITIVE_KEY_FRAGMENTS = (
    "token",
    "authorization",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "credential",
    "cookie",
    "private_key",
)


def redact_sensitive(value: Any) -> Any:
    """Recursively redact sensitive keys so credentials never reach logs."""
    if isinstance(value, dict):
        sanitized: dict[str, Any] = {}
        for key, item in value.items():
            key_lower = str(key).lower()
            if any(frag in key_lower for frag in SENSITIVE_KEY_FRAGMENTS):
                sanitized[str(key)] = REDACTED
            else:
                sanitized[str(key)] = redact_sensitive(item)
        return sanitized
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    if isinstance(value, tuple):
        return [redact_sensitive(item) for item in value]
    return value


def get_gateway_logger(name: str = "agentgate.gateway") -> logging.Logger:
    """Return a configured logger without adding duplicate handlers."""
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        logger.setLevel(logging.INFO)
        logger.propagate = False
    return logger


def log_event(logger: logging.Logger, event: str, **fields: Any) -> None:
    """Emit a single-line structured JSON log record with sensitive fields redacted."""
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "event": event,
        **redact_sensitive(fields),
    }
    logger.info(json.dumps(record, default=str, sort_keys=True))
