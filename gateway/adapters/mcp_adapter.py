"""MCP tool-call adapter foundation using the official MCP Python SDK (``mcp``).

Built against ``mcp.client.session.ClientSession`` and ``mcp.types.CallToolResult``.
In Phase One development mode (``stub_mode=True`` or no live ``session_factory``),
no external MCP server connection is opened and results are explicitly marked
``is_stub=True``.
"""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Literal

from mcp.client.session import ClientSession
from mcp.types import CallToolResult, TextContent

from gateway.adapters.base import (
    AdapterCallRequest,
    AdapterCallResult,
    AdapterExecutionError,
    CredentialProvider,
    require_allow_decision,
)


@dataclass(frozen=True)
class MCPServerConfig:
    """Transport descriptor for connecting to an authorized MCP server."""

    server_id: str
    transport: Literal["stdio", "streamable_http", "sse"] = "streamable_http"
    endpoint: str | None = None
    command: str | None = None
    args: tuple[str, ...] = ()
    timeout_seconds: float = 5.0
    extra: dict[str, Any] = field(default_factory=dict)


SessionFactory = Callable[
    [MCPServerConfig, dict[str, str]],
    AbstractAsyncContextManager[ClientSession],
]


def _serialize_mcp_result(result: CallToolResult) -> dict[str, Any]:
    """Convert an MCP ``CallToolResult`` into a JSON-safe dictionary."""
    content_items: list[dict[str, Any]] = []
    for item in result.content:
        if isinstance(item, TextContent):
            content_items.append({"type": "text", "text": item.text})
        else:
            content_items.append(item.model_dump(mode="json"))

    return {
        "is_error": bool(result.isError),
        "content": content_items,
    }


class MCPToolAdapter:
    """MCP Python SDK tool-call adapter foundation.

    Enforces ``require_allow_decision`` prior to retrieving credentials or
    opening an MCP ``ClientSession``.
    """

    adapter_type = "mcp"

    def __init__(
        self,
        *,
        server_configs: dict[str, MCPServerConfig] | None = None,
        session_factory: SessionFactory | None = None,
        credential_provider: CredentialProvider | None = None,
        timeout_seconds: float = 5.0,
        stub_mode: bool = True,
    ) -> None:
        self.server_configs = dict(server_configs or {})
        self._session_factory = session_factory
        self._credential_provider = credential_provider
        self.timeout_seconds = timeout_seconds
        self.stub_mode = stub_mode

    async def execute(self, call: AdapterCallRequest) -> AdapterCallResult:
        # Step 1: Fail-closed allow check before credentials or MCP transport.
        require_allow_decision(call)

        if self.stub_mode or self._session_factory is None:
            return AdapterCallResult(
                adapter_type=self.adapter_type,
                tool_name=call.tool_name,
                status="stub_executed",
                output={
                    "message": (
                        "Phase One MCP adapter foundation stub — "
                        "no external MCP server call was made."
                    ),
                    "server_id": call.server_id,
                    "endpoint": call.endpoint,
                    "tool_name": call.tool_name,
                },
                is_stub=True,
            )

        server_cfg = self.server_configs.get(call.server_id) or MCPServerConfig(
            server_id=call.server_id,
            endpoint=call.endpoint,
            timeout_seconds=self.timeout_seconds,
        )

        # Step 2: Retrieve scoped headers ONLY after final allow decision.
        headers: dict[str, str] = {}
        if self._credential_provider is not None:
            headers.update(
                self._credential_provider.get_headers(call.tool_name, call.server_id)
            )

        try:
            async with self._session_factory(server_cfg, headers) as session:
                await session.initialize()
                mcp_result = await session.call_tool(
                    name=call.tool_name,
                    arguments=call.arguments,
                    read_timeout_seconds=timedelta(seconds=server_cfg.timeout_seconds),
                )
        except AdapterExecutionError:
            raise
        except Exception as error:
            raise AdapterExecutionError(
                f"MCP tool call failed for '{call.tool_name}': {type(error).__name__}"
            ) from error

        serialized = _serialize_mcp_result(mcp_result)
        return AdapterCallResult(
            adapter_type=self.adapter_type,
            tool_name=call.tool_name,
            status="error" if serialized["is_error"] else "executed",
            output=serialized,
            is_stub=False,
        )


def list_supported_transports() -> list[str]:
    """Return MCP transport names defined by this foundation adapter."""
    return ["stdio", "streamable_http", "sse"]


__all__ = [
    "AsyncIterator",
    "MCPServerConfig",
    "MCPToolAdapter",
    "SessionFactory",
    "list_supported_transports",
]
