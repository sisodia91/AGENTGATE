"""FastAPI application factory and routes for the AgentGate Gateway."""

from __future__ import annotations

from uuid import uuid4

from fastapi import FastAPI, Header, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from audit.log import CorruptedLogError
from gateway.adapters.mcp_adapter import list_supported_transports
from gateway.config import GatewaySettings
from gateway.dependencies import GatewayDependencies, create_default_dev_dependencies
from gateway.logging_utils import get_gateway_logger, log_event
from gateway.models import (
    AdapterStatus,
    ErrorResponse,
    GatewayHealthResponse,
    ToolCallDecision,
    ToolCallRequest,
    ToolSummary,
)
from gateway.service import GatewayService, extract_bearer_token


def create_app(
    deps: GatewayDependencies | None = None,
    settings: GatewaySettings | None = None,
) -> FastAPI:
    """Create a configured FastAPI gateway instance."""
    resolved_settings = settings or (deps.settings if deps is not None else GatewaySettings())
    resolved_deps = deps or create_default_dev_dependencies(resolved_settings)
    logger = get_gateway_logger()
    service = GatewayService(resolved_deps, logger=logger)

    application = FastAPI(
        title=resolved_settings.service_name,
        description=(
            "Phase One AI Agent Security Gateway foundation for validating tool calls, "
            "enforcing identity/registry/provenance/policy checks, returning structured "
            "decisions, and preparing MCP/HTTP tool-call adapters."
        ),
        version=resolved_settings.version,
    )
    application.state.deps = resolved_deps
    application.state.service = service

    # ------------------------------------------------------------------
    # Structured exception handlers (never expose secrets or tracebacks)
    # ------------------------------------------------------------------

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        req_id = str(uuid4())
        details = [
            {
                "loc": [str(part) for part in err.get("loc", ())],
                "msg": str(err.get("msg", "Invalid value")),
                "type": str(err.get("type", "value_error")),
            }
            for err in exc.errors()
        ]
        body = ErrorResponse(
            error_code="VALIDATION_ERROR",
            message="Malformed tool-call request payload",
            request_id=req_id,
            details=details,
        )
        log_event(
            logger,
            "request_validation_error",
            request_id=req_id,
            path=request.url.path,
            error_count=len(details),
        )
        return JSONResponse(status_code=422, content=body.model_dump(mode="json"))

    @application.exception_handler(CorruptedLogError)
    async def corrupted_audit_handler(
        request: Request, exc: CorruptedLogError
    ) -> JSONResponse:
        req_id = str(uuid4())
        body = ErrorResponse(
            error_code="AUDIT_LOG_CORRUPTED",
            message="Audit log integrity verification failed; gateway failing closed",
            request_id=req_id,
        )
        log_event(logger, "audit_log_corrupted", request_id=req_id, path=request.url.path)
        return JSONResponse(status_code=503, content=body.model_dump(mode="json"))

    @application.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        req_id = str(uuid4())
        body = ErrorResponse(
            error_code="HTTP_ERROR",
            message=str(exc.detail),
            request_id=req_id,
        )
        return JSONResponse(status_code=exc.status_code, content=body.model_dump(mode="json"))

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = str(uuid4())
        log_event(
            logger,
            "unhandled_error",
            request_id=req_id,
            path=request.url.path,
            error_type=type(exc).__name__,
        )
        body = ErrorResponse(
            error_code="INTERNAL_ERROR",
            message="An internal gateway error occurred",
            request_id=req_id,
        )
        return JSONResponse(status_code=500, content=body.model_dump(mode="json"))

    # ------------------------------------------------------------------
    # Routes
    # ------------------------------------------------------------------

    @application.get("/", tags=["Health"])
    def root() -> dict[str, str]:
        return {
            "service": resolved_settings.service_name,
            "version": resolved_settings.version,
            "phase": "Phase One foundation (development stubs active by default)",
            "docs": "/docs",
        }

    @application.get("/health", response_model=GatewayHealthResponse, tags=["Health"])
    def health() -> GatewayHealthResponse:
        policy_mode = "opa" if resolved_settings.opa_url else "local_dev_fallback"
        notes = [
            "Phase One development foundation; external tool execution disabled by default.",
        ]
        if policy_mode == "local_dev_fallback":
            notes.append("Using local_dev_fallback policy evaluator (OPA URL not configured).")
        if resolved_settings.approval_api_url is None:
            notes.append("Approval API URL not configured; require_approval returns decision only.")
        return GatewayHealthResponse(
            status="healthy",
            service=resolved_settings.service_name,
            version=resolved_settings.version,
            environment=resolved_settings.environment,
            auth_required=resolved_settings.require_auth,
            policy_mode=policy_mode,
            execute_tools_on_allow=resolved_settings.execute_tools_on_allow,
            registered_tools=len(resolved_deps.registry_guard.tool_registry.list_tools()),
            notes=notes,
        )

    @application.get("/tools", response_model=list[ToolSummary], tags=["Registry"])
    def list_tools() -> list[ToolSummary]:
        guard = resolved_deps.registry_guard
        summaries: list[ToolSummary] = []
        for tool in guard.tool_registry.list_tools():
            server = guard.allowlist.get_server(tool.server_id)
            summaries.append(
                ToolSummary(
                    tool_name=tool.tool_name,
                    server_id=tool.server_id,
                    version=tool.version,
                    description=tool.description,
                    is_active=tool.is_active,
                    endpoint=server.endpoint if server else None,
                )
            )
        return summaries

    @application.get("/v1/adapters", response_model=list[AdapterStatus], tags=["Adapters"])
    def list_adapters() -> list[AdapterStatus]:
        mcp_is_stub = bool(getattr(resolved_deps.mcp_adapter, "stub_mode", True))
        http_is_stub = bool(getattr(resolved_deps.http_adapter, "stub_mode", True))
        transports = ", ".join(list_supported_transports())
        return [
            AdapterStatus(
                name="MCPToolAdapter",
                protocol="mcp",
                status="foundation_stub" if mcp_is_stub else "configured",
                description=f"MCP Python SDK adapter foundation (transports: {transports}).",
            ),
            AdapterStatus(
                name="HTTPToolAdapter",
                protocol="http",
                status="foundation_stub" if http_is_stub else "configured",
                description="Async HTTPX adapter foundation with strict post-allow gate.",
            ),
        ]

    @application.post(
        "/v1/tool-calls",
        response_model=ToolCallDecision,
        tags=["Tool Calls"],
        responses={
            401: {"model": ToolCallDecision, "description": "Authentication failed"},
            403: {"model": ToolCallDecision, "description": "Request denied by security policy or kill switch"},
            404: {"model": ToolCallDecision, "description": "Unknown or inactive tool"},
            422: {"model": ErrorResponse, "description": "Malformed request or invalid tool arguments"},
            503: {"model": ErrorResponse, "description": "Audit log corrupted or approval service unavailable"},
        },
    )
    async def evaluate_tool_call(
        payload: ToolCallRequest,
        authorization: str | None = Header(default=None),
    ) -> JSONResponse:
        bearer_token = extract_bearer_token(authorization)
        result = await service.evaluate_tool_call(payload, bearer_token=bearer_token)
        return JSONResponse(
            status_code=result.status_code,
            content=result.payload.model_dump(mode="json"),
        )

    return application


app = create_app()
