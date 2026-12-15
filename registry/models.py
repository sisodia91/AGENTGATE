from datetime import datetime, timezone
from pydantic import BaseModel, Field


class Agent(BaseModel):
    agent_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    is_active: bool = True
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

class Tool(BaseModel):
    tool_name: str = Field(min_length=1)
    description: str = ""
    server_id: str = Field(min_length=1)
    version: str = "1.0.0"
    manifest_hash: str | None = None
    is_active: bool = True
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

class MCPServer(BaseModel):
    server_id: str = Field(min_length=1)
    name: str = Field(min_length=1)
    endpoint: str = Field(min_length=1)
    is_active: bool = Field(strict=True)