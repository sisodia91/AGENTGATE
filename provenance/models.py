
from datetime import datetime, timezone
from enum import Enum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field


class LabelCategory(str, Enum):
    """Categories of untrusted content."""

    PROMPT_INJECTION = "prompt_injection"
    UNTRUSTED_USER_INPUT = "untrusted_user_input"
    UNTRUSTED_TOOL_OUTPUT = "untrusted_tool_output"
    EXTERNAL_CONTENT = "external_content"
    UNKNOWN = "unknown"


class CreateProvenanceLabel(BaseModel):
    """Input required to register an untrusted-content label."""

    model_config = ConfigDict(extra="forbid")

    category: LabelCategory

    source: str = Field(
        min_length=1,
        max_length=100
    )

    description: str = Field(
        min_length=1,
        max_length=500
    )

    content_ref: str | None = Field(
        default=None,
        max_length=255
    )

    content_sha256: str | None = Field(
        default=None,
        pattern=r"^[a-fA-F0-9]{64}$"
    )


class ProvenanceLabel(CreateProvenanceLabel):
    """Complete provenance label stored for a session."""

    label_id: UUID = Field(default_factory=uuid4)

    session_id: str = Field(
        min_length=1,
        max_length=128
    )

    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
