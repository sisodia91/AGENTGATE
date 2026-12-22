from pydantic import BaseModel, ConfigDict, Field, AwareDatetime


class AgentIdentity(BaseModel):

    model_config = ConfigDict(frozen=True)

    agent_id: str = Field(min_length=1)
    subject: str = Field(min_length=1)
    expires_at: AwareDatetime