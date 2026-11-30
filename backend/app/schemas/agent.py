import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class AgentRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID | None
    name: str
    agent_type: str
    capabilities: dict[str, Any]
    is_active: bool
    created_at: datetime
    updated_at: datetime
