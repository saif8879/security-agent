import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.models.enums import TargetType


class TargetCreate(BaseModel):
    project_id: uuid.UUID | None = None
    target_type: TargetType
    identifier: str = Field(min_length=1, max_length=512)
    display_name: str = Field(min_length=1, max_length=255)
    scope_metadata: dict[str, Any] = Field(default_factory=dict)
    allow_private_network: bool = False


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    target_type: TargetType
    identifier: str
    display_name: str
    scope_metadata: dict[str, Any]
    allow_private_network: bool
    is_active: bool
    created_at: datetime
    updated_at: datetime
