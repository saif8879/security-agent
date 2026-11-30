import uuid
from datetime import datetime
from typing import Any, Self

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.models.enums import Environment, TargetType


class TargetCreate(BaseModel):
    project_id: uuid.UUID | None = None
    target_type: TargetType
    identifier: str = Field(min_length=1, max_length=512)
    name: str | None = Field(default=None, min_length=1, max_length=255)
    display_name: str | None = Field(default=None, min_length=1, max_length=255)
    environment: Environment = Environment.development
    description: str | None = None
    scope_metadata: dict[str, Any] = Field(default_factory=dict)
    allow_private_network: bool = False

    @model_validator(mode="after")
    def sync_name_and_display_name(self) -> Self:
        if self.name is None and self.display_name is None:
            raise ValueError("either name or display_name is required")
        if self.name is None:
            object.__setattr__(self, "name", self.display_name)
        if self.display_name is None:
            object.__setattr__(self, "display_name", self.name)
        return self


class TargetPatch(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=255)
    description: str | None = None
    environment: Environment | None = None
    allow_private_network: bool | None = None
    is_active: bool | None = None


class TargetRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    target_type: TargetType
    identifier: str
    name: str
    display_name: str
    environment: Environment
    description: str | None
    scope_metadata: dict[str, Any]
    allow_private_network: bool
    is_active: bool
    created_at: datetime
    updated_at: datetime
