import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from backend.app.models.enums import ScopePermission, ScopeType


class ScopeCreate(BaseModel):
    scope_type: ScopeType
    scope_value: str = Field(min_length=1, max_length=512)
    permission: ScopePermission = ScopePermission.passive


class ScopeRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID
    scope_type: ScopeType
    scope_value: str
    permission: ScopePermission
    created_at: datetime
