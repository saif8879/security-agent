"""Authorization check request/response and decision read schemas."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field

from backend.app.models.enums import DecisionVerdict


class AuthorizationCheckRequest(BaseModel):
    target_id: uuid.UUID
    action: str = Field(min_length=1, max_length=255)
    requested_scope: dict[str, Any] = Field(default_factory=dict)
    scan_profile_id: uuid.UUID


class AuthorizationCheckResponse(BaseModel):
    decision: DecisionVerdict
    reason: str
    decision_id: uuid.UUID


class AuthorizationDecisionRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    target_id: uuid.UUID | None
    requested_action: str
    requested_scope: dict[str, Any]
    decision: DecisionVerdict
    reason: str
    actor: str
    created_at: datetime
