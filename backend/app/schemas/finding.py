import uuid
from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from backend.app.models.enums import FindingSeverity


class FindingRead(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    project_id: uuid.UUID
    target_id: uuid.UUID
    scan_job_id: uuid.UUID | None
    severity: FindingSeverity
    title: str
    description: str
    evidence: dict[str, Any]
    created_at: datetime
    updated_at: datetime
