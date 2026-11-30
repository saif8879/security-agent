import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, UUIDPrimaryKeyMixin, utcnow
from backend.app.models.enums import DecisionVerdict


class AuthorizationDecision(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "authorization_decisions"

    target_id: Mapped[uuid.UUID | None] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("security_targets.id"),
        nullable=True,
        index=True,
    )
    requested_action: Mapped[str] = mapped_column(String(255), nullable=False)
    requested_scope: Mapped[dict[str, Any]] = mapped_column(
        JSONB, nullable=False, default=dict
    )
    decision: Mapped[DecisionVerdict] = mapped_column(
        SAEnum(
            DecisionVerdict,
            name="decision_verdict",
            native_enum=True,
            values_callable=lambda enum_cls: [member.value for member in enum_cls],
        ),
        nullable=False,
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    actor: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
