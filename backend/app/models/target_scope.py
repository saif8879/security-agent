import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum as SAEnum, ForeignKey, Index, String, UniqueConstraint
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.base import Base, UUIDPrimaryKeyMixin, utcnow
from backend.app.models.enums import ScopePermission, ScopeType


class TargetScope(UUIDPrimaryKeyMixin, Base):
    __tablename__ = "target_scopes"
    __table_args__ = (
        UniqueConstraint(
            "target_id",
            "scope_type",
            "scope_value",
            name="uq_target_scopes_target_type_value",
        ),
        Index("ix_target_scopes_scope_type_scope_value", "scope_type", "scope_value"),
    )

    target_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        ForeignKey("security_targets.id"),
        nullable=False,
        index=True,
    )
    scope_type: Mapped[ScopeType] = mapped_column(
        SAEnum(
            ScopeType,
            name="scope_type",
            native_enum=True,
            values_callable=lambda enum_cls: [member.value for member in enum_cls],
        ),
        nullable=False,
    )
    scope_value: Mapped[str] = mapped_column(String(512), nullable=False)
    permission: Mapped[ScopePermission] = mapped_column(
        SAEnum(
            ScopePermission,
            name="scope_permission",
            native_enum=True,
            values_callable=lambda enum_cls: [member.value for member in enum_cls],
        ),
        nullable=False,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utcnow, nullable=False
    )
