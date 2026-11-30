"""v0.2.0 target registry enums and models

Revision ID: b7c4e91f2a10
Revises: aab33860b688
Create Date: 2026-11-30 23:55:00.000000

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

# revision identifiers, used by Alembic.
revision: str = "b7c4e91f2a10"
down_revision: Union[str, None] = "aab33860b688"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_TARGET_TYPE_MAP = {
    "web": "domain",
    "api": "api",
    "repo": "repository",
    "linux": "server",
    "docker": "server",
    "aws": "server",
    "cloudflare": "domain",
}


def upgrade() -> None:
    # --- New enum types used by new columns / tables ---
    environment = postgresql.ENUM(
        "development",
        "staging",
        "production",
        name="environment",
        create_type=False,
    )
    environment.create(op.get_bind(), checkfirst=True)

    scope_type = postgresql.ENUM(
        "domain",
        "hostname",
        "ip",
        "cidr",
        "repository",
        name="scope_type",
        create_type=False,
    )
    scope_type.create(op.get_bind(), checkfirst=True)

    scope_permission = postgresql.ENUM(
        "passive",
        "active",
        name="scope_permission",
        create_type=False,
    )
    scope_permission.create(op.get_bind(), checkfirst=True)

    scan_mode = postgresql.ENUM(
        "passive",
        "active",
        name="scan_mode",
        create_type=False,
    )
    scan_mode.create(op.get_bind(), checkfirst=True)

    decision_verdict = postgresql.ENUM(
        "allowed",
        "denied",
        name="decision_verdict",
        create_type=False,
    )
    decision_verdict.create(op.get_bind(), checkfirst=True)

    # --- Safe TargetType remapping: new enum → ALTER USING → drop old ---
    target_type_new = postgresql.ENUM(
        "domain",
        "api",
        "ip_range",
        "repository",
        "server",
        name="target_type_new",
        create_type=False,
    )
    target_type_new.create(op.get_bind(), checkfirst=True)

    case_arms = " ".join(
        f"WHEN '{old}' THEN '{new}'::target_type_new"
        for old, new in _TARGET_TYPE_MAP.items()
    )
    op.execute(
        f"""
        ALTER TABLE security_targets
        ALTER COLUMN target_type TYPE target_type_new
        USING (
            CASE target_type::text
                {case_arms}
                ELSE target_type::text::target_type_new
            END
        )
        """
    )
    op.execute("DROP TYPE target_type")
    op.execute("ALTER TYPE target_type_new RENAME TO target_type")

    # --- Extend security_targets ---
    op.add_column(
        "security_targets",
        sa.Column("name", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "security_targets",
        sa.Column(
            "environment",
            environment,
            nullable=False,
            server_default="development",
        ),
    )
    op.add_column(
        "security_targets",
        sa.Column("description", sa.Text(), nullable=True),
    )
    op.execute(
        "UPDATE security_targets SET name = display_name WHERE name IS NULL"
    )
    op.alter_column("security_targets", "name", nullable=False)
    op.alter_column("security_targets", "environment", server_default=None)

    # --- New tables ---
    op.create_table(
        "target_scopes",
        sa.Column("target_id", sa.UUID(), nullable=False),
        sa.Column("scope_type", scope_type, nullable=False),
        sa.Column("scope_value", sa.String(length=512), nullable=False),
        sa.Column("permission", scope_permission, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["security_targets.id"],
            name=op.f("fk_target_scopes_target_id_security_targets"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_target_scopes")),
        sa.UniqueConstraint(
            "target_id",
            "scope_type",
            "scope_value",
            name="uq_target_scopes_target_type_value",
        ),
    )
    op.create_index(
        op.f("ix_target_scopes_target_id"),
        "target_scopes",
        ["target_id"],
        unique=False,
    )
    op.create_index(
        "ix_target_scopes_scope_type_scope_value",
        "target_scopes",
        ["scope_type", "scope_value"],
        unique=False,
    )

    op.create_table(
        "scan_profiles",
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("scan_mode", scan_mode, nullable=False),
        sa.Column("rate_limit", sa.Integer(), nullable=False),
        sa.Column("timeout_seconds", sa.Integer(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("id", sa.UUID(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_scan_profiles")),
        sa.UniqueConstraint("name", name=op.f("uq_scan_profiles_name")),
    )

    op.create_table(
        "authorization_decisions",
        sa.Column("target_id", sa.UUID(), nullable=True),
        sa.Column("requested_action", sa.String(length=255), nullable=False),
        sa.Column(
            "requested_scope",
            postgresql.JSONB(astext_type=sa.Text()),
            nullable=False,
        ),
        sa.Column("decision", decision_verdict, nullable=False),
        sa.Column("reason", sa.Text(), nullable=False),
        sa.Column("actor", sa.String(length=255), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("id", sa.UUID(), nullable=False),
        sa.ForeignKeyConstraint(
            ["target_id"],
            ["security_targets.id"],
            name=op.f("fk_authorization_decisions_target_id_security_targets"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_authorization_decisions")),
    )
    op.create_index(
        op.f("ix_authorization_decisions_target_id"),
        "authorization_decisions",
        ["target_id"],
        unique=False,
    )

    # Seed default-passive scan profile
    op.execute(
        sa.text(
            """
            INSERT INTO scan_profiles (
                id, name, description, scan_mode, rate_limit,
                timeout_seconds, enabled, created_at, updated_at
            ) VALUES (
                gen_random_uuid(),
                'default-passive',
                'Conservative default passive scan profile',
                'passive',
                30,
                60,
                true,
                NOW(),
                NOW()
            )
            ON CONFLICT (name) DO NOTHING
            """
        )
    )


def downgrade() -> None:
    op.drop_index(
        op.f("ix_authorization_decisions_target_id"),
        table_name="authorization_decisions",
    )
    op.drop_table("authorization_decisions")
    op.drop_table("scan_profiles")
    op.drop_index(
        "ix_target_scopes_scope_type_scope_value",
        table_name="target_scopes",
    )
    op.drop_index(op.f("ix_target_scopes_target_id"), table_name="target_scopes")
    op.drop_table("target_scopes")

    op.drop_column("security_targets", "description")
    op.drop_column("security_targets", "environment")
    op.drop_column("security_targets", "name")

    # Reverse TargetType remap (lossy for collapsed values)
    target_type_old = postgresql.ENUM(
        "web",
        "api",
        "repo",
        "linux",
        "aws",
        "cloudflare",
        "docker",
        name="target_type_old",
        create_type=False,
    )
    target_type_old.create(op.get_bind(), checkfirst=True)

    reverse_map = {
        "domain": "web",
        "api": "api",
        "ip_range": "web",
        "repository": "repo",
        "server": "linux",
    }
    case_arms = " ".join(
        f"WHEN '{new}' THEN '{old}'::target_type_old"
        for new, old in reverse_map.items()
    )
    op.execute(
        f"""
        ALTER TABLE security_targets
        ALTER COLUMN target_type TYPE target_type_old
        USING (
            CASE target_type::text
                {case_arms}
                ELSE 'web'::target_type_old
            END
        )
        """
    )
    op.execute("DROP TYPE target_type")
    op.execute("ALTER TYPE target_type_old RENAME TO target_type")

    op.execute("DROP TYPE IF EXISTS decision_verdict")
    op.execute("DROP TYPE IF EXISTS scan_mode")
    op.execute("DROP TYPE IF EXISTS scope_permission")
    op.execute("DROP TYPE IF EXISTS scope_type")
    op.execute("DROP TYPE IF EXISTS environment")
