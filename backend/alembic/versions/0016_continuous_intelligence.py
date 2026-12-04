"""Support continuous vulnerability intelligence correlation.

Revision ID: 0016_continuous_intelligence
Revises: 0015_ci_repository_credentials
Create Date: 2026-12-04
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0016_continuous_intelligence"
down_revision: Union[str, None] = "0015_ci_repository_credentials"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "scan_sbom_components",
        sa.Column("osv_query_key", sa.String(length=64), nullable=True),
    )
    op.create_index(
        "ix_scan_sbom_components_osv_query_key",
        "scan_sbom_components",
        ["osv_query_key"],
    )
    op.add_column(
        "security_policy_decisions",
        sa.Column(
            "evaluation_source",
            sa.String(length=32),
            server_default="MANUAL",
            nullable=False,
        ),
    )
    op.create_table(
        "security_events",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("vulnerability_scan_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("dedupe_key", sa.String(length=128), nullable=False),
        sa.Column("payload", sa.JSON(), nullable=False),
        sa.Column(
            "notification_state",
            sa.String(length=16),
            server_default="PENDING",
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("delivered_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["vulnerability_scan_id"],
            ["vulnerability_scans.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["scan_vulnerability_findings.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "tenant_id",
            "dedupe_key",
            name="uq_security_events_tenant_dedupe",
        ),
    )
    op.create_index(
        "ix_security_events_notification_state_created",
        "security_events",
        ["notification_state", "created_at"],
    )
    op.create_index(
        "ix_security_events_tenant_repository_created",
        "security_events",
        ["tenant_id", "repository_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_security_events_tenant_repository_created",
        table_name="security_events",
    )
    op.drop_index(
        "ix_security_events_notification_state_created",
        table_name="security_events",
    )
    op.drop_table("security_events")
    op.drop_column("security_policy_decisions", "evaluation_source")
    op.drop_index(
        "ix_scan_sbom_components_osv_query_key",
        table_name="scan_sbom_components",
    )
    op.drop_column("scan_sbom_components", "osv_query_key")
