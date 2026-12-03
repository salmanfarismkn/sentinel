"""Persist container images, scans, and normalized findings.

Revision ID: 0012_container_security
Revises: 0011_secret_detection
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0012_container_security"
down_revision: Union[str, None] = "0011_secret_detection"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(
        *values,
        name=name,
        native_enum=False,
        create_constraint=True,
    )


def upgrade() -> None:
    op.create_table(
        "container_images",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("reference", sa.String(length=512), nullable=False),
        sa.Column("digest", sa.String(length=71), nullable=True),
        sa.Column("registry_host", sa.String(length=255), nullable=False),
        sa.Column("encrypted_credentials", sa.Text(), nullable=True),
        sa.Column(
            "status",
            _enum("container_image_status", "ACTIVE", "REMOVED"),
            server_default="ACTIVE",
            nullable=False,
        ),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"], ["users.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "repository_id",
            "reference",
            name="uq_container_images_repository_reference",
        ),
    )
    op.create_index(
        "ix_container_images_tenant_repository",
        "container_images",
        ["tenant_id", "repository_id"],
    )
    op.create_table(
        "container_scans",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("image_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("requested_digest", sa.String(length=71), nullable=True),
        sa.Column("scanned_digest", sa.String(length=71), nullable=True),
        sa.Column(
            "state",
            _enum(
                "container_scan_state",
                "QUEUED",
                "RUNNING",
                "RETRYING",
                "COMPLETED",
                "FAILED",
            ),
            server_default="QUEUED",
            nullable=False,
        ),
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
        sa.Column("max_attempts", sa.Integer(), nullable=False),
        sa.Column("tool_version", sa.String(length=64), nullable=True),
        sa.Column("report_sha256", sa.String(length=64), nullable=True),
        sa.Column("report_size_bytes", sa.Integer(), nullable=True),
        sa.Column("last_error_code", sa.String(length=100), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "attempt_count >= 0",
            name="ck_container_scans_attempt_nonnegative",
        ),
        sa.CheckConstraint(
            "max_attempts >= 1",
            name="ck_container_scans_max_attempts_positive",
        ),
        sa.CheckConstraint(
            "state != 'RUNNING' OR lease_expires_at IS NOT NULL",
            name="ck_container_scans_running_lease",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["image_id"], ["container_images.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_container_scans_image_created",
        "container_scans",
        ["image_id", "created_at"],
    )
    op.create_index(
        "ix_container_scans_state_lease",
        "container_scans",
        ["state", "lease_expires_at"],
    )
    op.create_index("ix_container_scans_tenant_id", "container_scans", ["tenant_id"])
    op.create_index(
        "ix_container_scans_repository_id",
        "container_scans",
        ["repository_id"],
    )
    op.create_table(
        "container_scan_outbox",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("publish_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error_code", sa.String(length=100), nullable=True),
        sa.ForeignKeyConstraint(["scan_id"], ["container_scans.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_container_scan_outbox_pending",
        "container_scan_outbox",
        ["published_at", "available_at"],
    )
    op.create_index(
        "ix_container_scan_outbox_scan_id",
        "container_scan_outbox",
        ["scan_id"],
    )
    op.create_table(
        "container_findings",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("container_scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column("finding_type", sa.String(length=32), nullable=False),
        sa.Column("vulnerability_id", sa.String(length=128), nullable=False),
        sa.Column("source", sa.String(length=2048), nullable=True),
        sa.Column("component_name", sa.String(length=1024), nullable=True),
        sa.Column("component_purl", sa.String(length=2048), nullable=True),
        sa.Column("installed_version", sa.String(length=1024), nullable=True),
        sa.Column("fixed_version", sa.String(length=1024), nullable=True),
        sa.Column("package_type", sa.String(length=64), nullable=True),
        sa.Column("target", sa.String(length=2048), nullable=True),
        sa.Column("severity", sa.String(length=16), nullable=True),
        sa.Column("severity_raw", sa.String(length=64), nullable=True),
        sa.Column("cvss_score", sa.Float(), nullable=True),
        sa.Column("cvss_vector", sa.String(length=512), nullable=True),
        sa.Column("cvss_metadata", sa.JSON(), nullable=False),
        sa.Column("title", sa.String(length=1024), nullable=True),
        sa.Column("description", sa.Text(), nullable=True),
        sa.Column("references", sa.JSON(), nullable=False),
        sa.Column("misconfiguration_type", sa.String(length=128), nullable=True),
        sa.Column("resolution", sa.Text(), nullable=True),
        sa.Column(
            "remediation_status",
            _enum(
                "container_remediation_status",
                "OPEN",
                "ACKNOWLEDGED",
                "RESOLVED",
            ),
            server_default="OPEN",
            nullable=False,
        ),
        sa.Column("updated_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "severity IS NULL OR severity IN "
            "('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_container_findings_severity",
        ),
        sa.CheckConstraint(
            "cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10",
            name="ck_container_findings_cvss_range",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["container_scan_id"], ["container_scans.id"], ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["updated_by_user_id"], ["users.id"], ondelete="SET NULL"
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "container_scan_id",
            "fingerprint",
            name="uq_container_findings_scan_fingerprint",
        ),
    )
    op.create_index(
        "ix_container_findings_tenant_scan",
        "container_findings",
        ["tenant_id", "container_scan_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_container_findings_tenant_scan", table_name="container_findings")
    op.drop_table("container_findings")
    op.drop_index("ix_container_scan_outbox_scan_id", table_name="container_scan_outbox")
    op.drop_index("ix_container_scan_outbox_pending", table_name="container_scan_outbox")
    op.drop_table("container_scan_outbox")
    op.drop_index("ix_container_scans_repository_id", table_name="container_scans")
    op.drop_index("ix_container_scans_tenant_id", table_name="container_scans")
    op.drop_index("ix_container_scans_state_lease", table_name="container_scans")
    op.drop_index("ix_container_scans_image_created", table_name="container_scans")
    op.drop_table("container_scans")
    op.drop_index("ix_container_images_tenant_repository", table_name="container_images")
    op.drop_table("container_images")
