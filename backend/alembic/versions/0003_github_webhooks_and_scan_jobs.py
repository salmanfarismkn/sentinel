"""Add GitHub credentials, webhook deliveries, and deduplicated scan jobs.

Revision ID: 0003_github_jobs
Revises: 0002_identity_and_repositories
Create Date: 2026-12-03
"""

import enum
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0003_github_jobs"
down_revision: Union[str, None] = "0002_identity_and_repositories"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


class GitHubCredentialType(str, enum.Enum):
    PERSONAL_ACCESS_TOKEN = "personal_access_token"


class GitHubWebhookDeliveryState(str, enum.Enum):
    ACCEPTED = "accepted"
    IGNORED = "ignored"


class ScanJobState(str, enum.Enum):
    PENDING = "pending"
    ENQUEUED = "enqueued"
    QUEUED = "queued"


def _enum_column(enum_type: type[enum.Enum], name: str) -> sa.Enum:
    return sa.Enum(
        enum_type,
        name=name,
        native_enum=False,
        create_constraint=True,
        values_callable=lambda values: [value.value for value in values],
    )


def upgrade() -> None:
    op.create_table(
        "github_connections",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "credential_type",
            _enum_column(GitHubCredentialType, "github_credential_type"),
            nullable=False,
        ),
        sa.Column("encrypted_token", sa.String(length=2048), nullable=False),
        sa.Column("github_user_id", sa.String(length=64), nullable=False),
        sa.Column("github_login", sa.String(length=255), nullable=False),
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
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.UniqueConstraint("tenant_id", name="uq_github_connections_tenant_id"),
    )
    op.create_table(
        "scan_jobs",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("branch", sa.String(length=255), nullable=False),
        sa.Column("scan_profile", sa.String(length=100), server_default="default", nullable=False),
        sa.Column("source_event", sa.String(length=32), nullable=False),
        sa.Column("pull_request_number", sa.Integer(), nullable=True),
        sa.Column(
            "state",
            _enum_column(ScanJobState, "scan_job_state"),
            server_default=ScanJobState.PENDING.value,
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("queued_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "repository_id",
            "commit_sha",
            "scan_profile",
            name="uq_scan_jobs_repository_commit_profile",
        ),
    )
    op.create_index("ix_scan_jobs_tenant_id", "scan_jobs", ["tenant_id"])
    op.create_index("ix_scan_jobs_repository_id", "scan_jobs", ["repository_id"])
    op.create_table(
        "github_webhook_deliveries",
        sa.Column("delivery_id", sa.String(length=128), primary_key=True, nullable=False),
        sa.Column("event_type", sa.String(length=64), nullable=False),
        sa.Column("action", sa.String(length=64), nullable=True),
        sa.Column("repository_external_id", sa.String(length=255), nullable=True),
        sa.Column(
            "state",
            _enum_column(
                GitHubWebhookDeliveryState,
                "github_webhook_delivery_state",
            ),
            nullable=False,
        ),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("event_metadata", sa.JSON(), nullable=False),
        sa.Column(
            "received_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="SET NULL"),
    )
    op.create_index(
        "ix_github_webhook_deliveries_received_at",
        "github_webhook_deliveries",
        ["received_at"],
    )
    op.create_table(
        "github_delivery_scan_jobs",
        sa.Column("delivery_id", sa.String(length=128), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["delivery_id"],
            ["github_webhook_deliveries.delivery_id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("delivery_id", "scan_job_id"),
    )


def downgrade() -> None:
    op.drop_table("github_delivery_scan_jobs")
    op.drop_index("ix_github_webhook_deliveries_received_at", table_name="github_webhook_deliveries")
    op.drop_table("github_webhook_deliveries")
    op.drop_index("ix_scan_jobs_repository_id", table_name="scan_jobs")
    op.drop_index("ix_scan_jobs_tenant_id", table_name="scan_jobs")
    op.drop_table("scan_jobs")
    op.drop_table("github_connections")
