"""Persist cryptographically verified application artifact provenance.

Revision ID: 0018_application_artifact_provenance
Revises: 0017_policy_eval_fingerprint
Create Date: 2026-12-06
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0018_application_artifact_provenance"
down_revision: Union[str, None] = "0017_policy_eval_fingerprint"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, None] = None


def upgrade() -> None:
    op.create_table(
        "artifact_provenance_verifications",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_sbom_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("artifact_sha256", sa.String(length=64), nullable=False),
        sa.Column("repository_full_name", sa.String(length=255), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("workflow_identity", sa.String(length=512), nullable=False),
        sa.Column("predicate_type", sa.String(length=255), nullable=True),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("verifier", sa.String(length=64), nullable=False),
        sa.Column("verifier_version", sa.String(length=32), nullable=False),
        sa.Column("evidence", sa.JSON(), nullable=False),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint(
            "status IN ('VERIFIED', 'REJECTED', 'ERROR')",
            name="ck_artifact_provenance_verifications_status",
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_sbom_id"], ["scan_sboms.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_artifact_provenance_scan_history",
        "artifact_provenance_verifications",
        ["tenant_id", "scan_job_id", "created_at"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_artifact_provenance_scan_history",
        table_name="artifact_provenance_verifications",
    )
    op.drop_table("artifact_provenance_verifications")
