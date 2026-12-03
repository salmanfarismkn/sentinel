"""Persist redacted Gitleaks findings and occurrences.

Revision ID: 0011_secret_detection
Revises: 0010_contextual_risk
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0011_secret_detection"
down_revision: Union[str, None] = "0010_contextual_risk"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_FINDING_STATES = ("NEW", "ACTIVE", "RESOLVED")


def upgrade() -> None:
    op.create_table(
        "secret_findings",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_profile", sa.String(length=100), nullable=False),
        sa.Column("branch", sa.String(length=255), nullable=False),
        sa.Column("finding_type", sa.String(length=32), nullable=False),
        sa.Column("file_path", sa.String(length=2048), nullable=False),
        sa.Column("line_number", sa.Integer(), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("redacted_evidence", sa.String(length=256), nullable=False),
        sa.Column("fingerprint", sa.String(length=64), nullable=False),
        sa.Column(
            "status",
            sa.Enum(
                *_FINDING_STATES,
                name="secret_finding_status",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("suppressed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("suppression_justification", sa.Text(), nullable=True),
        sa.Column("suppressed_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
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
        sa.CheckConstraint("line_number >= 1", name="ck_secret_findings_line_positive"),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(
            ["suppressed_by_user_id"],
            ["users.id"],
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "repository_id",
            "scan_profile",
            "branch",
            "fingerprint",
            name="uq_secret_findings_repository_profile_branch_fingerprint",
        ),
    )
    op.create_index(
        "ix_secret_findings_tenant_repository",
        "secret_findings",
        ["tenant_id", "repository_id"],
    )
    op.create_index(
        "ix_secret_findings_profile_status",
        "secret_findings",
        ["repository_id", "scan_profile", "branch", "status"],
    )
    op.create_table(
        "secret_finding_occurrences",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("file_path", sa.String(length=2048), nullable=False),
        sa.Column("line_number", sa.Integer(), nullable=False),
        sa.Column("redacted_evidence", sa.String(length=256), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "line_number >= 1",
            name="ck_secret_finding_occurrences_line_positive",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["secret_findings.id"],
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "finding_id",
            "scan_job_id",
            "commit_sha",
            name="uq_secret_finding_occurrences_finding_job_commit",
        ),
    )
    op.create_index(
        "ix_secret_finding_occurrences_scan_job",
        "secret_finding_occurrences",
        ["scan_job_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_secret_finding_occurrences_scan_job",
        table_name="secret_finding_occurrences",
    )
    op.drop_table("secret_finding_occurrences")
    op.drop_index("ix_secret_findings_profile_status", table_name="secret_findings")
    op.drop_index("ix_secret_findings_tenant_repository", table_name="secret_findings")
    op.drop_table("secret_findings")
