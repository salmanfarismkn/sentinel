"""Persist versioned security policies and immutable decisions.

Revision ID: 0014_security_policies
Revises: 0013_container_finding_metadata
Create Date: 2026-12-04
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0014_security_policies"
down_revision: Union[str, None] = "0013_container_finding_metadata"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "security_policies",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("latest_version", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), server_default=sa.true(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_security_policies_tenant_name"),
        sa.CheckConstraint("latest_version >= 1", name="ck_security_policies_latest_version"),
    )
    op.create_index(
        "ix_security_policies_tenant_active", "security_policies", ["tenant_id", "active"]
    )
    op.create_table(
        "security_policy_versions",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("policy_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("definition", sa.JSON(), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["policy_id"], ["security_policies.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "policy_id", "version", name="uq_security_policy_versions_policy_version"
        ),
        sa.CheckConstraint("version >= 1", name="ck_security_policy_versions_version"),
    )
    op.create_table(
        "security_policy_exceptions",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("policy_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("rule_id", sa.String(length=100), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("justification", sa.String(length=2000), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["policy_id"], ["security_policies.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint(
            "length(trim(justification)) >= 8",
            name="ck_security_policy_exceptions_justification",
        ),
    )
    op.create_index(
        "ix_security_policy_exceptions_policy_expiry",
        "security_policy_exceptions",
        ["policy_id", "expires_at", "revoked_at"],
    )
    op.create_table(
        "security_policy_decisions",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("container_scan_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("commit_sha", sa.String(length=64), nullable=False),
        sa.Column("policy_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("policy_version_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("policy_version", sa.Integer(), nullable=False),
        sa.Column("decision", sa.String(length=8), nullable=False),
        sa.Column("triggered_rules", sa.JSON(), nullable=False),
        sa.Column("rejected_evidence", sa.JSON(), nullable=False),
        sa.Column("relevant_findings", sa.JSON(), nullable=False),
        sa.Column("evaluated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["policy_id"], ["security_policies.id"], ondelete="RESTRICT"),
        sa.ForeignKeyConstraint(
            ["policy_version_id"], ["security_policy_versions.id"], ondelete="RESTRICT"
        ),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.CheckConstraint("policy_version >= 1", name="ck_security_policy_decisions_version"),
        sa.CheckConstraint(
            "decision IN ('PASS', 'WARN', 'BLOCK')",
            name="ck_security_policy_decisions_decision",
        ),
    )
    op.create_index(
        "ix_security_policy_decisions_tenant_repo_time",
        "security_policy_decisions",
        ["tenant_id", "repository_id", "evaluated_at"],
    )
    op.create_index("ix_security_policy_decisions_scan", "security_policy_decisions", ["scan_id"])


def downgrade() -> None:
    op.drop_index("ix_security_policy_decisions_scan", table_name="security_policy_decisions")
    op.drop_index(
        "ix_security_policy_decisions_tenant_repo_time", table_name="security_policy_decisions"
    )
    op.drop_table("security_policy_decisions")
    op.drop_index(
        "ix_security_policy_exceptions_policy_expiry", table_name="security_policy_exceptions"
    )
    op.drop_table("security_policy_exceptions")
    op.drop_table("security_policy_versions")
    op.drop_index("ix_security_policies_tenant_active", table_name="security_policies")
    op.drop_table("security_policies")
