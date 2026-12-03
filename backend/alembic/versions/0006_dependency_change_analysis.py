"""Persist dependency comparisons between consecutive branch scans.

Revision ID: 0006_dependency_change_analysis
Revises: 0005_sbom_persistence
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0006_dependency_change_analysis"
down_revision: Union[str, None] = "0005_sbom_persistence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


_CLASSIFICATIONS = (
    "NORMAL",
    "NEW_DEPENDENCY",
    "VERSION_CHANGE",
    "UNEXPECTED_CHANGE",
    "INSUFFICIENT_METADATA",
)


def upgrade() -> None:
    op.create_table(
        "scan_sbom_comparisons",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("previous_sbom_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("current_sbom_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("branch", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["previous_sbom_id"], ["scan_sboms.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["current_sbom_id"], ["scan_sboms.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("current_sbom_id", name="uq_scan_sbom_comparisons_current"),
        sa.UniqueConstraint(
            "previous_sbom_id",
            "current_sbom_id",
            name="uq_scan_sbom_comparisons_pair",
        ),
    )
    op.create_index(
        "ix_scan_sbom_comparisons_tenant_id",
        "scan_sbom_comparisons",
        ["tenant_id"],
    )
    op.create_index(
        "ix_scan_sbom_comparisons_repository_id",
        "scan_sbom_comparisons",
        ["repository_id"],
    )
    op.create_index(
        "ix_scan_sbom_comparisons_repository_branch",
        "scan_sbom_comparisons",
        ["repository_id", "branch"],
    )
    op.create_table(
        "scan_dependency_changes",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("comparison_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("change_kind", sa.String(length=64), nullable=False),
        sa.Column(
            "classification",
            sa.Enum(
                *_CLASSIFICATIONS,
                name="dependency_change_classification",
                native_enum=False,
                create_constraint=True,
            ),
            nullable=False,
        ),
        sa.Column("component_identity", sa.String(length=2048), nullable=False),
        sa.Column("component_name", sa.String(length=1024), nullable=False),
        sa.Column("ecosystem", sa.String(length=64), nullable=True),
        sa.Column("old_purl", sa.String(length=2048), nullable=True),
        sa.Column("new_purl", sa.String(length=2048), nullable=True),
        sa.Column("old_version", sa.String(length=1024), nullable=True),
        sa.Column("new_version", sa.String(length=1024), nullable=True),
        sa.Column("old_supplier", sa.String(length=1024), nullable=True),
        sa.Column("new_supplier", sa.String(length=1024), nullable=True),
        sa.Column("old_hashes", sa.JSON(), nullable=True),
        sa.Column("new_hashes", sa.JSON(), nullable=True),
        sa.Column("old_direct", sa.Boolean(), nullable=True),
        sa.Column("new_direct", sa.Boolean(), nullable=True),
        sa.Column("relationship_source", sa.String(length=2048), nullable=True),
        sa.Column("relationship_target", sa.String(length=2048), nullable=True),
        sa.Column("anomaly_indicators", sa.JSON(), nullable=False),
        sa.CheckConstraint(
            "change_kind IN ("
            "'dependency_added', 'direct_dependency_added', 'transitive_dependency_added', "
            "'dependency_removed', 'version_upgrade', 'version_downgrade', 'version_changed', "
            "'identity_changed', 'relationship_added', 'relationship_removed', "
            "'dependency_scope_changed', 'component_hash_changed', 'supplier_changed', "
            "'source_registry_changed', 'insufficient_metadata', 'intelligence_match'"
            ")",
            name="ck_scan_dependency_changes_kind",
        ),
        sa.ForeignKeyConstraint(["comparison_id"], ["scan_sbom_comparisons.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(
        "ix_scan_dependency_changes_comparison",
        "scan_dependency_changes",
        ["comparison_id", "id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_scan_dependency_changes_comparison",
        table_name="scan_dependency_changes",
    )
    op.drop_table("scan_dependency_changes")
    op.drop_index(
        "ix_scan_sbom_comparisons_repository_branch",
        table_name="scan_sbom_comparisons",
    )
    op.drop_index("ix_scan_sbom_comparisons_repository_id", table_name="scan_sbom_comparisons")
    op.drop_index("ix_scan_sbom_comparisons_tenant_id", table_name="scan_sbom_comparisons")
    op.drop_table("scan_sbom_comparisons")
