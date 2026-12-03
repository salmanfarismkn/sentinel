"""Persist normalized CycloneDX SBOMs and artifacts.

Revision ID: 0005_sbom_persistence
Revises: 0004_job_lifecycle
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0005_sbom_persistence"
down_revision: Union[str, None] = "0004_job_lifecycle"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "scan_sboms",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("commit_sha", sa.String(length=40), nullable=False),
        sa.Column("generated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("format", sa.String(length=32), nullable=False),
        sa.Column("sha256", sa.String(length=64), nullable=False),
        sa.Column("artifact_key", sa.String(length=512), nullable=False),
        sa.Column("artifact_size_bytes", sa.BigInteger(), nullable=False),
        sa.Column("component_count", sa.Integer(), nullable=False),
        sa.Column("dependency_count", sa.Integer(), nullable=False),
        sa.Column("tool_name", sa.String(length=64), nullable=False),
        sa.Column("tool_version", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("scan_job_id", name="uq_scan_sboms_scan_job_id"),
        sa.UniqueConstraint("artifact_key", name="uq_scan_sboms_artifact_key"),
    )
    op.create_index("ix_scan_sboms_tenant_id", "scan_sboms", ["tenant_id"])
    op.create_index("ix_scan_sboms_repository_id", "scan_sboms", ["repository_id"])
    op.create_index("ix_scan_sboms_scan_job_id", "scan_sboms", ["scan_job_id"])

    op.create_table(
        "scan_sbom_components",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_sbom_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("component_key", sa.String(length=64), nullable=False),
        sa.Column("bom_ref", sa.String(length=2048), nullable=True),
        sa.Column("name", sa.String(length=1024), nullable=False),
        sa.Column("version", sa.String(length=1024), nullable=True),
        sa.Column("type", sa.String(length=64), nullable=False),
        sa.Column("purl", sa.String(length=2048), nullable=True),
        sa.Column("supplier", sa.String(length=1024), nullable=True),
        sa.Column("licenses", sa.JSON(), nullable=False),
        sa.Column("hashes", sa.JSON(), nullable=False),
        sa.Column("is_root", sa.Boolean(), nullable=False),
        sa.ForeignKeyConstraint(["scan_sbom_id"], ["scan_sboms.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "scan_sbom_id",
            "component_key",
            name="uq_scan_sbom_components_sbom_key",
        ),
    )
    op.create_index(
        "ix_scan_sbom_components_scan_sbom_id",
        "scan_sbom_components",
        ["scan_sbom_id"],
    )
    op.create_index(
        "ix_scan_sbom_components_sbom_name",
        "scan_sbom_components",
        ["scan_sbom_id", "name"],
    )
    op.create_index("ix_scan_sbom_components_purl", "scan_sbom_components", ["purl"])

    op.create_table(
        "scan_sbom_dependencies",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("scan_sbom_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("source_ref", sa.String(length=2048), nullable=False),
        sa.Column("target_ref", sa.String(length=2048), nullable=False),
        sa.ForeignKeyConstraint(["scan_sbom_id"], ["scan_sboms.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "scan_sbom_id",
            "source_ref",
            "target_ref",
            name="uq_scan_sbom_dependencies_edge",
        ),
    )
    op.create_index(
        "ix_scan_sbom_dependencies_scan_sbom_id",
        "scan_sbom_dependencies",
        ["scan_sbom_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_scan_sbom_dependencies_scan_sbom_id", table_name="scan_sbom_dependencies")
    op.drop_table("scan_sbom_dependencies")
    op.drop_index("ix_scan_sbom_components_purl", table_name="scan_sbom_components")
    op.drop_index("ix_scan_sbom_components_sbom_name", table_name="scan_sbom_components")
    op.drop_index("ix_scan_sbom_components_scan_sbom_id", table_name="scan_sbom_components")
    op.drop_table("scan_sbom_components")
    op.drop_index("ix_scan_sboms_scan_job_id", table_name="scan_sboms")
    op.drop_index("ix_scan_sboms_repository_id", table_name="scan_sboms")
    op.drop_index("ix_scan_sboms_tenant_id", table_name="scan_sboms")
    op.drop_table("scan_sboms")
