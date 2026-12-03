"""Persist dependency risk context and contextual assessments.

Revision ID: 0010_contextual_risk
Revises: 0009_external_intelligence
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0010_contextual_risk"
down_revision: Union[str, None] = "0009_external_intelligence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "scan_sbom_components",
        sa.Column("scope", sa.String(length=32), nullable=True),
    )
    op.create_table(
        "vulnerability_risk_contexts",
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("epss_probability", sa.Float(), nullable=True),
        sa.Column("epss_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("epss_source", sa.String(length=512), nullable=True),
        sa.Column("fix_available", sa.Boolean(), nullable=True),
        sa.Column("dependency_scope", sa.String(length=32), nullable=True),
        sa.Column("application_exposure", sa.String(length=32), nullable=True),
        sa.Column("vex_evidence", sa.JSON(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "epss_probability IS NULL OR epss_probability BETWEEN 0 AND 1",
            name="ck_vulnerability_risk_contexts_epss_range",
        ),
        sa.CheckConstraint(
            "dependency_scope IS NULL OR dependency_scope IN "
            "('runtime', 'development', 'optional', 'required', 'excluded')",
            name="ck_vulnerability_risk_contexts_dependency_scope",
        ),
        sa.CheckConstraint(
            "application_exposure IS NULL OR application_exposure IN "
            "('internet_facing', 'internal', 'not_exposed')",
            name="ck_vulnerability_risk_contexts_application_exposure",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["scan_vulnerability_findings.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("finding_id"),
    )
    op.create_table(
        "vulnerability_risk_assessments",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("finding_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("score", sa.Float(), nullable=False),
        sa.Column("band", sa.String(length=16), nullable=False),
        sa.Column("model_version", sa.String(length=64), nullable=False),
        sa.Column("original_cvss_severity", sa.String(length=64), nullable=True),
        sa.Column("factors", sa.JSON(), nullable=False),
        sa.Column("missing_inputs", sa.JSON(), nullable=False),
        sa.Column("vex_resolution", sa.String(length=32), nullable=False),
        sa.Column("input_evidence", sa.JSON(), nullable=False),
        sa.Column("explanation", sa.Text(), nullable=False),
        sa.Column("calculated_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "score BETWEEN 0 AND 100",
            name="ck_vulnerability_risk_assessments_score_range",
        ),
        sa.CheckConstraint(
            "band IN ('Critical', 'High', 'Medium', 'Low', 'Informational')",
            name="ck_vulnerability_risk_assessments_band",
        ),
        sa.ForeignKeyConstraint(
            ["finding_id"],
            ["scan_vulnerability_findings.id"],
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "finding_id",
            name="uq_vulnerability_risk_assessments_finding",
        ),
    )
    op.create_index(
        "ix_vulnerability_risk_assessments_band_score",
        "vulnerability_risk_assessments",
        ["band", "score"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_vulnerability_risk_assessments_band_score",
        table_name="vulnerability_risk_assessments",
    )
    op.drop_table("vulnerability_risk_assessments")
    op.drop_table("vulnerability_risk_contexts")
    op.drop_column("scan_sbom_components", "scope")
