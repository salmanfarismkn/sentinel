"""Scope dependency comparisons to a scan profile.

Revision ID: 0007_comparison_scan_profile
Revises: 0006_dependency_change_analysis
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import context, op
import sqlalchemy as sa

revision: str = "0007_comparison_scan_profile"
down_revision: Union[str, None] = "0006_dependency_change_analysis"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    if not context.is_offline_mode():
        bind = op.get_bind()
        columns = {
            column["name"]
            for column in sa.inspect(bind).get_columns("scan_sbom_comparisons")
        }
        if "scan_profile" in columns:
            return
    op.add_column(
        "scan_sbom_comparisons",
        sa.Column(
            "scan_profile",
            sa.String(length=100),
            nullable=False,
            server_default="default",
        )
    )
    op.alter_column("scan_sbom_comparisons", "scan_profile", server_default=None)


def downgrade() -> None:
    op.drop_column("scan_sbom_comparisons", "scan_profile")
