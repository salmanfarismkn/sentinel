"""Add source metadata to container findings.

Revision ID: 0013_container_finding_metadata
Revises: 0012_container_security
Create Date: 2026-12-03
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0013_container_finding_metadata"
down_revision: Union[str, None] = "0012_container_security"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "container_findings",
        sa.Column("package_class", sa.String(length=64), nullable=True),
    )
    op.add_column(
        "container_findings",
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "container_findings",
        sa.Column("modified_at", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("container_findings", "modified_at")
    op.drop_column("container_findings", "published_at")
    op.drop_column("container_findings", "package_class")
