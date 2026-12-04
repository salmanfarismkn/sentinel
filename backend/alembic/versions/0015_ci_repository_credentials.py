"""Add scoped GitHub Actions credentials.

Revision ID: 0015_ci_repository_credentials
Revises: 0014_security_policies
Create Date: 2026-12-04
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0015_ci_repository_credentials"
down_revision: Union[str, None] = "0014_security_policies"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.create_table(
        "ci_repository_credentials",
        sa.Column("id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("repository_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("name", sa.String(length=120), nullable=False),
        sa.Column("secret_hash", sa.String(length=64), nullable=False),
        sa.Column("scopes", sa.JSON(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by_user_id", sa.Uuid(as_uuid=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.ForeignKeyConstraint(["tenant_id"], ["tenants.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["repository_id"], ["repositories.id"], ondelete="CASCADE"),
        sa.ForeignKeyConstraint(["created_by_user_id"], ["users.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "repository_id",
            "name",
            name="uq_ci_repository_credentials_repository_name",
        ),
    )
    op.create_index(
        "ix_ci_repository_credentials_tenant_repository",
        "ci_repository_credentials",
        ["tenant_id", "repository_id"],
    )


def downgrade() -> None:
    op.drop_index(
        "ix_ci_repository_credentials_tenant_repository",
        table_name="ci_repository_credentials",
    )
    op.drop_table("ci_repository_credentials")
