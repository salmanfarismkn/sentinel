"""Make intelligence-triggered policy reevaluation idempotent.

Revision ID: 0017_policy_eval_fingerprint
Revises: 0016_continuous_intelligence
Create Date: 2026-12-04
"""

from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0017_policy_eval_fingerprint"
down_revision: Union[str, None] = "0016_continuous_intelligence"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, None] = None


def upgrade() -> None:
    op.alter_column(
        "security_policy_decisions",
        "evaluation_source",
        existing_type=sa.String(length=32),
        server_default="LEGACY",
    )
    op.add_column(
        "security_policy_decisions",
        sa.Column("evaluation_fingerprint", sa.String(length=64), nullable=True),
    )
    op.create_unique_constraint(
        "uq_security_policy_decisions_intelligence_fingerprint",
        "security_policy_decisions",
        [
            "scan_id",
            "policy_id",
            "policy_version",
            "evaluation_source",
            "evaluation_fingerprint",
        ],
    )


def downgrade() -> None:
    op.drop_constraint(
        "uq_security_policy_decisions_intelligence_fingerprint",
        "security_policy_decisions",
        type_="unique",
    )
    op.drop_column("security_policy_decisions", "evaluation_fingerprint")
    op.alter_column(
        "security_policy_decisions",
        "evaluation_source",
        existing_type=sa.String(length=32),
        server_default="MANUAL",
    )
