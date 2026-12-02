"""Establish the Phase 0 migration baseline.

Revision ID: 0001_phase0_baseline
Revises:
Create Date: 2026-12-02
"""

from typing import Sequence, Union

from alembic import op

revision: str = "0001_phase0_baseline"
down_revision: Union[str, None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    pass


def downgrade() -> None:
    pass
