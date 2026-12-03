"""Add durable scan-job lifecycle, stages, and transactional outbox.

Revision ID: 0004_job_lifecycle
Revises: 0003_github_jobs
Create Date: 2026-12-03
"""

import uuid
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa

revision: str = "0004_job_lifecycle"
down_revision: Union[str, None] = "0003_github_jobs"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None

_JOB_STATES = ("queued", "running", "retrying", "completed", "failed", "cancelled")
_STAGE_STATES = ("running", "completed", "failed")


def _check_constraint(column: str, values: tuple[str, ...]) -> str:
    allowed = ", ".join(f"'{value}'" for value in values)
    return f"{column} IN ({allowed})"


def upgrade() -> None:
    op.drop_constraint("scan_job_state", "scan_jobs", type_="check")
    op.alter_column(
        "scan_jobs",
        "state",
        existing_type=sa.String(length=8),
        type_=sa.String(length=9),
        existing_nullable=False,
    )
    op.execute(
        "UPDATE scan_jobs SET state = 'queued', "
        "queued_at = COALESCE(queued_at, created_at) "
        "WHERE state IN ('pending', 'enqueued')"
    )
    op.alter_column(
        "scan_jobs",
        "state",
        existing_type=sa.String(length=9),
        server_default="queued",
        existing_nullable=False,
    )
    op.create_check_constraint(
        "scan_job_state",
        "scan_jobs",
        _check_constraint("state", _JOB_STATES),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("attempt_count", sa.Integer(), server_default="0", nullable=False),
    )
    op.add_column(
        "scan_jobs",
        sa.Column("max_attempts", sa.Integer(), server_default="3", nullable=False),
    )
    op.add_column("scan_jobs", sa.Column("last_error_code", sa.String(length=100), nullable=True))
    op.add_column("scan_jobs", sa.Column("started_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "scan_jobs", sa.Column("next_attempt_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "scan_jobs", sa.Column("lease_expires_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "scan_jobs", sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True)
    )
    op.add_column(
        "scan_jobs",
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_scan_jobs_state_lease", "scan_jobs", ["state", "lease_expires_at"]
    )

    op.create_table(
        "scan_job_outbox",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("publish_attempts", sa.Integer(), server_default="0", nullable=False),
        sa.Column("last_error_code", sa.String(length=100), nullable=True),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
    )
    op.create_index("ix_scan_job_outbox_scan_job_id", "scan_job_outbox", ["scan_job_id"])
    op.create_index(
        "ix_scan_job_outbox_pending",
        "scan_job_outbox",
        ["published_at", "available_at"],
    )
    op.create_table(
        "scan_job_stages",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True, nullable=False),
        sa.Column("scan_job_id", sa.Uuid(as_uuid=True), nullable=False),
        sa.Column("attempt_number", sa.Integer(), nullable=False),
        sa.Column("stage_name", sa.String(length=100), nullable=False),
        sa.Column("state", sa.String(length=9), nullable=False),
        sa.Column(
            "started_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("duration_ms", sa.Integer(), nullable=True),
        sa.Column("error_code", sa.String(length=100), nullable=True),
        sa.CheckConstraint(_check_constraint("state", _STAGE_STATES), name="scan_job_stage_state"),
        sa.ForeignKeyConstraint(["scan_job_id"], ["scan_jobs.id"], ondelete="CASCADE"),
        sa.UniqueConstraint(
            "scan_job_id",
            "attempt_number",
            "stage_name",
            name="uq_scan_job_stage_attempt_name",
        ),
    )
    op.create_index("ix_scan_job_stages_scan_job_id", "scan_job_stages", ["scan_job_id"])

    connection = op.get_bind()
    existing_jobs = connection.execute(
        sa.text("SELECT id FROM scan_jobs WHERE state = 'queued'")
    ).fetchall()
    if existing_jobs:
        connection.execute(
            sa.insert(sa.table(
                "scan_job_outbox",
                sa.column("id", sa.Uuid(as_uuid=True)),
                sa.column("scan_job_id", sa.Uuid(as_uuid=True)),
            )),
            [{"id": uuid.uuid4(), "scan_job_id": row.id} for row in existing_jobs],
        )


def downgrade() -> None:
    op.drop_index("ix_scan_job_stages_scan_job_id", table_name="scan_job_stages")
    op.drop_table("scan_job_stages")
    op.drop_index("ix_scan_job_outbox_pending", table_name="scan_job_outbox")
    op.drop_index("ix_scan_job_outbox_scan_job_id", table_name="scan_job_outbox")
    op.drop_table("scan_job_outbox")
    op.drop_index("ix_scan_jobs_state_lease", table_name="scan_jobs")
    op.drop_constraint("scan_job_state", "scan_jobs", type_="check")
    op.execute(
        "UPDATE scan_jobs SET state = 'queued' "
        "WHERE state NOT IN ('pending', 'enqueued', 'queued')"
    )
    op.alter_column(
        "scan_jobs",
        "state",
        existing_type=sa.String(length=9),
        type_=sa.String(length=8),
        server_default="pending",
        existing_nullable=False,
    )
    op.create_check_constraint(
        "scan_job_state",
        "scan_jobs",
        "state IN ('pending', 'enqueued', 'queued')",
    )
    for column in (
        "updated_at",
        "completed_at",
        "lease_expires_at",
        "next_attempt_at",
        "started_at",
        "last_error_code",
        "max_attempts",
        "attempt_count",
    ):
        op.drop_column("scan_jobs", column)
