import enum
import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum, ForeignKey, String, UniqueConstraint, func
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db.base import Base

DEFAULT_SCAN_PROFILE = "default"


class ScanJobState(str, enum.Enum):
    PENDING = "pending"
    ENQUEUED = "enqueued"
    QUEUED = "queued"


class ScanJob(Base):
    __tablename__ = "scan_jobs"
    __table_args__ = (
        UniqueConstraint(
            "repository_id",
            "commit_sha",
            "scan_profile",
            name="uq_scan_jobs_repository_commit_profile",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True
    )
    commit_sha: Mapped[str] = mapped_column(String(64), nullable=False)
    branch: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_profile: Mapped[str] = mapped_column(
        String(100), nullable=False, server_default=DEFAULT_SCAN_PROFILE
    )
    source_event: Mapped[str] = mapped_column(String(32), nullable=False)
    pull_request_number: Mapped[int | None] = mapped_column(nullable=True)
    state: Mapped[ScanJobState] = mapped_column(
        Enum(
            ScanJobState,
            name="scan_job_state",
            native_enum=False,
            create_constraint=True,
            values_callable=lambda values: [value.value for value in values],
        ),
        nullable=False,
        default=ScanJobState.PENDING,
        server_default=ScanJobState.PENDING.value,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    queued_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
