import enum
import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    Enum,
    Float,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db.base import Base


class ContainerImageStatus(str, enum.Enum):
    ACTIVE = "ACTIVE"
    REMOVED = "REMOVED"


class ContainerScanState(str, enum.Enum):
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    RETRYING = "RETRYING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class ContainerRemediationStatus(str, enum.Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    RESOLVED = "RESOLVED"


def _enum_column(enum_type: type[enum.Enum], name: str) -> Enum:
    return Enum(
        enum_type,
        name=name,
        native_enum=False,
        create_constraint=True,
        values_callable=lambda values: [value.value for value in values],
    )


class ContainerImage(Base):
    __tablename__ = "container_images"
    __table_args__ = (
        UniqueConstraint(
            "repository_id",
            "reference",
            name="uq_container_images_repository_reference",
        ),
        Index("ix_container_images_tenant_repository", "tenant_id", "repository_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
    )
    reference: Mapped[str] = mapped_column(String(512), nullable=False)
    digest: Mapped[str | None] = mapped_column(String(71), nullable=True)
    registry_host: Mapped[str] = mapped_column(String(255), nullable=False)
    encrypted_credentials: Mapped[str | None] = mapped_column(Text, nullable=True)
    status: Mapped[ContainerImageStatus] = mapped_column(
        _enum_column(ContainerImageStatus, "container_image_status"),
        nullable=False,
        default=ContainerImageStatus.ACTIVE,
        server_default=ContainerImageStatus.ACTIVE.value,
    )
    created_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class ContainerScan(Base):
    __tablename__ = "container_scans"
    __table_args__ = (
        CheckConstraint("attempt_count >= 0", name="ck_container_scans_attempt_nonnegative"),
        CheckConstraint("max_attempts >= 1", name="ck_container_scans_max_attempts_positive"),
        CheckConstraint(
            "state != 'RUNNING' OR lease_expires_at IS NOT NULL",
            name="ck_container_scans_running_lease",
        ),
        Index("ix_container_scans_image_created", "image_id", "created_at"),
        Index("ix_container_scans_state_lease", "state", "lease_expires_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    image_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("container_images.id", ondelete="CASCADE"),
        nullable=False,
    )
    requested_digest: Mapped[str | None] = mapped_column(String(71), nullable=True)
    scanned_digest: Mapped[str | None] = mapped_column(String(71), nullable=True)
    state: Mapped[ContainerScanState] = mapped_column(
        _enum_column(ContainerScanState, "container_scan_state"),
        nullable=False,
        default=ContainerScanState.QUEUED,
        server_default=ContainerScanState.QUEUED.value,
    )
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False)
    tool_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    report_size_bytes: Mapped[int | None] = mapped_column(Integer, nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class ContainerScanOutbox(Base):
    __tablename__ = "container_scan_outbox"
    __table_args__ = (
        Index("ix_container_scan_outbox_pending", "published_at", "available_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("container_scans.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    publish_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    last_error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)


class ContainerFinding(Base):
    __tablename__ = "container_findings"
    __table_args__ = (
        UniqueConstraint(
            "container_scan_id",
            "fingerprint",
            name="uq_container_findings_scan_fingerprint",
        ),
        CheckConstraint(
            "severity IS NULL OR severity IN "
            "('UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL')",
            name="ck_container_findings_severity",
        ),
        CheckConstraint(
            "cvss_score IS NULL OR cvss_score BETWEEN 0 AND 10",
            name="ck_container_findings_cvss_range",
        ),
        Index("ix_container_findings_tenant_scan", "tenant_id", "container_scan_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("tenants.id", ondelete="CASCADE"),
        nullable=False,
    )
    container_scan_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("container_scans.id", ondelete="CASCADE"),
        nullable=False,
    )
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False)
    finding_type: Mapped[str] = mapped_column(String(32), nullable=False)
    vulnerability_id: Mapped[str] = mapped_column(String(128), nullable=False)
    source: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    component_name: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    component_purl: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    installed_version: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    fixed_version: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    package_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    package_class: Mapped[str | None] = mapped_column(String(64), nullable=True)
    target: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    severity: Mapped[str | None] = mapped_column(String(16), nullable=True)
    severity_raw: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str | None] = mapped_column(String(512), nullable=True)
    cvss_metadata: Mapped[list[dict[str, str | float | None]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    title: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    misconfiguration_type: Mapped[str | None] = mapped_column(String(128), nullable=True)
    resolution: Mapped[str | None] = mapped_column(Text, nullable=True)
    remediation_status: Mapped[ContainerRemediationStatus] = mapped_column(
        _enum_column(ContainerRemediationStatus, "container_remediation_status"),
        nullable=False,
        default=ContainerRemediationStatus.OPEN,
        server_default=ContainerRemediationStatus.OPEN.value,
    )
    updated_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )
