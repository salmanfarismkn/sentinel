import uuid
from datetime import date, datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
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


class IntelligenceProvider:
    OSV = "OSV"
    CISA_KEV = "CISA_KEV"


class IntelligenceRefreshState:
    QUEUED = "QUEUED"
    RUNNING = "RUNNING"
    RETRYING = "RETRYING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"


class IntelligenceFindingStatus:
    MATCHED = "MATCHED"
    NO_MATCH = "NO_MATCH"
    NOT_LISTED = "NOT_LISTED"
    NOT_QUERIED = "NOT_QUERIED"
    UNAVAILABLE = "UNAVAILABLE"


class OSVPackageVersionCache(Base):
    __tablename__ = "osv_package_version_cache"
    __table_args__ = (
        UniqueConstraint(
            "ecosystem",
            "package_name",
            "version",
            name="uq_osv_package_version_cache_query",
        ),
        Index("ix_osv_package_version_cache_expiry", "expires_at"),
    )

    cache_key: Mapped[str] = mapped_column(String(64), primary_key=True)
    ecosystem: Mapped[str] = mapped_column(String(64), nullable=False)
    package_name: Mapped[str] = mapped_column(String(1024), nullable=False)
    version: Mapped[str] = mapped_column(String(1024), nullable=False)
    vulnerabilities: Mapped[list[dict[str, str | None]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    details_complete: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    retry_after_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)


class OSVVulnerability(Base):
    __tablename__ = "osv_vulnerabilities"

    vulnerability_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    aliases: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    references: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    affected: Mapped[list[dict[str, object]]] = mapped_column(JSON, nullable=False, default=list)
    raw_record: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False)
    source_url: Mapped[str] = mapped_column(String(512), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class CISAKnownExploitedVulnerability(Base):
    __tablename__ = "cisa_kev_vulnerabilities"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_project: Mapped[str] = mapped_column(String(512), nullable=False)
    product: Mapped[str] = mapped_column(String(512), nullable=False)
    vulnerability_name: Mapped[str] = mapped_column(String(1024), nullable=False)
    date_added: Mapped[date] = mapped_column(Date, nullable=False)
    short_description: Mapped[str] = mapped_column(Text, nullable=False)
    required_action: Mapped[str] = mapped_column(Text, nullable=False)
    due_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    known_ransomware_campaign_use: Mapped[str] = mapped_column(String(32), nullable=False)
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    cwes: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    catalog_version: Mapped[str] = mapped_column(String(64), nullable=False)
    catalog_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    source_url: Mapped[str] = mapped_column(String(512), nullable=False)


class IntelligenceSyncState(Base):
    __tablename__ = "intelligence_sync_states"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    next_sync_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_success_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)
    etag: Mapped[str | None] = mapped_column(String(512), nullable=True)
    last_modified: Mapped[str | None] = mapped_column(String(128), nullable=True)
    catalog_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    catalog_timestamp: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    record_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    payload_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )


class IntelligenceRefreshRequest(Base):
    __tablename__ = "intelligence_refresh_requests"
    __table_args__ = (
        CheckConstraint(
            f"provider IN ('{IntelligenceProvider.OSV}', '{IntelligenceProvider.CISA_KEV}')",
            name="ck_intelligence_refresh_requests_provider",
        ),
        CheckConstraint(
            "request_source IN ('MANUAL', 'SCHEDULED', 'SCAN')",
            name="ck_intelligence_refresh_requests_source",
        ),
        CheckConstraint(
            "state IN ('QUEUED', 'RUNNING', 'RETRYING', 'COMPLETED', 'FAILED')",
            name="ck_intelligence_refresh_requests_state",
        ),
        Index(
            "ix_intelligence_refresh_requests_dispatch",
            "state",
            "published_at",
            "available_at",
        ),
        Index(
            "ix_intelligence_refresh_requests_provider_state",
            "provider",
            "state",
        ),
        UniqueConstraint(
            "scan_id",
            "provider",
            name="uq_intelligence_refresh_requests_scan_provider",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    request_source: Mapped[str] = mapped_column(String(16), nullable=False)
    requested_by_tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("tenants.id", ondelete="SET NULL"), nullable=True
    )
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    scan_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("vulnerability_scans.id", ondelete="CASCADE"), nullable=True
    )
    state: Mapped[str] = mapped_column(String(16), nullable=False, default="QUEUED")
    attempt_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=3)
    available_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    published_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    publish_attempts: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_error_code: Mapped[str | None] = mapped_column(String(100), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class VulnerabilityFindingIntelligence(Base):
    __tablename__ = "vulnerability_finding_intelligence"
    __table_args__ = (
        CheckConstraint(
            f"provider IN ('{IntelligenceProvider.OSV}', '{IntelligenceProvider.CISA_KEV}')",
            name="ck_vulnerability_finding_intelligence_provider",
        ),
        CheckConstraint(
            "status IN "
            "('MATCHED', 'NO_MATCH', 'NOT_LISTED', 'NOT_QUERIED', 'UNAVAILABLE')",
            name="ck_vulnerability_finding_intelligence_status",
        ),
        UniqueConstraint(
            "finding_id",
            "provider",
            name="uq_vulnerability_finding_intelligence_finding_provider",
        ),
        Index("ix_vulnerability_finding_intelligence_provider_status", "provider", "status"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_vulnerability_findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    provider: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    matched_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    evidence: Mapped[dict[str, object]] = mapped_column(JSON, nullable=False, default=dict)
    source_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    catalog_version: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    stale: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
