import uuid
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db.base import Base


class ScanSBOM(Base):
    __tablename__ = "scan_sboms"
    __table_args__ = (
        UniqueConstraint("scan_job_id", name="uq_scan_sboms_scan_job_id"),
        UniqueConstraint("artifact_key", name="uq_scan_sboms_artifact_key"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("tenants.id", ondelete="CASCADE"), nullable=False, index=True
    )
    repository_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("repositories.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    scan_job_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_jobs.id", ondelete="CASCADE"),
        nullable=False,
    )
    commit_sha: Mapped[str] = mapped_column(String(40), nullable=False)
    generated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    format: Mapped[str] = mapped_column(String(32), nullable=False, default="CycloneDX")
    sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    artifact_key: Mapped[str] = mapped_column(String(512), nullable=False)
    artifact_size_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    component_count: Mapped[int] = mapped_column(Integer, nullable=False)
    dependency_count: Mapped[int] = mapped_column(Integer, nullable=False)
    tool_name: Mapped[str] = mapped_column(String(64), nullable=False)
    tool_version: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ScanSBOMComponent(Base):
    __tablename__ = "scan_sbom_components"
    __table_args__ = (
        UniqueConstraint(
            "scan_sbom_id",
            "component_key",
            name="uq_scan_sbom_components_sbom_key",
        ),
        Index("ix_scan_sbom_components_sbom_name", "scan_sbom_id", "name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_sbom_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_sboms.id", ondelete="CASCADE"),
        nullable=False,
    )
    component_key: Mapped[str] = mapped_column(String(64), nullable=False)
    bom_ref: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    name: Mapped[str] = mapped_column(String(1024), nullable=False)
    version: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    type: Mapped[str] = mapped_column(String(64), nullable=False)
    purl: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    supplier: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    licenses: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    hashes: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False, default=list)


class ScanSBOMDependency(Base):
    __tablename__ = "scan_sbom_dependencies"
    __table_args__ = (
        UniqueConstraint(
            "scan_sbom_id",
            "source_key",
            "target_key",
            name="uq_scan_sbom_dependencies_edge",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_sbom_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_sboms.id", ondelete="CASCADE"),
        nullable=False,
    )
    source_key: Mapped[str] = mapped_column(String(64), nullable=False)
    target_key: Mapped[str] = mapped_column(String(64), nullable=False)
    source_ref: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_ref: Mapped[str] = mapped_column(String(2048), nullable=False)
