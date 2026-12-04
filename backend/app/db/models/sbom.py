import uuid
import enum
from datetime import datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Enum,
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


class DependencyChangeClassification(str, enum.Enum):
    NORMAL = "NORMAL"
    NEW_DEPENDENCY = "NEW_DEPENDENCY"
    VERSION_CHANGE = "VERSION_CHANGE"
    UNEXPECTED_CHANGE = "UNEXPECTED_CHANGE"
    INSUFFICIENT_METADATA = "INSUFFICIENT_METADATA"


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
        Index("ix_scan_sbom_components_osv_query_key", "osv_query_key"),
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
    osv_query_key: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scope: Mapped[str | None] = mapped_column(String(32), nullable=True)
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


class ScanSBOMComparison(Base):
    __tablename__ = "scan_sbom_comparisons"
    __table_args__ = (
        UniqueConstraint("current_sbom_id", name="uq_scan_sbom_comparisons_current"),
        UniqueConstraint(
            "previous_sbom_id",
            "current_sbom_id",
            name="uq_scan_sbom_comparisons_pair",
        ),
        Index("ix_scan_sbom_comparisons_repository_branch", "repository_id", "branch"),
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
    previous_sbom_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_sboms.id", ondelete="CASCADE"), nullable=False
    )
    current_sbom_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True), ForeignKey("scan_sboms.id", ondelete="CASCADE"), nullable=False
    )
    branch: Mapped[str] = mapped_column(String(255), nullable=False)
    scan_profile: Mapped[str] = mapped_column(String(100), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )


class ScanDependencyChange(Base):
    __tablename__ = "scan_dependency_changes"
    __table_args__ = (
        CheckConstraint(
            "change_kind IN ("
            "'dependency_added', 'direct_dependency_added', 'transitive_dependency_added', "
            "'dependency_removed', 'version_upgrade', 'version_downgrade', 'version_changed', "
            "'identity_changed', 'relationship_added', 'relationship_removed', "
            "'dependency_scope_changed', 'component_hash_changed', 'supplier_changed', "
            "'source_registry_changed', 'insufficient_metadata', 'intelligence_match'"
            ")",
            name="ck_scan_dependency_changes_kind",
        ),
        Index("ix_scan_dependency_changes_comparison", "comparison_id", "id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    comparison_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_sbom_comparisons.id", ondelete="CASCADE"),
        nullable=False,
    )
    change_kind: Mapped[str] = mapped_column(String(64), nullable=False)
    classification: Mapped[DependencyChangeClassification] = mapped_column(
        Enum(
            DependencyChangeClassification,
            name="dependency_change_classification",
            native_enum=False,
            create_constraint=True,
            values_callable=lambda values: [value.value for value in values],
        ),
        nullable=False,
    )
    component_identity: Mapped[str] = mapped_column(String(2048), nullable=False)
    component_name: Mapped[str] = mapped_column(String(1024), nullable=False)
    ecosystem: Mapped[str | None] = mapped_column(String(64), nullable=True)
    old_purl: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    new_purl: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    old_version: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    new_version: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    old_supplier: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    new_supplier: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    old_hashes: Mapped[list[dict[str, str]] | None] = mapped_column(JSON, nullable=True)
    new_hashes: Mapped[list[dict[str, str]] | None] = mapped_column(JSON, nullable=True)
    old_direct: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    new_direct: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    relationship_source: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    relationship_target: Mapped[str | None] = mapped_column(String(2048), nullable=True)
    anomaly_indicators: Mapped[list[dict[str, str]]] = mapped_column(JSON, nullable=False, default=list)
