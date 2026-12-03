import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    JSON,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db.base import Base


class VulnerabilityRiskContext(Base):
    __tablename__ = "vulnerability_risk_contexts"
    __table_args__ = (
        CheckConstraint(
            "epss_probability IS NULL OR epss_probability BETWEEN 0 AND 1",
            name="ck_vulnerability_risk_contexts_epss_range",
        ),
        CheckConstraint(
            "dependency_scope IS NULL OR dependency_scope IN "
            "('runtime', 'development', 'optional', 'required', 'excluded')",
            name="ck_vulnerability_risk_contexts_dependency_scope",
        ),
        CheckConstraint(
            "application_exposure IS NULL OR application_exposure IN "
            "('internet_facing', 'internal', 'not_exposed')",
            name="ck_vulnerability_risk_contexts_application_exposure",
        ),
    )

    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_vulnerability_findings.id", ondelete="CASCADE"),
        primary_key=True,
    )
    epss_probability: Mapped[float | None] = mapped_column(Float, nullable=True)
    epss_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    epss_source: Mapped[str | None] = mapped_column(String(512), nullable=True)
    fix_available: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    dependency_scope: Mapped[str | None] = mapped_column(String(32), nullable=True)
    application_exposure: Mapped[str | None] = mapped_column(String(32), nullable=True)
    vex_evidence: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )


class VulnerabilityRiskAssessment(Base):
    __tablename__ = "vulnerability_risk_assessments"
    __table_args__ = (
        CheckConstraint(
            "score BETWEEN 0 AND 100",
            name="ck_vulnerability_risk_assessments_score_range",
        ),
        CheckConstraint(
            "band IN ('Critical', 'High', 'Medium', 'Low', 'Informational')",
            name="ck_vulnerability_risk_assessments_band",
        ),
        UniqueConstraint("finding_id", name="uq_vulnerability_risk_assessments_finding"),
        Index("ix_vulnerability_risk_assessments_band_score", "band", "score"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    finding_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("scan_vulnerability_findings.id", ondelete="CASCADE"),
        nullable=False,
    )
    score: Mapped[float] = mapped_column(Float, nullable=False)
    band: Mapped[str] = mapped_column(String(16), nullable=False)
    model_version: Mapped[str] = mapped_column(String(64), nullable=False)
    original_cvss_severity: Mapped[str | None] = mapped_column(String(64), nullable=True)
    factors: Mapped[list[dict[str, Any]]] = mapped_column(JSON, nullable=False)
    missing_inputs: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    vex_resolution: Mapped[str] = mapped_column(String(32), nullable=False)
    input_evidence: Mapped[dict[str, Any]] = mapped_column(JSON, nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    calculated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
