from datetime import datetime
from uuid import UUID

from app.db.models.sbom import DependencyChangeClassification
from app.schemas.common import APIModel


class DependencyChangeResponse(APIModel):
    id: UUID
    comparison_id: UUID
    branch: str
    previous_commit_sha: str
    current_commit_sha: str
    scan_profile: str
    recorded_at: datetime
    change_kind: str
    classification: DependencyChangeClassification
    component_identity: str
    component_name: str
    ecosystem: str | None
    old_purl: str | None
    new_purl: str | None
    old_version: str | None
    new_version: str | None
    old_supplier: str | None
    new_supplier: str | None
    old_hashes: list[dict[str, str]] | None
    new_hashes: list[dict[str, str]] | None
    old_direct: bool | None
    new_direct: bool | None
    relationship_source: str | None
    relationship_target: str | None
    anomaly_indicators: list[dict[str, str]]


class DependencyComparisonSummary(APIModel):
    id: UUID
    branch: str
    scan_profile: str
    previous_commit_sha: str
    current_commit_sha: str
    recorded_at: datetime
    change_count: int


class RepositoryDependencyHistoryResponse(APIModel):
    repository_id: UUID
    total: int
    comparison_total: int
    limit: int
    offset: int
    comparisons: list[DependencyComparisonSummary]
    changes: list[DependencyChangeResponse]
